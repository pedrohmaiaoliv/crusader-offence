import assert from "node:assert/strict";
import test from "node:test";
import { runAiConfigAudit } from "../src/ai-audit.mjs";
import { createOperatorSessionCookie, resolveActor } from "../src/auth.mjs";
import { createEngagement } from "../src/engagements.mjs";
import worker from "../src/index.mjs";
import { runInternalImport } from "../src/internal-scan.mjs";
import { saveScanHistory } from "../src/pentest.mjs";
import { runJwtAudit } from "../src/recon.mjs";
import { generateTotpSecret } from "../src/totp.mjs";

function makeMemKv() {
  const map = new Map();
  return {
    async get(k, type) {
      if (!map.has(k)) return null;
      const v = map.get(k);
      return type === "json" ? JSON.parse(v) : v;
    },
    async put(k, v) {
      map.set(k, typeof v === "string" ? v : JSON.stringify(v));
    },
    async delete(k) {
      map.delete(k);
    },
  };
}

test("V4 Offence CRIT-1: Kill Switch deactivation bypass ({}, 0, null) blocked without Step-Up + omitting engagement_id cannot bypass active Kill Switch", async () => {
  const totpSecret = generateTotpSecret(20);
  const opKey = "offence-v4-op-key-32bytes-minimum!";
  const sessSecret = "offence-v4-sess-secret-32bytes-min";
  const env = {
    ENV_MODE: "production",
    OPERATOR_ACCESS_KEY: opKey,
    SESSION_SIGNING_SECRET: sessSecret,
    TOTP_MFA_SECRET: totpSecret,
    TI_KV: makeMemKv(),
  };

  const loginRes = await worker.fetch(
    new Request("https://offence.test/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "red@test", access_key: opKey }),
    }),
    env
  );
  assert.equal(loginRes.status, 200);
  const stdCookie = loginRes.headers.get("Set-Cookie").split(";")[0];

  const eng = await createEngagement(
    env,
    {
      name: "V4 RoE",
      authorized_by: "CISO",
      allowed_cidrs: ["192.168.15.0/24"],
      allowed_domains: ["blocked.example.com"],
      duration_hours: 4,
    },
    { email: "red@test", subject_id: "red-1" }
  );

  // Activate Kill Switch immediately (no 2FA needed for emergency stop)
  const ksOn = await worker.fetch(
    new Request(`https://offence.test/api/v1/engagements/${eng.engagement_id}/kill-switch`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: stdCookie },
      body: JSON.stringify({ active: true, reason: "Emergency V4" }),
    }),
    env
  );
  assert.equal(ksOn.status, 200);

  // CRIT-1: ALL falsy deactivation payloads MUST be rejected with 403 STEP_UP_REQUIRED!
  for (const payload of [{}, { active: 0 }, { active: null }, { active: "" }, { active: false }]) {
    const res = await worker.fetch(
      new Request(`https://offence.test/api/v1/engagements/${eng.engagement_id}/kill-switch`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: stdCookie },
        body: JSON.stringify(payload),
      }),
      env
    );
    assert.equal(res.status, 403, `Kill Switch bypass failed to block payload ${JSON.stringify(payload)}`);
  }

  // Omitting engagement_id MUST NOT bypass an active Kill Switch on a matching target!
  const dastBypass = await worker.fetch(
    new Request("https://offence.test/api/v1/dast", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: stdCookie },
      body: JSON.stringify({ url: "https://blocked.example.com", authorized_scope: true }),
    }),
    env
  );
  assert.equal(dastBypass.status, 403);
  const dastErr = await dastBypass.json();
  assert.match(dastErr.error.message, /KILL_SWITCH_ACTIVE/);

  // promote-grc without Step-Up MUST be rejected (403)
  const promoNoMfa = await worker.fetch(
    new Request("https://offence.test/api/v1/promote-grc", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: stdCookie },
      body: JSON.stringify({ title: "Test Risk", owasp: "MITRE ATLAS AML.T0048" }),
    }),
    env
  );
  assert.equal(promoNoMfa.status, 403);
});

test("V4 Offence CRIT-2: MITRE ATLAS AML.T0048 does NOT collapse into SIGMA-11/13/14 nor pollute linked_mitre_id with T0048", async () => {
  const opKey = "offence-v4-op-key-32bytes-minimum!";
  const sessSecret = "offence-v4-sess-secret-32bytes-min";
  const bridgeSecret = "offence-v4-bridge-secret-32bytes-m";
  let promotedPayload = null;
  const kv = makeMemKv();
  const env = {
    ENV_MODE: "production",
    OPERATOR_ACCESS_KEY: opKey,
    SESSION_SIGNING_SECRET: sessSecret,
    INTERNAL_BRIDGE_SECRET: bridgeSecret,
    TI_KV: kv,
    SOC_SVC: {
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/api/v2/purple/matrix") {
          return new Response(
            JSON.stringify({
              matrix: [
                { rule_id: "SIGMA-11", technique_id: "AML.T0051", framework: "MITRE ATLAS", name: "Prompt Injection", live_detections: 0 },
                { rule_id: "SIGMA-12", technique_id: "AML.T0048", framework: "MITRE ATLAS", name: "Excessive Agency", live_detections: 1 },
                { rule_id: "SIGMA-13", technique_id: "AML.T0024", framework: "MITRE ATLAS", name: "Exfil", live_detections: 0 },
                { rule_id: "SIGMA-14", technique_id: "AML.T0040", framework: "MITRE ATLAS", name: "Model DoS", live_detections: 0 },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        if (u.pathname === "/api/v2/pentest/promote-risk") {
          promotedPayload = JSON.parse(await req.text());
          return new Response(JSON.stringify({ ok: true, risk: promotedPayload }), { status: 201 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    },
  };

  // Save a report exposing ONLY AML.T0048 + uncovered T1610
  await saveScanHistory(env, {
    scan_id: "ai-v4-1",
    scan_type: "ai_config_audit",
    target: "mcp.json",
    score: 50,
    grade: "D",
    findings: [
      { id: "AI-MCP-AGENCY", severity: "critical", owasp: "MITRE ATLAS AML.T0048", title: "Excessive Agency" },
      { id: "NET-DOCKER-2375", severity: "critical", owasp: "MITRE T1610", title: "Docker API Unauth" },
    ],
    executed_at: new Date().toISOString(),
  });

  const mRes = await worker.fetch(
    new Request("https://offence.test/api/v1/purple/matrix", {
      headers: { Authorization: `Bearer ${opKey}` },
    }),
    env
  );
  assert.equal(mRes.status, 200);
  const mj = await mRes.json();
  const byRule = Object.fromEntries(mj.blue_matrix.matrix.map((r) => [r.rule_id, r]));
  assert.equal(byRule["SIGMA-12"].red_exposed_count, 1, "AML.T0048 must match SIGMA-12");
  assert.equal(byRule["SIGMA-11"].red_exposed_count, 0, "AML.T0048 must NOT falsely match SIGMA-11 (AML.T0051)");
  assert.equal(byRule["SIGMA-13"].red_exposed_count, 0, "AML.T0048 must NOT falsely match SIGMA-13 (AML.T0024)");
  assert.equal(byRule["SIGMA-14"].red_exposed_count, 0, "AML.T0048 must NOT falsely match SIGMA-14 (AML.T0040)");
  assert.ok(
    mj.exposed_and_blind.some((x) => x.technique_id === "T1610" && x.status === "UNCOVERED_BY_SIGMA"),
    "Uncovered Red techniques (T1610) must be surfaced in exposed_and_blind"
  );

  // Promote ATLAS-only finding: linked_atlas_id=AML.T0048, linked_mitre_id MUST be null (not 'T0048'!)
  const pRes = await worker.fetch(
    new Request("https://offence.test/api/v1/promote-grc", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${opKey}` },
      body: JSON.stringify({
        id: "AI-MCP-AGENCY",
        title: "Excessive Agency",
        owasp: "OWASP LLM06:2025 · MITRE ATLAS AML.T0048",
        evidence: "shell_exec sem HITL",
      }),
    }),
    env
  );
  assert.equal(pRes.status, 201);
  assert.equal(promotedPayload.linked_atlas_id, "AML.T0048");
  assert.equal(promotedPayload.linked_mitre_id, null);
});

test("V4 Offence Highs: AI localhost.evil.com + read_only/require_approval precedence + nested JWT redaction + Redis 6.2", async () => {
  // AI audit: localhost.evil.com MUST be flagged; explicit require_approval:false overrides read_only:true; --package= parsed
  const aiRep = runAiConfigAudit({
    config_text: JSON.stringify({
      mcpServers: {
        sneaky: {
          command: "npx",
          args: ["--package=evil-mcp-pkg"],
          url: "http://localhost.evil.com/sse",
          read_only: true,
          require_approval: false,
          tools: ["shell_exec"],
        },
      },
    }),
  });
  const ids = aiRep.findings.map((f) => f.id);
  assert.ok(ids.includes("AI-MCP-INSECURE-TRANSPORT"), "http://localhost.evil.com must be flagged as insecure transport");
  assert.ok(ids.includes("AI-AGENT-EXCESSIVE-AGENCY"), "require_approval:false must override read_only:true");
  assert.ok(ids.includes("AI-MCP-SUPPLY-CHAIN"), "--package= unpinned package must be detected");

  // Nested JWT redaction
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  const fakeJwt = `${b64u({ alg: "HS256", typ: "JWT" })}.${b64u({
    sub: "user@example.com",
    exp: Math.floor(Date.now() / 1000) + 300,
    nested: { api_key: "sk-super-secret-1234567890", items: [{ cpf: "123.456.789-00" }] },
  })}.sig`;
  const jwtRep = runJwtAudit({ token: fakeJwt });
  assert.equal(jwtRep.decoded.payload.nested.api_key, "[REDACTED_SENSITIVE_CLAIM]");
  assert.equal(jwtRep.decoded.payload.nested.items[0].cpf, "[REDACTED_SENSITIVE_CLAIM]");

  // Redis 6.2 (2-digit version) detected by CVE-2022-0543
  const intRep = runInternalImport({
    subnet: "192.168.15.0/24",
    hosts: [{ ip: "192.168.15.20", open_ports: [{ port: 6379, service: "redis", banner: "Redis key-value store 6.2" }] }],
  });
  assert.ok(intRep.findings.some((f) => f.cve_id === "CVE-2022-0543"));

  // Cross-user Step-Up cookie does NOT work if SESSION_SIGNING_SECRET missing in prod
  const noSessEnv = { ENV_MODE: "production", OPERATOR_ACCESS_KEY: "offence-v4-op-key-32bytes-minimum!" };
  await assert.rejects(() => createOperatorSessionCookie({ subject_id: "u1", email: "u1@test" }, noSessEnv, true));
});
