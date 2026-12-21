import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runAiConfigAudit, runAiEndpointAudit } from "../src/ai-audit.mjs";
import { createOperatorSessionCookie, verifyOperatorSession } from "../src/auth.mjs";
import {
  assertEngagementAllowsTarget,
  createEngagement,
  parseIpv4TargetBounds,
  toggleEngagementKillSwitch,
} from "../src/engagements.mjs";
import worker from "../src/index.mjs";
import { parseNucleiJson } from "../src/internal-scan.mjs";
import { recordFindingRetest, saveScanHistory } from "../src/pentest.mjs";

function createMemKv(initial = {}) {
  const map = new Map(Object.entries(initial).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]));
  return {
    map,
    async get(k, type = "text") {
      if (!map.has(k)) return null;
      const raw = map.get(k);
      return type === "json" ? JSON.parse(raw) : raw;
    },
    async put(k, v) {
      map.set(k, typeof v === "string" ? v : JSON.stringify(v));
    },
  };
}

test("V7 R-A1: Valid Bearer client is NEVER falsely rate-limited by 10/60s AUTH_LIMITER; invalid Bearer gets locked out", async () => {
  const counts = new Map();
  const env = {
    ENV_MODE: "production",
    OPERATOR_ACCESS_KEY: "valid-operator-secret-key-32chars!!",
    SESSION_SIGNING_SECRET: "session-signing-secret-32-chars-ok!",
    AUTH_LIMITER: {
      async limit({ key }) {
        const c = (counts.get(key) || 0) + 1;
        counts.set(key, c);
        return { success: c <= 10 };
      },
    },
  };

  // 15 valid Bearer calls from same IP -> ALL 15 succeed with 200!
  for (let i = 0; i < 15; i += 1) {
    const res = await worker.fetch(
      new Request("https://crusader-offence.crusader-ciber.workers.dev/api/v1/me", {
        headers: { Authorization: `Bearer ${env.OPERATOR_ACCESS_KEY}`, "CF-Connecting-IP": "198.51.100.10" },
      }),
      env
    );
    assert.equal(res.status, 200, `Valid Bearer call #${i + 1} must NOT receive false HTTP 429`);
  }

  // 11 invalid Bearer calls from attacker IP -> 11th returns 429
  let saw429 = false;
  for (let i = 0; i < 12; i += 1) {
    const res = await worker.fetch(
      new Request("https://crusader-offence.crusader-ciber.workers.dev/api/v1/me", {
        headers: { Authorization: "Bearer wrong-key-guess-1234567890", "CF-Connecting-IP": "198.51.100.99" },
      }),
      env
    );
    if (res.status === 429) saw429 = true;
  }
  assert.equal(saw429, true, "Repeated invalid Bearer guesses must trigger 429 lockout");
});

test("V7 R-A2 & R-M1: cf_access_step_up cookie has 900s TTL, cannot auth standalone, and omitted ENV_MODE fails closed", async () => {
  // Omitted ENV_MODE without SESSION_SIGNING_SECRET must fail closed (never fall back to OWNERSHIP_HMAC_SECRET)
  await assert.rejects(
    () =>
      createOperatorSessionCookie(
        { subject_id: "op", email: "op@test.com" },
        { OWNERSHIP_HMAC_SECRET: "ownership-hmac-secret-32-bytes-len" },
        true,
        { mfa: false }
      ),
    /SESSION_SIGNING_SECRET/i
  );

  const env = {
    ENV_MODE: "production",
    SESSION_SIGNING_SECRET: "dedicated-session-secret-32-bytes!",
    TOTP_MFA_SECRET: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  };
  const cookieHeader = await createOperatorSessionCookie(
    { subject_id: "cf-user-1", email: "alice@corp.com" },
    env,
    true,
    { mfa: true, scope: "cf_access_step_up", ttlSec: 900 }
  );
  assert.match(cookieHeader, /Max-Age=900\b/, "CF Access Step-Up cookie must expire in 900s, not 12h");

  // Standalone verifyOperatorSession MUST reject cf_access_step_up cookie!
  const cookiePair = cookieHeader.split(";")[0];
  const standalone = await verifyOperatorSession(
    new Request("https://crusader-offence.crusader-ciber.workers.dev/api/v1/me", {
      headers: { Cookie: cookiePair },
    }),
    env
  );
  assert.equal(standalone, null, "cf_access_step_up cookie must NEVER work as standalone session after CF Access logout");
});

test("V7 R-M2 & R-M3: Cross-engagement Kill Switch blocks overlapping engagements & IPv4 leading-zero octal rejected", async () => {
  assert.equal(parseIpv4TargetBounds("10.010.0.1"), null, "Must reject leading-zero octal IPv4 10.010.0.1");
  assert.ok(parseIpv4TargetBounds("10.10.0.1"), "Valid decimal IPv4 must still parse");

  const env = { TI_KV: createMemKv() };
  const now = Date.now();
  const engA = await createEngagement(
    env,
    {
      name: "Engagement A",
      authorized_by: "CISO",
      allowed_domains: ["app.example.com"],
      allowed_cidrs: ["192.168.15.0/24"],
      starts_at: new Date(now - 60_000).toISOString(),
      expires_at: new Date(now + 3600_000).toISOString(),
    },
    { subject_id: "lead" }
  );
  const engB = await createEngagement(
    env,
    {
      name: "Engagement B (Overlapping)",
      authorized_by: "CISO",
      allowed_domains: ["*.example.com"],
      allowed_cidrs: ["192.168.15.0/24"],
      starts_at: new Date(now - 60_000).toISOString(),
      expires_at: new Date(now + 3600_000).toISOString(),
    },
    { subject_id: "lead" }
  );

  // Activate Kill Switch on A -> B must ALSO be blocked on app.example.com!
  await toggleEngagementKillSwitch(env, engA.engagement_id, { active: true, reason: "Emergency stop" }, { subject_id: "lead" });
  await assert.rejects(
    () => assertEngagementAllowsTarget(env, engB.engagement_id, { kind: "domain", target: "app.example.com" }),
    /KILL_SWITCH_ACTIVE/i,
    "Overlapping Engagement B must NOT bypass Engagement A's active Kill Switch"
  );
});

test("V7 R-M5, R-B2, R-B4, R-B5 & P-A3: AI unreachable -> 502, top-level HTTP & cmd /c npx & keys caught, retest recalculates score, GET purple/matrix emits 0 SOC sync POSTs", async () => {
  // 1) Unreachable AI endpoint must throw 502 UPSTREAM_UNAVAILABLE, NEVER Grade A+ (100/100)!
  await assert.rejects(
    () =>
      runAiEndpointAudit(
        {},
        { url: "https://user:secret@ai.example.org/v1?api_key=sk-secret123", authorized_scope: true },
        {
          fetchImpl: async () => {
            throw new Error("ECONNREFUSED");
          },
        }
      ),
    /inacessível|UPSTREAM_UNAVAILABLE/i
  );

  // 2) AI Config Audit detects top-level HTTP, cmd /c npx unpinned, GEMINI_API_KEY, HF_TOKEN
  const cfgAudit = runAiConfigAudit({
    config_text: JSON.stringify({
      llm_endpoint: "http://internal-llm.corp.local:8000",
      GEMINI_API_KEY: "AIzaSyD-1234567890abcdefghijklmnopqrstuvwx",
      mcpServers: {
        winServer: {
          command: "cmd",
          args: ["/c", "npx", "-y", "unpinned-mcp-server"],
          env: { HF_TOKEN: "hf_abcdefghijklmnopqrstuvwxyz1234" },
        },
      },
    }),
  });
  const ids = cfgAudit.findings.map((f) => f.id);
  assert.ok(ids.includes("AI-MCP-INSECURE-TRANSPORT"), "Must catch top-level insecure llm_endpoint");
  assert.ok(ids.includes("AI-MCP-SUPPLY-CHAIN"), "Must catch cmd /c npx unpinned package");
  assert.ok(ids.includes("AI-MCP-SECRETS"), "Must catch GEMINI_API_KEY and HF_TOKEN");

  // 3) parseNucleiJson malformed JSON throws VALIDATION_ERROR (HTTP 400, not 500)
  assert.throws(() => parseNucleiJson("{broken json"), /inválido/i);

  // 4) recordFindingRetest recalculates score/grade to 100/A+ when all findings mitigated
  const kv = createMemKv();
  const env = {
    ENV_MODE: "local-demo",
    TI_KV: kv,
    INTERNAL_BRIDGE_SECRET: "bridge-secret-32-bytes-minimum-ok",
  };
  await saveScanHistory(env, {
    scan_id: "scan-retest-v7",
    scan_type: "dast",
    target: "https://app.example.org",
    score: 60,
    grade: "C",
    findings: [
      { id: "DAST-1", finding_uid: "f-1", severity: "critical", title: "SQLi", owasp: "T1190" },
      { id: "DAST-2", finding_uid: "f-2", severity: "high", title: "XSS", owasp: "T1189" },
    ],
    executed_by: "lead",
    executed_at: new Date().toISOString(),
  });
  await recordFindingRetest(env, "scan-retest-v7", { finding_uid: "f-1", status: "mitigated", evidence: "Fixed" }, { subject_id: "lead" });
  const updated = await recordFindingRetest(env, "scan-retest-v7", { finding_uid: "f-2", status: "mitigated", evidence: "Fixed" }, { subject_id: "lead" });
  assert.equal(updated.score, 100, "Mitigating 100% of findings must restore score to 100");
  assert.equal(updated.grade, "A+");

  // 5) GET /api/v1/purple/matrix must NOT trigger POST /api/v2/purple/sync-summary (0 write amplification on GET!)
  let syncPosts = 0;
  env.SOC_SVC = {
    async fetch(req) {
      if (new URL(req.url).pathname === "/api/v2/purple/sync-summary") syncPosts += 1;
      return Response.json({ matrix: [{ rule_id: "SIGMA-03", technique_id: "T1078", framework: "MITRE ATT&CK", name: "Honey", live_detections: 1 }] });
    },
  };
  const pending = [];
  const matRes = await worker.fetch(
    new Request("https://crusader-offence.crusader-ciber.workers.dev/api/v1/purple/matrix", {
      headers: { "X-Crusader-Demo-Actor": "red_team_lead:tester" },
    }),
    env,
    { waitUntil(p) { pending.push(p); } }
  );
  await Promise.allSettled(pending);
  assert.equal(matRes.status, 200);
  assert.equal(syncPosts, 0, "GET /api/v1/purple/matrix must NEVER emit write-amplifying sync POSTs");

  // 6) Verify UI includes STEP_UP_REQUIRED handling and SSO logout cleanup
  const appJs = readFileSync(new URL("../public/offence-app.js", import.meta.url), "utf8");
  assert.ok(appJs.includes('data?.error?.code === "STEP_UP_REQUIRED"'), "UI must handle 403 STEP_UP_REQUIRED");
  assert.ok(appJs.includes("/api/v1/auth/step-up"), "UI must call /api/v1/auth/step-up");
  assert.ok(appJs.includes('el("user-logout-link").addEventListener'), "UI must clear local step-up cookie before SSO logout");
});
