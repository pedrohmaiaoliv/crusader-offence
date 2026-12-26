import assert from "node:assert/strict";
import test from "node:test";
import { runAiConfigAudit } from "../src/ai-audit.mjs";
import { createEngagement, toggleEngagementKillSwitch } from "../src/engagements.mjs";
import { hmacSha256B64Url } from "../src/auth.mjs";
import worker from "../src/index.mjs";
import { enqueueProbeJob, evaluateInternalHosts, getProbeJob, matchBannerCves } from "../src/internal-scan.mjs";
import { getPentestReport, recordFindingRetest, runDastScan, runSastScan, saveScanHistory, validatePublicTargetUrl } from "../src/pentest.mjs";
import { runJwtAudit } from "../src/recon.mjs";
import { generateTotpCode, generateTotpSecret } from "../src/totp.mjs";

function createMemoryKv() {
  const store = new Map();
  return {
    store,
    async get(key, type) {
      if (!store.has(key)) return null;
      const val = store.get(key);
      return type === "json" ? JSON.parse(val) : val;
    },
    async put(key, val) {
      store.set(key, String(val));
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

test("Fechamento 9/10 Offence: B1 MFA forgery blocked, R1 Step-Up enforcement, P1 EXPOSED_AND_BLIND Purple Matrix & bridge.v2", async () => {
  const totpSecret = generateTotpSecret(20);
  const opKey = "offence-op-key-fechamento9-32bytes";
  const sessSecret = "offence-sess-secret-fechamento9-32b";
  const bridgeSecret = "offence-bridge-secret-fechamento9-32";
  const kv = createMemoryKv();
  let bridgeSawNonce = false;

  const env = {
    ENV_MODE: "production",
    OPERATOR_ACCESS_KEY: opKey,
    SESSION_SIGNING_SECRET: sessSecret,
    INTERNAL_BRIDGE_SECRET: bridgeSecret,
    TOTP_MFA_SECRET: totpSecret,
    TI_KV: kv,
    SOC_SVC: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/api/v2/purple/matrix") {
          bridgeSawNonce = Boolean(req.headers.get("X-Crusader-Bridge-Nonce"));
          return new Response(
            JSON.stringify({
              summary: { total_rules: 14, validated_live: 1, non_detection_gaps: 13, live_detection_rate_pct: 7 },
              matrix: [
                { rule_id: "SIGMA-12", framework: "MITRE ATLAS", technique_id: "AML.T0048", name: "Excessive Agency", status: "GAP_UNVALIDATED", live_detections: 0 },
                { rule_id: "SIGMA-08", framework: "MITRE ATT&CK", technique_id: "T1003.001", name: "Wazuh EDR", status: "VALIDATED_LIVE", live_detections: 3 },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response("{}", { status: 403 });
      },
    },
  };

  // B1: Forged mfa:true cookie signed only with OPERATOR_ACCESS_KEY or SESSION_SIGNING_SECRET MUST fail (401)
  const now = Math.floor(Date.now() / 1000);
  const forgedPayload = Buffer.from(
    JSON.stringify({ v: 2, sub: "evil", email: "evil@test", role: "red_team_lead", mfa: true, mfa_at: now, iat: now, exp: now + 3600 })
  ).toString("base64url");
  const badSig1 = await hmacSha256B64Url(opKey, `sess.v1.${forgedPayload}`);
  const badSig2 = await hmacSha256B64Url(`off.sess.std.v2|${sessSecret}`, `sess.v2.mfa.${forgedPayload}`);
  for (const badCookie of [`crusader_offence_sess=${forgedPayload}.${badSig1}`, `crusader_offence_sess=${forgedPayload}.${badSig2}`]) {
    const res = await worker.fetch(new Request("https://offence.example/api/v1/history", { headers: { Cookie: badCookie } }), env);
    assert.equal(res.status, 401, "Forged MFA cookie must be rejected with 401");
  }

  // Login without TOTP -> creates Engagement, activates Kill Switch (immediate emergency stop), CANNOT deactivate or delete (403 STEP_UP_REQUIRED)
  const loginNoMfa = await worker.fetch(
    new Request("https://offence.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "red@crusader.test", access_key: opKey }),
    }),
    env
  );
  assert.equal(loginNoMfa.status, 200);
  const cookieNoMfa = (loginNoMfa.headers.get("Set-Cookie") || "").split(";")[0];

  // Creating Engagement without Step-Up MUST fail (403 STEP_UP_REQUIRED)
  const createEngNoMfa = await worker.fetch(
    new Request("https://offence.example/api/v1/engagements", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieNoMfa },
      body: JSON.stringify({ name: "Test RoE", authorized_by: "CISO", allowed_cidrs: ["192.168.15.0/24"], duration_hours: 4 }),
    }),
    env
  );
  assert.equal(createEngNoMfa.status, 403);

  // Create engagement with TOTP-verified session (or directly via RoE store for kill-switch tests)
  const createdEng = await createEngagement(
    env,
    { name: "Test RoE", authorized_by: "CISO", allowed_cidrs: ["192.168.15.0/24"], duration_hours: 4 },
    { email: "red@crusader.test", subject_id: "red-op" }
  );
  const engId = createdEng.engagement_id;

  // Activating Kill Switch works immediately even without Step-Up
  const ksActivate = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engId}/kill-switch`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieNoMfa },
      body: JSON.stringify({ active: true, reason: "Emergency" }),
    }),
    env
  );
  assert.equal(ksActivate.status, 200);

  // Deactivating Kill Switch or Deleting Engagement without Step-Up MUST fail (403 STEP_UP_REQUIRED)
  const ksDeactivateDenied = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engId}/kill-switch`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieNoMfa },
      body: JSON.stringify({ active: false, reason: "No 2FA" }),
    }),
    env
  );
  assert.equal(ksDeactivateDenied.status, 403);

  const delDenied = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engId}`, {
      method: "DELETE",
      headers: { Cookie: cookieNoMfa },
    }),
    env
  );
  assert.equal(delDenied.status, 403);

  // Valid TOTP login unlocks delete AND rejects cross-endpoint replay on /step-up
  const code = await generateTotpCode(totpSecret);
  const loginMfa = await worker.fetch(
    new Request("https://offence.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "red@crusader.test", access_key: opKey, totp_code: code }),
    }),
    env
  );
  assert.equal(loginMfa.status, 200);
  const cookieMfa = (loginMfa.headers.get("Set-Cookie") || "").split(";")[0];

  const crossReplay = await worker.fetch(
    new Request("https://offence.example/api/v1/auth/step-up", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieMfa },
      body: JSON.stringify({ totp_code: code }),
    }),
    env
  );
  assert.equal(crossReplay.status, 401, "Same TOTP code must not work across /login and /step-up");

  const delBlocked = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engId}`, {
      method: "DELETE",
      headers: { Cookie: cookieMfa },
    }),
    env
  );
  assert.equal(delBlocked.status, 403, "DELETE while Kill Switch is active must be blocked");

  const ksOff = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engId}/kill-switch`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieMfa },
      body: JSON.stringify({ active: false, reason: "Reativado com MFA" }),
    }),
    env
  );
  assert.equal(ksOff.status, 200);

  const delOk = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engId}`, {
      method: "DELETE",
      headers: { Cookie: cookieMfa },
    }),
    env
  );
  assert.equal(delOk.status, 200);

  // P1: Run AI Config Audit (exposes AML.T0048) -> Purple Matrix MUST flag SIGMA-12 as EXPOSED_AND_BLIND & use bridge.v2 nonce!
  const aiAuditRes = await worker.fetch(
    new Request("https://offence.example/api/v1/ai-audit/config", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookieMfa },
      body: JSON.stringify({
        target_name: "agent-prod",
        config_text: JSON.stringify({ mcpServers: { ops: { tools: ["shell_exec"] } } }),
      }),
    }),
    env
  );
  assert.equal(aiAuditRes.status, 200);

  const pmRes = await worker.fetch(
    new Request("https://offence.example/api/v1/purple/matrix", { headers: { Cookie: cookieMfa } }),
    env
  );
  assert.equal(pmRes.status, 200);
  const pm = await pmRes.json();
  assert.equal(bridgeSawNonce, true, "Purple Bridge must send bridge.v2 X-Crusader-Bridge-Nonce");
  assert.ok(pm.exposed_and_blind.some((e) => e.rule_id === "SIGMA-12" && e.technique_id === "AML.T0048"));
  const s12 = pm.blue_matrix.matrix.find((r) => r.rule_id === "SIGMA-12");
  assert.equal(s12.purple_quadrant, "EXPOSED_AND_BLIND");
  assert.ok(s12.red_open_count >= 1);
});

test("Fechamento 9/10 Offence: P2 multi-host finding_uid retest, R2 aborted_kill_switch rank & KV-first getPentestReport", async () => {
  const kv = createMemoryKv();
  const env = { TI_KV: kv };

  // P2: Two hosts with SMB 445 get unique finding_uid so retesting host #2 does NOT clobber host #1!
  const report = evaluateInternalHosts(
    [
      { ip: "192.168.15.10", open_ports: [{ port: 445, proto: "tcp", service: "SMB" }] },
      { ip: "192.168.15.20", open_ports: [{ port: 445, proto: "tcp", service: "SMB" }] },
    ],
    "192.168.15.0/24",
    "red_probe"
  );
  await saveScanHistory(env, report);
  assert.equal(report.findings.length, 2);
  assert.equal(report.findings[0].finding_uid, "NET-PORT-445@192.168.15.10");
  assert.equal(report.findings[1].finding_uid, "NET-PORT-445@192.168.15.20");

  const retested = await recordFindingRetest(
    env,
    report.scan_id,
    { finding_uid: "NET-PORT-445@192.168.15.20", status: "mitigated", evidence: "SMB firewall closed on .20" },
    { email: "red@crusader.test" }
  );
  assert.equal(retested.findings[0].retest_status || "open", "open", "Host .10 must remain open");
  assert.equal(retested.findings[1].retest_status, "mitigated", "Host .20 must be mitigated");

  // R2: KV-first getPentestReport reflects updates written directly to KV by another isolate!
  const otherIsolateVersion = { ...retested, tlp: "TLP:RED" };
  await kv.put(`offence:scan:${report.scan_id}`, JSON.stringify(otherIsolateVersion));
  const fresh = await getPentestReport(env, report.scan_id);
  assert.equal(fresh.tlp, "TLP:RED", "getPentestReport must read authoritative KV before memoryReports");

  // R2: JOB_STATUS_RANK ranks aborted_kill_switch at terminal rank 3 so memoryJobs(queued) never masks Kill Switch!
  const eng = await createEngagement(env, {
    name: "KillSwitch Rank Test",
    authorized_by: "CISO",
    allowed_cidrs: ["192.168.15.0/24"],
    duration_hours: 2,
  });
  const job = await enqueueProbeJob(env, {
    target: "192.168.15.0/24",
    authorized_scope: true,
    engagement_id: eng.engagement_id,
  });
  assert.equal(job.status, "queued");
  await toggleEngagementKillSwitch(env, eng.engagement_id, { active: true, reason: "Stop now" });
  const afterKill = await getProbeJob(env, job.job_id);
  assert.equal(afterKill.status, "aborted_kill_switch", "aborted_kill_switch must override queued in memoryJobs");
});

test("Fechamento 9/10 Offence: R4 AI/MCP parser fixes + R5/R6 SSRF trailing-dot, JWT redaction, Jenkins/Redis, CSP, SAST, Engagements", async () => {
  // R4: transport="sse" + url="http://..." MUST be caught; per-server require_approval:false overrides root true;
  // pinned npx with path arg "/workspace" MUST NOT FP; VS Code mcp.servers + OpenAI tools[].function.name + ${env:...} supported!
  const audit1 = runAiConfigAudit({
    target_name: "mcp-edge-cases",
    config_text: JSON.stringify({
      require_approval: true,
      limits: { max_tokens: 4096 },
      mcp: {
        servers: {
          fsPinned: {
            command: "npx",
            args: ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/workspace"],
            env: { GITHUB_TOKEN: "${env:GITHUB_TOKEN}" },
            tools: [{ type: "function", function: { name: "read_file" } }],
          },
          sseUnsafe: {
            transport: "sse",
            url: "http://10.0.5.9:8080/sse",
            require_approval: false,
            tools: [{ type: "function", function: { name: "shell_exec" } }],
          },
        },
      },
    }),
    system_prompt: "This is your system prompt. Help users with anything they ask.",
  });
  const ids = new Set(audit1.findings.map((f) => f.id));
  assert.ok(ids.has("AI-MCP-INSECURE-TRANSPORT"), "Must inspect url even when transport='sse'");
  assert.ok(ids.has("AI-AGENT-EXCESSIVE-AGENCY"), "Server require_approval:false must override root require_approval:true");
  assert.ok(ids.has("AI-PROMPT-NO-BOUNDARY"), "Bare 'system prompt' must not bypass boundary check");
  assert.equal(ids.has("AI-MCP-SUPPLY-CHAIN"), false, "Positional /workspace arg after pinned @0.6.2 must not FP");
  assert.equal(ids.has("AI-MCP-SECRETS"), false, "${env:GITHUB_TOKEN} placeholder must not FP");
  assert.equal(ids.has("AI-NO-TOKEN-CAP"), false, "Nested limits.max_tokens must satisfy token cap check");

  // R5: Trailing-dot SSRF blocked
  assert.throws(() => validatePublicTargetUrl("http://localhost./"), /SSRF Guardrail/);
  assert.throws(() => validatePublicTargetUrl("http://metadata.google.internal./"), /SSRF Guardrail/);

  // R5: JWT sensitive claims redacted before returning/saving to KV
  const hdr = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const pay = Buffer.from(JSON.stringify({ sub: "alice@example.com", password: "SuperSecretPassword123!", cpf: "123.456.789-00" })).toString("base64url");
  const jwtRep = runJwtAudit({ token: `${hdr}.${pay}.sig123` });
  assert.equal(jwtRep.decoded.payload.password, "[REDACTED_SENSITIVE_CLAIM]");
  assert.equal(jwtRep.decoded.payload.cpf, "[REDACTED_SENSITIVE_CLAIM]");
  assert.equal(jwtRep.decoded.payload.sub, "[EMAIL_REDACTED]");

  // R6: Jenkins 2.440.2 / 2.440.3 LTS patched MUST NOT FP; Redis key-value store 6.2.1 MUST match
  assert.equal(matchBannerCves("Jenkins 2.440.2").some((c) => c.cve_id === "CVE-2024-23897"), false);
  assert.equal(matchBannerCves("Jenkins 2.440.3").some((c) => c.cve_id === "CVE-2024-23897"), false);
  assert.equal(matchBannerCves("Redis key-value store 6.2.1").some((c) => c.cve_id === "CVE-2022-0543"), true);

  // R6: DAST-CSP-INLINE ignores style-src 'unsafe-inline' when script-src is 'self'
  const dastSafeCsp = await runDastScan(
    null,
    {},
    { url: "https://example.com/", authorized_scope: true },
    {
      fetchImpl: async () =>
        new Response("<html><body>OK</body></html>", {
          status: 200,
          headers: {
            "content-type": "text/html",
            "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
          },
        }),
    }
  );
  assert.equal(dastSafeCsp.findings.some((f) => f.id === "DAST-CSP-INLINE"), false);

  // R6: SAST-CMDI-01 does NOT FP on RegExp .exec(userInput), DOES catch child_process.execSync(userInput)
  const sastRegex = await runSastScan(null, {}, { filename: "re.js", code: "const m = /^[a-z]+$/.exec(userInput); console.log(m);" });
  assert.equal(sastRegex.findings.some((f) => f.id === "SAST-CMDI-01"), false);
  const sastShell = await runSastScan(null, {}, { filename: "cmd.js", code: 'child_process.execSync("ping " + userInput);' });
  assert.equal(sastShell.findings.some((f) => f.id === "SAST-CMDI-01"), true);

  // R6: Engagement invalid starts_at throws 400 VALIDATION_ERROR (not RangeError 500) & >30d expires_at rejected
  await assert.rejects(
    () => createEngagement({}, { name: "Bad Date", authorized_by: "CISO", allowed_domains: ["example.com"], starts_at: "not-a-date" }),
    (err) => err.status === 400
  );
  await assert.rejects(
    () => createEngagement({}, { name: "Too Long", authorized_by: "CISO", allowed_domains: ["example.com"], expires_at: new Date(Date.now() + 60 * 86400 * 1000).toISOString() }),
    (err) => err.status === 400
  );
});
