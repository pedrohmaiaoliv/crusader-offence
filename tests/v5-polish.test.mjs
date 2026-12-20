import assert from "node:assert/strict";
import test from "node:test";
import worker from "../src/index.mjs";
import { runAiConfigAudit, runAiEndpointAudit } from "../src/ai-audit.mjs";
import { signProbeHeaders } from "../src/auth.mjs";
import {
  assertEngagementAllowsTarget,
  assertNoActiveKillSwitchForTarget,
  createEngagement,
  toggleEngagementKillSwitch,
} from "../src/engagements.mjs";
import { claimNextProbeJob, enqueueProbeJob } from "../src/internal-scan.mjs";
import { computeOwnershipTxtRecord } from "../src/ownership.mjs";
import { runDastScan, saveScanHistory, recordFindingRetest, listPentestHistory } from "../src/pentest.mjs";
import { generateTotpCode } from "../src/totp.mjs";

function createMemKv() {
  const map = new Map();
  return {
    async get(k, type = "text") {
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

test("ALTO-1 & ALTO-2: Kill Switch blocks AI endpoint audit without engagement_id and normalizes host:port / trailing slash", async () => {
  const env = { TI_KV: createMemKv() };
  const eng = await createEngagement(env, {
    name: "Prod AI Scope",
    authorized_by: "CISO",
    allowed_domains: ["blocked.example.com"],
    duration_hours: 12,
  });
  await toggleEngagementKillSwitch(env, eng.engagement_id, { active: true, reason: "Incidente P1" });

  // Trailing slash, explicit port, trailing dot MUST ALL be blocked
  for (const variant of [
    "blocked.example.com/",
    "blocked.example.com:443",
    "blocked.example.com.",
    "https://blocked.example.com:8443/v1/models",
  ]) {
    await assert.rejects(
      () => assertNoActiveKillSwitchForTarget(env, { kind: "domain", target: variant }),
      /KILL_SWITCH_ACTIVE/i,
      `Variant '${variant}' must be blocked by Kill Switch`
    );
  }

  // runAiEndpointAudit without engagement_id must be blocked by Kill Switch BEFORE any network fetch!
  let fetched = false;
  await assert.rejects(
    () =>
      runAiEndpointAudit(
        env,
        { url: "https://blocked.example.com/v1/models", authorized_scope: true },
        {
          fetchImpl: async () => {
            fetched = true;
            return new Response("ok", { status: 200 });
          },
        }
      ),
    /KILL_SWITCH_ACTIVE/i
  );
  assert.equal(fetched, false, "Kill Switch must block before issuing any fetch");

  // Also verify assertEngagementAllowsTarget normalizes domain:port/path when active
  await toggleEngagementKillSwitch(env, eng.engagement_id, { active: false, reason: "Retomado" });
  const ok = await assertEngagementAllowsTarget(env, eng.engagement_id, {
    kind: "domain",
    target: "blocked.example.com:443/",
  });
  assert.equal(ok.engagement_id, eng.engagement_id);
});

test("ALTO-3: /api/v1/auth/step-up works without OPERATOR_ACCESS_KEY (e.g. CF Access SSO / local-demo)", async () => {
  const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
  const env = {
    TI_KV: createMemKv(),
    ENV_MODE: "local-demo",
    SESSION_SIGNING_SECRET: "dedicated-offence-session-secret-32-chars",
    TOTP_MFA_SECRET: totpSecret,
    // Intentionally NO OPERATOR_ACCESS_KEY!
  };
  const code = await generateTotpCode(totpSecret);
  const res = await worker.fetch(
    new Request("https://offence.local/api/v1/auth/step-up", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Crusader-Demo-Actor": "ciso:pedro",
      },
      body: JSON.stringify({ totp_code: code }),
    }),
    env
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.mfa_verified, true);
  assert.ok(res.headers.get("Set-Cookie"));
});

test("MEDIO-1: Purple Matrix offline emits 0 false UNCOVERED_BY_SIGMA, never collapses ATT&CK siblings, and respects retest mitigation", async () => {
  const kv = createMemKv();
  const envOffline = {
    TI_KV: kv,
    ENV_MODE: "local-demo",
    // No SOC_SVC -> bridge offline
  };
  await saveScanHistory(envOffline, {
    scan_id: "scan-v5-purple",
    scan_type: "internal",
    target: "10.0.0.1",
    score: 50,
    grade: "D",
    findings: [
      {
        id: "FIND-SIBLING",
        finding_uid: "FIND-SIBLING#1",
        severity: "high",
        owasp: "MITRE T1078.001 Default Accounts",
        title: "Default credentials exposed",
        retest_status: "open",
      },
      {
        id: "FIND-MITIGATED",
        finding_uid: "FIND-MITIGATED#1",
        severity: "critical",
        owasp: "MITRE T1190",
        title: "SQL Injection fixed",
        retest_status: "mitigated",
      },
    ],
    attack_chains: [
      {
        chain_id: "CHAIN-1",
        severity: "critical",
        mitre: "T1190 → T1059",
        title: "RCE chain from SQLi",
      },
    ],
    executed_at: new Date().toISOString(),
  });

  // 1. Offline SOC_SVC must NOT fabricate exposed_and_blind
  const offlineRes = await worker.fetch(
    new Request("https://offence.local/api/v1/purple/matrix", {
      headers: { "X-Crusader-Demo-Actor": "ciso:pedro" },
    }),
    envOffline
  );
  assert.equal(offlineRes.status, 200);
  const offlineJson = await offlineRes.json();
  assert.equal(offlineJson.bridge_status, "unavailable");
  assert.equal(offlineJson.exposed_and_blind.length, 0);

  // 2. Online SOC_SVC with SIGMA-06 covering ONLY T1078.004 (Cloud Accounts) and SIGMA-10 covering T1190
  const envOnline = {
    ...envOffline,
    SOC_SVC: {
      async fetch() {
        return new Response(
          JSON.stringify({
            summary: { total_rules: 2, validated_live: 1, live_detection_rate_pct: 50, non_detection_gaps: 1 },
            matrix: [
              { rule_id: "SIGMA-06", framework: "MITRE ATT&CK", technique_id: "T1078.004", name: "Cloud Valid Accounts", status: "VALIDATED_LIVE", live_detections: 3 },
              { rule_id: "SIGMA-10", framework: "MITRE ATT&CK", technique_id: "T1190", name: "Critical CVE", status: "GAP_UNVALIDATED", live_detections: 0 },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      },
    },
  };
  const onlineRes = await worker.fetch(
    new Request("https://offence.local/api/v1/purple/matrix", {
      headers: { "X-Crusader-Demo-Actor": "ciso:pedro" },
    }),
    envOnline
  );
  assert.equal(onlineRes.status, 200);
  const onlineJson = await onlineRes.json();
  const sigma06 = onlineJson.blue_matrix.matrix.find((r) => r.rule_id === "SIGMA-06");
  const sigma10 = onlineJson.blue_matrix.matrix.find((r) => r.rule_id === "SIGMA-10");
  // T1078.001 MUST NOT falsely match sibling T1078.004!
  assert.equal(sigma06.red_exposed_count, 0, "Sibling T1078.001 must NOT collapse into T1078.004");
  assert.ok(
    onlineJson.exposed_and_blind.some((x) => x.technique_id === "T1078.001" && x.status === "UNCOVERED_BY_SIGMA"),
    "T1078.001 should surface as UNCOVERED_BY_SIGMA"
  );
  // T1190 was mitigated in findings — chain must NOT re-open it!
  assert.equal(sigma10.red_open_count, 0, "Mitigated T1190 must stay open=0 despite attack_chains entry");
});

test("MEDIO-2: Kill Switch aborts unbound queued probe jobs overlapping CIDR and claimNextProbeJob blocks dispatch", async () => {
  const env = { TI_KV: createMemKv() };
  const eng = await createEngagement(env, {
    name: "LAN 50",
    authorized_by: "CISO",
    allowed_cidrs: ["192.168.50.0/24"],
    duration_hours: 12,
  });

  // Enqueue unbound job (no engagement_id) inside 192.168.50.0/24
  const job = await enqueueProbeJob(env, {
    target: "192.168.50.10",
    profile: "quick",
    authorized_scope: true,
  });
  assert.equal(job.status, "queued");

  // Activating Kill Switch on LAN 50 must immediately abort the unbound job too
  const ksRes = await toggleEngagementKillSwitch(env, eng.engagement_id, { active: true, reason: "Emergency stop" });
  assert.equal(ksRes.aborted_probe_jobs, 1);

  // Also test race condition where an unbound job sits queued in KV when Kill Switch is active: claimNextProbeJob must abort it
  const orphanJob = {
    job_id: "job-orphan-ks",
    probe_id: "any",
    engagement_id: null,
    target: "192.168.50.25",
    profile: "quick",
    status: "queued",
    created_at: new Date().toISOString(),
  };
  await env.TI_KV.put(`offence:job:${orphanJob.job_id}`, JSON.stringify(orphanJob));
  await env.TI_KV.put("offence:probe_jobs:v1", JSON.stringify([orphanJob]));

  const claimed = await claimNextProbeJob(env, "probe-test");
  assert.equal(claimed.job, null, "claimNextProbeJob must NOT dispatch unbound job overlapping active Kill Switch");
  const persisted = await env.TI_KV.get(`offence:job:${orphanJob.job_id}`, "json");
  assert.equal(persisted.status, "aborted_kill_switch");
});

test("MEDIO-3: DAST blocks cross-domain redirect to unverified domain when REQUIRE_DNS_TXT_OWNERSHIP=true", async () => {
  const kv = createMemKv();
  const env = { TI_KV: kv, ENV_MODE: "local-demo", REQUIRE_DNS_TXT_OWNERSHIP: "true" };
  const verifiedToken = await computeOwnershipTxtRecord("verified.example.com", env);
  // Mark verified.example.com as DNS-TXT verified in KV
  await kv.put(
    "offence:verified_domain:verified.example.com",
    JSON.stringify({ hostname: "verified.example.com", verified: true, token: verifiedToken, verified_at: new Date().toISOString() })
  );

  await assert.rejects(
    () =>
      runDastScan(
        null,
        env,
        { url: "https://verified.example.com/start", authorized_scope: true },
        {
          fetchImpl: async (u) => {
            if (String(u).startsWith("https://verified.example.com")) {
              return new Response(null, {
                status: 302,
                headers: { Location: "https://unverified-thirdparty.example.org/secret" },
              });
            }
            return new Response("should never reach", { status: 200 });
          },
        }
      ),
    /posse do domínio 'unverified-thirdparty\.example\.org' não verificada/i
  );
});

test("MEDIO-4 & H2: Malformed probe JSON returns 400, npx -- & non-JSON localhost.evil.com caught, mitigated findings excluded from open counts", async () => {
  const probeSecret = "probe-hmac-secret-at-least-32-chars";
  const env = { TI_KV: createMemKv(), PROBE_HMAC_SECRET: probeSecret };
  const badBody = "{malformed-json";
  const sigHeaders = await signProbeHeaders("probe-1", "POST", "/api/v1/probes/register", badBody, probeSecret);
  const badRes = await worker.fetch(
    new Request("https://offence.local/api/v1/probes/register", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...sigHeaders },
      body: badBody,
    }),
    env
  );
  assert.equal(badRes.status, 400);

  // AI Config Audit: npx -y -- unpinned-pkg & non-JSON http://localhost.evil.com
  const npxRep = runAiConfigAudit({
    config_text: JSON.stringify({
      mcpServers: {
        s1: { command: "npx", args: ["-y", "--", "mcp-unpinned-pkg"], max_tokens: 500 },
      },
    }),
  });
  assert.ok(npxRep.findings.some((f) => f.id === "AI-MCP-SUPPLY-CHAIN"));

  const textRep = runAiConfigAudit({
    config_text: "not-json transport = http://localhost.evil.com:8080/mcp max_tokens: 100",
  });
  assert.ok(textRep.findings.some((f) => f.id === "AI-MCP-INSECURE-TRANSPORT"));

  // H2: Mitigating a critical finding drops critical_count in history from 1 -> 0
  await saveScanHistory(env, {
    scan_id: "scan-h2-retest",
    scan_type: "sast",
    target: "app.js",
    score: 75,
    grade: "B",
    findings: [{ id: "SAST-1", finding_uid: "SAST-1#1", severity: "critical", title: "SQLi" }],
    executed_at: new Date().toISOString(),
  });
  let hist = await listPentestHistory(env);
  assert.equal(hist.scans.find((s) => s.scan_id === "scan-h2-retest").critical_count, 1);

  await recordFindingRetest(env, "scan-h2-retest", { finding_uid: "SAST-1#1", status: "mitigated", evidence: "Parameterized" });
  hist = await listPentestHistory(env);
  assert.equal(hist.scans.find((s) => s.scan_id === "scan-h2-retest").critical_count, 0);
});
