import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import worker from "../src/index.mjs";
import { createEngagement, getEngagement, toggleEngagementKillSwitch } from "../src/engagements.mjs";
import { claimNextProbeJob, enqueueProbeJob, listProbes, registerProbeHeartbeat } from "../src/internal-scan.mjs";
import { getPentestReport, listPentestHistory, runDastScan, validatePublicTargetUrl } from "../src/pentest.mjs";
import { generateTotpCode } from "../src/totp.mjs";

function createInMemoryD1() {
  const sqlite = new DatabaseSync(":memory:");
  return {
    raw: sqlite,
    prepare(sql) {
      const stmt = sqlite.prepare(sql);
      return {
        bind(...params) {
          return {
            async run() {
              const info = stmt.run(...params);
              return { success: true, meta: { changes: Number(info.changes || 0) } };
            },
            async first() {
              return stmt.get(...params) ?? null;
            },
            async all() {
              return { results: stmt.all(...params) };
            },
          };
        },
        async run() {
          const info = stmt.run();
          return { success: true, meta: { changes: Number(info.changes || 0) } };
        },
        async first() {
          return stmt.get() ?? null;
        },
        async all() {
          return { results: stmt.all() };
        },
      };
    },
    close() {
      sqlite.close();
    },
  };
}

test("H1-OFF-01: Dedicated D1 (OFFENCE_DB) handles atomic Kill Switch, probe heartbeats (0 KV puts) and atomic job claim", async () => {
  const d1 = createInMemoryD1();
  let kvPuts = 0;
  const env = {
    ENV_MODE: "production",
    OFFENCE_DB: d1,
    TI_KV: {
      async get() { return null; },
      async put() { kvPuts += 1; },
    },
  };
  try {
    const eng = await createEngagement(
      env,
      { name: "H1 LAN Audit", authorized_by: "ciso@corp.local", allowed_cidrs: ["192.168.10.0/24"], duration_hours: 12 },
      { subject_id: "ciso" }
    );
    await registerProbeHeartbeat(env, { probe_id: "probe-1", hostname: "workstation", local_ips: ["192.168.10.5"] });
    const probesOut = await listProbes(env);
    assert.equal(probesOut.probes.length, 1);
    assert.equal(kvPuts, 0, "D1-backed engagements & probe heartbeats must consume 0 KV writes!");

    const job = await enqueueProbeJob(
      env,
      { target: "192.168.10.5", authorized_scope: true, engagement_id: eng.engagement_id },
      { subject_id: "red" }
    );
    const claim1 = await claimNextProbeJob(env, "probe-1");
    const claim2 = await claimNextProbeJob(env, "probe-2");
    assert.equal(claim1.job?.job_id, job.job_id);
    assert.equal(claim2.job, null, "Second concurrent probe must NOT claim an already-running job");

    const ks = await toggleEngagementKillSwitch(env, eng.engagement_id, { active: true, reason: "Emergency stop" }, { subject_id: "ciso" });
    assert.equal(ks.engagement.kill_switch_active, true);
    assert.equal(ks.aborted_probe_jobs, 1);
    const refreshed = await getEngagement(env, eng.engagement_id);
    assert.equal(refreshed.kill_switch_active, true);
  } finally {
    d1.close();
  }
});

test("H1-OFF-02: STEP_UP_REQUIRED error code matches UI contract & shared TOTP namespace prevents cross-email replay", async () => {
  const d1 = createInMemoryD1();
  const env = {
    ENV_MODE: "production",
    OFFENCE_DB: d1,
    OPERATOR_ACCESS_KEY: "super-secret-operator-key-123456",
    SESSION_SIGNING_SECRET: "super-secret-session-signing-key-123456",
    TOTP_MFA_SECRET: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  };
  try {
    // Login without TOTP -> create engagement must return error.code === "STEP_UP_REQUIRED" (HTTP 403)
    const loginRes = await worker.fetch(
      new Request("https://offence.local/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ access_key: env.OPERATOR_ACCESS_KEY, email: "op1@corp.local" }),
      }),
      env
    );
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.get("Set-Cookie").split(";")[0];

    const engRes = await worker.fetch(
      new Request("https://offence.local/api/v1/engagements", {
        method: "POST",
        headers: { "Content-Type": "application/json", Cookie: cookie },
        body: JSON.stringify({ name: "Need 2FA", authorized_by: "ciso", allowed_domains: ["example.com"] }),
      }),
      env
    );
    assert.equal(engRes.status, 403);
    const engJson = await engRes.json();
    assert.equal(engJson.error.code, "STEP_UP_REQUIRED");

    // Login WITH TOTP as op1@corp.local succeeds; replaying SAME code as op2@corp.local MUST fail!
    const code = await generateTotpCode(env.TOTP_MFA_SECRET);
    const okLogin = await worker.fetch(
      new Request("https://offence.local/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ access_key: env.OPERATOR_ACCESS_KEY, email: "op1@corp.local", totp_code: code }),
      }),
      env
    );
    assert.equal(okLogin.status, 200);

    const replayLogin = await worker.fetch(
      new Request("https://offence.local/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ access_key: env.OPERATOR_ACCESS_KEY, email: "op2@corp.local", totp_code: code }),
      }),
      env
    );
    assert.equal(replayLogin.status, 401);
  } finally {
    d1.close();
  }
});

test("H1-OFF-03: SSRF RFC 4291 parity, live CISA KEV hydration via KINGDOM_SVC, and sanitized persisted DAST URL", async () => {
  assert.throws(() => validatePublicTargetUrl("http://[fec0::1]/"), /SSRF/);
  assert.throws(() => validatePublicTargetUrl("http://[2002:c0a8:0101::1]/"), /SSRF/);
  assert.throws(() => validatePublicTargetUrl("http://198.18.0.1/"), /SSRF/);
  assert.throws(() => validatePublicTargetUrl("http://010.0.0.1/"), /SSRF/);

  const d1 = createInMemoryD1();
  let kingdomKevCalls = 0;
  const env = {
    ENV_MODE: "production",
    OFFENCE_DB: d1,
    KINGDOM_SVC: {
      async fetch() {
        kingdomKevCalls += 1;
        return new Response(
          JSON.stringify({
            entries: [["CVE-2024-21762", "2024-02-09", "US", "kev", "Fortinet", "FortiOS", "2024-02-16"]],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      },
    },
  };
  try {
    const report = await runDastScan(
      null,
      env,
      {
        url: "https://admin:topsecret@example.com/app?api_key=sk-live-1234567890&view=1",
        authorized_scope: true,
      },
      {
        authCtx: { subject_id: "red" },
        fetchImpl: async () =>
          new Response("<html><body>CVE-2024-21762 exposed</body></html>", {
            status: 200,
            headers: { "Content-Type": "text/html" },
          }),
      }
    );
    assert.equal(kingdomKevCalls, 1, "loadKevMap must hydrate CISA KEV from KINGDOM_SVC when TI_KV misses");
    assert.ok(!report.target.includes("topsecret"), "Persisted target URL must strip user:pass@ credentials");
    assert.ok(!report.target.includes("sk-live-1234567890"), "Persisted target URL must redact sensitive query params");

    const hist = await listPentestHistory(env);
    assert.equal(hist.scans.length, 1);
    const loaded = await getPentestReport(env, report.scan_id);
    assert.equal(loaded.scan_id, report.scan_id);
  } finally {
    d1.close();
  }
});
