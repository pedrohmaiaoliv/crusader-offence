import assert from "node:assert/strict";
import test from "node:test";
import worker from "../src/index.mjs";
import { generateTotpCode, generateTotpSecret } from "../src/totp.mjs";

function createMemoryKv() {
  const store = new Map();
  return {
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

test("Onda 5 Offence: Native TOTP Step-Up MFA, Retest + TLP lifecycle (with PII redaction) & Live Purple Matrix Bridge", async () => {
  const totpSecret = generateTotpSecret(20);
  const opKey = "test-offence-op-key-32-bytes-onda5";
  const bridgeSecret = "test-offence-bridge-32-bytes-onda5";
  let socBridgeCalled = false;

  const env = {
    ENV_MODE: "production",
    OPERATOR_ACCESS_KEY: opKey,
    SESSION_SIGNING_SECRET: "test-offence-sess-secret-32-bytes!",
    TOTP_MFA_SECRET: totpSecret,
    INTERNAL_BRIDGE_SECRET: bridgeSecret,
    TI_KV: createMemoryKv(),
    SOC_SVC: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/api/v2/purple/matrix" && req.headers.get("X-Crusader-Bridge-Sig")) {
          socBridgeCalled = true;
          return new Response(
            JSON.stringify({
              summary: { total_rules: 14, validated_live: 3, non_detection_gaps: 11, live_detection_rate_pct: 21 },
              matrix: [{ rule_id: "SIGMA-08", technique_id: "T1003.001", status: "VALIDATED_LIVE", live_detections: 2 }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response("{}", { status: 403 });
      },
    },
  };

  // 1. Login WITH valid TOTP code -> mfa_verified=true, exact replay rejected (401)
  const code = await generateTotpCode(totpSecret);
  const loginRes = await worker.fetch(
    new Request("https://offence.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "red@crusader.test", access_key: opKey, totp_code: code }),
    }),
    env
  );
  assert.equal(loginRes.status, 200);
  const lJson = await loginRes.json();
  assert.equal(lJson.mfa_verified, true);
  assert.equal(lJson.step_up_method, "totp_rfc6238");
  const cookie = (loginRes.headers.get("Set-Cookie") || "").split(";")[0];

  const replayLogin = await worker.fetch(
    new Request("https://offence.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "red@crusader.test", access_key: opKey, totp_code: code }),
    }),
    env
  );
  assert.equal(replayLogin.status, 401);

  const meRes = await worker.fetch(
    new Request("https://offence.example/api/v1/me", { headers: { Cookie: cookie } }),
    env
  );
  const me = await meRes.json();
  assert.equal(me.mfa_verified, true);
  assert.equal(me.totp_configured, true);

  // 2. Run a SAST scan, then register a Retest + TLP classification change
  const sastRes = await worker.fetch(
    new Request("https://offence.example/api/v1/sast", {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ filename: "app.js", code: "eval(userInput);" }),
    }),
    env
  );
  assert.equal(sastRes.status, 200);
  const report = await sastRes.json();
  assert.ok(report.scan_id);
  const firstFindingId = report.findings[0].id;

  const retestRes = await worker.fetch(
    new Request(`https://offence.example/api/v1/history/${report.scan_id}/retest`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        finding_id: firstFindingId,
        status: "mitigated",
        tlp: "TLP:RED",
        evidence: "Removed eval and rotated AKIAIOSFODNN7EXAMPLE",
      }),
    }),
    env
  );
  assert.equal(retestRes.status, 200);
  const rtJson = await retestRes.json();
  assert.equal(rtJson.report.tlp, "TLP:RED");
  assert.equal(rtJson.report.retest_summary.mitigated, 1);
  assert.equal(rtJson.report.findings[0].retest_status, "mitigated");
  assert.equal(rtJson.report.findings[0].retest_evidence.includes("AKIAIOSFODNN7EXAMPLE"), false);

  const badTlp = await worker.fetch(
    new Request(`https://offence.example/api/v1/history/${report.scan_id}/tlp`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ tlp: "TLP:INVALID" }),
    }),
    env
  );
  assert.equal(badTlp.status, 400);

  // 3. Purple Matrix calls SOC_SVC with signed HMAC headers and merges Red retest counts + Blue metrics
  const pmRes = await worker.fetch(
    new Request("https://offence.example/api/v1/purple/matrix", { headers: { Cookie: cookie } }),
    env
  );
  assert.equal(pmRes.status, 200);
  const pm = await pmRes.json();
  assert.equal(socBridgeCalled, true);
  assert.equal(pm.bridge_status, "connected");
  assert.equal(pm.red_summary.mitigated_findings, 1);
  assert.equal(pm.blue_matrix.summary.validated_live, 3);
});
