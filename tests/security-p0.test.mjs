import assert from "node:assert/strict";
import test from "node:test";
import { signProbeHeaders } from "../src/auth.mjs";
import worker from "../src/index.mjs";

function makeMemKv() {
  const m = new Map();
  return {
    async get(k, type = "text") {
      if (!m.has(k)) return null;
      const v = m.get(k);
      return type === "json" ? JSON.parse(v) : v;
    },
    async put(k, v) {
      m.set(k, typeof v === "string" ? v : JSON.stringify(v));
    },
  };
}

function makeProdEnv() {
  return {
    ENV_MODE: "production",
    TI_KV: makeMemKv(),
    OPERATOR_ACCESS_KEY: "test-operator-secret-key-32-bytes-minimum",
    SESSION_SIGNING_SECRET: "test-session-signing-secret-32-bytes-min!",
    AGENT_IMPORT_TOKEN: "test-agent-import-only-token-32-bytes-min",
    PROBE_HMAC_SECRET: "test-probe-hmac-secret-32-bytes-minimum",
    INTERNAL_BRIDGE_SECRET: "test-bridge-hmac-secret-32-bytes-minimum",
  };
}

test("P0-1: Production mode blocks unauthenticated API calls and spoofed email/demo headers with 401", async () => {
  const env = makeProdEnv();

  const r1 = await worker.fetch(new Request("https://offence.example/api/v1/probes"), env);
  assert.equal(r1.status, 401);

  const r2 = await worker.fetch(
    new Request("https://offence.example/api/v1/dast", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Crusader-Demo-Actor": "red_team:attacker",
        "Cf-Access-Authenticated-User-Email": "spoofed@evil.com",
      },
      body: JSON.stringify({ url: "https://example.com", authorized_scope: true }),
    }),
    env
  );
  assert.equal(r2.status, 401);
});

test("P0-1: Operator login mints HttpOnly SameSite=Strict cookie and unlocks authenticated endpoints", async () => {
  const env = makeProdEnv();

  const badLogin = await worker.fetch(
    new Request("https://offence.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "ops@crusader.test", access_key: "wrong-key" }),
    }),
    env
  );
  assert.equal(badLogin.status, 401);

  const okLogin = await worker.fetch(
    new Request("https://offence.example/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "ops@crusader.test", access_key: env.OPERATOR_ACCESS_KEY }),
    }),
    env
  );
  assert.equal(okLogin.status, 200);
  const setCookie = okLogin.headers.get("Set-Cookie") || "";
  assert.match(setCookie, /HttpOnly/i);
  assert.match(setCookie, /SameSite=Strict/i);
  assert.match(setCookie, /Secure/i);
  const cookiePair = setCookie.split(";")[0];

  const probesRes = await worker.fetch(
    new Request("https://offence.example/api/v1/probes", { headers: { Cookie: cookiePair } }),
    env
  );
  assert.equal(probesRes.status, 200);
});

test("P0-2: Red Probe routes enforce HMAC-SHA256 signature, strict job state/ownership, and reject remote 127.0.0.1", async () => {
  const env = makeProdEnv();
  const opHeaders = { Authorization: `Bearer ${env.OPERATOR_ACCESS_KEY}`, "Content-Type": "application/json" };

  // Unsigned probe register rejected
  const unauthReg = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ probe_id: "probe-rogue" }),
    }),
    env
  );
  assert.equal(unauthReg.status, 401);

  // Remote loopback job rejected
  const loopbackJob = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({ target: "127.0.0.1", authorized_scope: true }),
    }),
    env
  );
  assert.equal(loopbackJob.status, 400);

  // Enqueue valid RFC1918 job as authenticated operator
  const okJobRes = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({ target: "192.168.1.0/24", authorized_scope: true }),
    }),
    env
  );
  assert.equal(okJobRes.status, 201);
  const job = await okJobRes.json();

  // Signed probe-alpha claims job
  const pollSig = await signProbeHeaders("probe-alpha", "GET", "/api/v1/probes/poll", "", env.PROBE_HMAC_SECRET);
  const pollRes = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/poll?probe_id=probe-alpha", { headers: pollSig }),
    env
  );
  assert.equal(pollRes.status, 200);
  const claimed = await pollRes.json();
  assert.equal(claimed.job.job_id, job.job_id);

  // Different signed probe-beta tries to hijack result submission -> 403!
  const resultBody = JSON.stringify({ subnet: "192.168.1.0/24", hosts: [] });
  const hijackSig = await signProbeHeaders("probe-beta", "POST", `/api/v1/probes/jobs/${job.job_id}/result`, resultBody, env.PROBE_HMAC_SECRET);
  const hijackRes = await worker.fetch(
    new Request(`https://offence.example/api/v1/probes/jobs/${job.job_id}/result`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...hijackSig },
      body: resultBody,
    }),
    env
  );
  assert.equal(hijackRes.status, 403);

  // Original probe-alpha completes job -> 200!
  const alphaSig = await signProbeHeaders("probe-alpha", "POST", `/api/v1/probes/jobs/${job.job_id}/result`, resultBody, env.PROBE_HMAC_SECRET);
  const okComplete = await worker.fetch(
    new Request(`https://offence.example/api/v1/probes/jobs/${job.job_id}/result`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...alphaSig },
      body: resultBody,
    }),
    env
  );
  assert.equal(okComplete.status, 200);
});

test("P0-3: AGENT_IMPORT_TOKEN works ONLY on /api/v1/internal/import and is denied (401) on DAST, probes & promote-grc", async () => {
  const env = makeProdEnv();
  const agentHdrs = { "Content-Type": "application/json", Authorization: `Bearer ${env.AGENT_IMPORT_TOKEN}` };

  // Allowed on /api/v1/internal/import
  const okImp = await worker.fetch(
    new Request("https://offence.example/api/v1/internal/import", {
      method: "POST",
      headers: agentHdrs,
      body: JSON.stringify({ subnet: "192.168.1.0/24", hosts: [{ ip: "192.168.1.10", open_ports: [{ port: 6379, proto: "tcp", service: "redis" }] }] }),
    }),
    env
  );
  assert.equal(okImp.status, 200);

  // Denied on /api/v1/dast, /api/v1/probes, /api/v1/promote-grc
  const denyProbes = await worker.fetch(new Request("https://offence.example/api/v1/probes", { headers: agentHdrs }), env);
  assert.equal(denyProbes.status, 401);

  const denyDast = await worker.fetch(
    new Request("https://offence.example/api/v1/dast", {
      method: "POST",
      headers: agentHdrs,
      body: JSON.stringify({ url: "https://example.com", authorized_scope: true }),
    }),
    env
  );
  assert.equal(denyDast.status, 401);

  const denyBridge = await worker.fetch(
    new Request("https://offence.example/api/v1/promote-grc", {
      method: "POST",
      headers: agentHdrs,
      body: JSON.stringify({ title: "lateral attempt", severity: "high" }),
    }),
    env
  );
  assert.equal(denyBridge.status, 401);
});
