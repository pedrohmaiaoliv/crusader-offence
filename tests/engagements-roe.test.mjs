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

function makeEnv() {
  return {
    ENV_MODE: "production",
    TI_KV: makeMemKv(),
    OPERATOR_ACCESS_KEY: "test-operator-secret-key-32-bytes-minimum",
    AGENT_IMPORT_TOKEN: "test-agent-import-only-token-32-bytes-min",
    PROBE_HMAC_SECRET: "test-probe-hmac-secret-32-bytes-minimum",
    INTERNAL_BRIDGE_SECRET: "test-bridge-hmac-secret-32-bytes-minimum",
  };
}

test("Engagements RoE: strict CIDR/domain scope enforcement, time window, and instant Kill Switch job abortion", async () => {
  const env = makeEnv();
  const opHeaders = { Authorization: `Bearer ${env.OPERATOR_ACCESS_KEY}`, "Content-Type": "application/json" };

  // 1. Public IP in allowed_cidrs MUST be rejected (400)
  const badCidr = await worker.fetch(
    new Request("https://offence.example/api/v1/engagements", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        name: "Invalid Public Scope",
        authorized_by: "CISO",
        allowed_cidrs: ["8.8.8.0/24"],
        duration_hours: 12,
      }),
    }),
    env
  );
  assert.equal(badCidr.status, 400);

  // 2. Create valid Engagement
  const createRes = await worker.fetch(
    new Request("https://offence.example/api/v1/engagements", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        name: "Lab Escritório Autorizado",
        authorized_by: "Pedro (Diretoria TI)",
        allowed_cidrs: ["192.168.15.0/24"],
        allowed_domains: ["crusader-soc.crusader-ciber.workers.dev"],
        duration_hours: 24,
        intensity_profile: "safe_passive",
      }),
    }),
    env
  );
  assert.equal(createRes.status, 201);
  const { engagement } = await createRes.json();
  assert.equal(engagement.effective_status, "active");

  // 3. Out-of-scope CIDR on probe job -> 403 OUT_OF_ROE_SCOPE
  const outCidrJob = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        target: "10.0.0.10",
        engagement_id: engagement.engagement_id,
        authorized_scope: true,
      }),
    }),
    env
  );
  assert.equal(outCidrJob.status, 403);

  // 4. Out-of-scope domain on DAST -> 403 OUT_OF_ROE_SCOPE
  const outDomainDast = await worker.fetch(
    new Request("https://offence.example/api/v1/dast", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        url: "https://other-company.example.com/",
        engagement_id: engagement.engagement_id,
        authorized_scope: true,
      }),
    }),
    env
  );
  assert.equal(outDomainDast.status, 403);

  // 5. In-scope CIDR probe job succeeds (201) and safe_passive caps profile to "fast"
  const okJobRes = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        target: "192.168.15.1-50",
        profile: "deep",
        engagement_id: engagement.engagement_id,
        authorized_scope: true,
      }),
    }),
    env
  );
  assert.equal(okJobRes.status, 201);
  const okJob = await okJobRes.json();
  assert.equal(okJob.profile, "fast");
  assert.equal(okJob.engagement_context.engagement_id, engagement.engagement_id);

  // 6. Activate Kill Switch -> immediately aborts queued job & blocks new jobs & probe poll gets null!
  const ksRes = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engagement.engagement_id}/kill-switch`, {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({ active: true, reason: "Cliente solicitou parada imediata" }),
    }),
    env
  );
  assert.equal(ksRes.status, 200);
  const ksData = await ksRes.json();
  assert.equal(ksData.engagement.effective_status, "killed");
  assert.equal(ksData.aborted_probe_jobs, 1);

  const pollSig = await signProbeHeaders("probe-lab-1", "GET", "/api/v1/probes/poll", "", env.PROBE_HMAC_SECRET);
  const pollRes = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/poll?probe_id=probe-lab-1", { headers: pollSig }),
    env
  );
  assert.equal(pollRes.status, 200);
  const polled = await pollRes.json();
  assert.equal(polled.job, null);

  const blockedAfterKs = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        target: "192.168.15.10",
        engagement_id: engagement.engagement_id,
        authorized_scope: true,
      }),
    }),
    env
  );
  assert.equal(blockedAfterKs.status, 403);

  // 7. Expired engagement rejects new scans (403)
  const pastStart = new Date(Date.now() - 4 * 3600 * 1000).toISOString();
  const pastEnd = new Date(Date.now() - 1 * 3600 * 1000).toISOString();
  const expCreate = await (
    await worker.fetch(
      new Request("https://offence.example/api/v1/engagements", {
        method: "POST",
        headers: opHeaders,
        body: JSON.stringify({
          name: "Janela Expirada",
          authorized_by: "CISO",
          allowed_cidrs: ["192.168.15.0/24"],
          starts_at: pastStart,
          expires_at: pastEnd,
        }),
      }),
      env
    )
  ).json();
  assert.equal(expCreate.engagement.effective_status, "expired");

  const blockedExp = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/jobs", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({
        target: "192.168.15.10",
        engagement_id: expCreate.engagement.engagement_id,
        authorized_scope: true,
      }),
    }),
    env
  );
  assert.equal(blockedExp.status, 403);

  // 8. DELETE while Kill Switch is active MUST be blocked (403); deactivate Kill Switch first, then delete (200)
  const delBlocked = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engagement.engagement_id}`, {
      method: "DELETE",
      headers: opHeaders,
    }),
    env
  );
  assert.equal(delBlocked.status, 403);

  const ksOff = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engagement.engagement_id}/kill-switch`, {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({ active: false, reason: "Fim do teste" }),
    }),
    env
  );
  assert.equal(ksOff.status, 200);

  const delRes = await worker.fetch(
    new Request(`https://offence.example/api/v1/engagements/${engagement.engagement_id}`, {
      method: "DELETE",
      headers: opHeaders,
    }),
    env
  );
  assert.equal(delRes.status, 200);
});
