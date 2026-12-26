import assert from "node:assert/strict";
import test from "node:test";
import { signProbeHeaders } from "../src/auth.mjs";
import worker from "../src/index.mjs";
import { evaluateInternalHosts, matchBannerCves } from "../src/internal-scan.mjs";
import { computeOwnershipTxtRecord, getDomainOwnershipStatus, verifyDomainOwnershipDnsTxt } from "../src/ownership.mjs";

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

function makeEnv(extra = {}) {
  return {
    ENV_MODE: "production",
    TI_KV: makeMemKv(),
    OPERATOR_ACCESS_KEY: "test-operator-secret-key-32-bytes-minimum",
    AGENT_IMPORT_TOKEN: "test-agent-import-only-token-32-bytes-min",
    PROBE_HMAC_SECRET: "test-probe-hmac-secret-32-bytes-minimum",
    INTERNAL_BRIDGE_SECRET: "test-bridge-hmac-secret-32-bytes-minimum",
    ...extra,
  };
}

test("Onda 3 Offence: Probe HMAC v2 includes anti-replay nonce and rejects exact replay with 401", async () => {
  const env = makeEnv();
  const body = JSON.stringify({ probe_id: "probe-nonce-test", hostname: "lan-sensor", has_nmap: true });
  const headers = await signProbeHeaders(
    "probe-nonce-test",
    "POST",
    "/api/v1/probes/register",
    body,
    env.PROBE_HMAC_SECRET
  );
  assert.ok(headers["X-Crusader-Probe-Nonce"]);

  const first = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/register", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body,
    }),
    env
  );
  assert.equal(first.status, 200);

  // Replaying the exact same signed request (same nonce) within the 90s window MUST fail with 401!
  const replay = await worker.fetch(
    new Request("https://offence.example/api/v1/probes/register", {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body,
    }),
    env
  );
  assert.equal(replay.status, 401);
});

test("Onda 3 Offence: DNS TXT Ownership Verification via DoH & strict DAST gate", async () => {
  const env = makeEnv({
    REQUIRE_DNS_TXT_OWNERSHIP: "true",
    OWNERSHIP_HMAC_SECRET: "test-ownership-hmac-secret-1234567890",
  });

  // 1. Owned suite domain is pre-authorized
  const ownSuite = await getDomainOwnershipStatus(env, "https://crusader-soc.crusader-ciber.workers.dev/");
  assert.equal(ownSuite.verified, true);
  assert.equal(ownSuite.method, "crusader_suite_owned");

  // 2. External unverified domain is rejected when REQUIRE_DNS_TXT_OWNERSHIP=true
  const opHeaders = { Authorization: `Bearer ${env.OPERATOR_ACCESS_KEY}`, "Content-Type": "application/json" };
  const blockedDast = await worker.fetch(
    new Request("https://offence.example/api/v1/dast", {
      method: "POST",
      headers: opHeaders,
      body: JSON.stringify({ url: "https://client-portal.example.com/", authorized_scope: true }),
    }),
    env
  );
  assert.equal(blockedDast.status, 403);

  // 3. Verify ownership via mocked DoH returning matching TXT record -> caches verification in KV
  const expectedTxt = await computeOwnershipTxtRecord("client-portal.example.com", env);
  const mockDoh = async () =>
    new Response(
      JSON.stringify({
        Status: 0,
        Answer: [{ type: 16, data: `"${expectedTxt}"` }],
      }),
      { status: 200, headers: { "Content-Type": "application/dns-json" } }
    );

  const verified = await verifyDomainOwnershipDnsTxt(env, "https://client-portal.example.com", {
    fetchImpl: mockDoh,
    actorId: "red-lead",
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.method, "dns_txt_verified");

  const statusAfter = await getDomainOwnershipStatus(env, "client-portal.example.com");
  assert.equal(statusAfter.verified, true);
  assert.equal(statusAfter.method, "dns_txt_verified");
});

test("Onda 3 Offence: Real Banner -> CVE & CISA KEV matcher identifies regreSSHion, Apache 2.4.49, and Jenkins", () => {
  const sshHits = matchBannerCves("SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3");
  assert.ok(sshHits.some((h) => h.cve_id === "CVE-2024-6387"));

  const apacheHits = matchBannerCves("Apache/2.4.49 (Unix)");
  assert.ok(apacheHits.some((h) => h.cve_id === "CVE-2021-41773" && h.cisa_kev === true));

  const report = evaluateInternalHosts(
    [
      {
        ip: "192.168.15.40",
        hostname: "app-srv-01",
        open_ports: [
          { port: 22, proto: "tcp", service: "ssh", banner: "OpenSSH 9.6p1" },
          { port: 8080, proto: "tcp", service: "http", banner: "Jenkins 2.440" },
        ],
      },
    ],
    "192.168.15.40",
    "nmap_xml"
  );
  assert.ok(report.findings.some((f) => f.cve_id === "CVE-2024-6387"));
  assert.ok(report.findings.some((f) => f.cve_id === "CVE-2024-23897" && f.cisa_kev === true));
});
