import assert from "node:assert/strict";
import test from "node:test";
import { runAiConfigAudit } from "../src/ai-audit.mjs";
import { evaluateInternalHosts, matchBannerCves } from "../src/internal-scan.mjs";
import { computeOwnershipTxtRecord } from "../src/ownership.mjs";
import { validatePublicTargetUrl } from "../src/pentest.mjs";

test("Sprint Integridade Offence: SSRF allows public fc*/fd* domains, blocks IPv6 ULA/link-local, AI Auditor parses JSON safely, and Banner->CVE fixes Samba/cross-host FPs", async () => {
  // 1. Public domains starting with fc/fd MUST NOT be blocked by IPv6 ULA check
  assert.equal(validatePublicTargetUrl("https://fcbarcelona.com/").hostname, "fcbarcelona.com");
  assert.equal(validatePublicTargetUrl("https://fdic.gov/").hostname, "fdic.gov");
  assert.throws(() => validatePublicTargetUrl("http://[fc00::1]/"), /SSRF Guardrail/);
  assert.throws(() => validatePublicTargetUrl("http://[fe85::1]/"), /SSRF Guardrail/);

  // 2. Ownership DNS TXT token does NOT depend on OPERATOR_ACCESS_KEY when OWNERSHIP_HMAC_SECRET is set
  const t1 = await computeOwnershipTxtRecord("example.com", {
    OPERATOR_ACCESS_KEY: "key-A-1234567890123456",
    OWNERSHIP_HMAC_SECRET: "dedicated-ownership-secret-32-chars",
  });
  const t2 = await computeOwnershipTxtRecord("example.com", {
    OPERATOR_ACCESS_KEY: "key-B-9999999999999999",
    OWNERSHIP_HMAC_SECRET: "dedicated-ownership-secret-32-chars",
  });
  assert.equal(t1, t2);

  // 3. AI & MCP Auditor: "require_approval": false MUST NOT silence Excessive Agency; secret NEVER leaked; per-server npx pinning
  const audit = runAiConfigAudit({
    target_name: "mcp-test",
    config_text: JSON.stringify({
      mcpServers: {
        pinnedSafe: { command: "npx", args: ["-y", "@org/safe-mcp@1.2.3"], tools: ["read_docs"] },
        unsafeExec: {
          command: "npx",
          args: ["-y", "@org/unpinned-shell"],
          require_approval: false,
          tools: ["shell_exec"],
          env: { AWS_KEY: "AKIAIOSFODNN7EXAMPLE" },
        },
      },
    }),
  });
  assert.equal(audit.parse_mode, "structured_json");
  const ids = new Set(audit.findings.map((f) => f.id));
  assert.ok(ids.has("AI-AGENT-EXCESSIVE-AGENCY"), "require_approval:false must NOT bypass Excessive Agency");
  assert.ok(ids.has("AI-MCP-SUPPLY-CHAIN"), "Pinning 1 server must NOT hide an unpinned sibling server");
  const secFinding = audit.findings.find((f) => f.id === "AI-MCP-SECRETS");
  assert.ok(secFinding);
  assert.equal(secFinding.evidence.includes("AKIAIOSFODNN7EXAMPLE"), false, "Evidence MUST NOT leak raw AKIA key");

  // 4. Samba 3.x MUST NOT map to Windows EternalBlue CVE-2017-0144, and Jenkins 2.426.3 LTS patched MUST NOT match
  assert.equal(matchBannerCves("Samba 3.6.25").some((c) => c.cve_id === "CVE-2017-0144"), false);
  assert.equal(matchBannerCves("Jenkins 2.426.3").some((c) => c.cve_id === "CVE-2024-23897"), false);

  // 5. Cross-host ports (SMB on host A + RDP on host B) MUST NOT create a false lateral-movement chain
  const crossHost = evaluateInternalHosts(
    [
      { ip: "192.168.15.10", open_ports: [{ port: 445, proto: "tcp", service: "SMB" }] },
      { ip: "192.168.15.20", open_ports: [{ port: 3389, proto: "tcp", service: "RDP" }] },
    ],
    "192.168.15.0/24",
    "nmap_xml"
  );
  assert.equal(
    crossHost.attack_chains.some((c) => c.chain_id === "CHAIN-INTERNAL-RANSOMWARE-LATERAL"),
    false,
    "SMB on host A + RDP on host B must not produce a single-host ransomware chain"
  );
});
