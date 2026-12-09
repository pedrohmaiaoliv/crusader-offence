import assert from "node:assert/strict";
import net from "node:net";
import test from "node:test";
import { expandTargetHosts, runLiveLocalPortScan } from "../scripts/local-server.mjs";
import { buildInternalAgentScript, parseNmapXml, parseNucleiJson, runInternalImport } from "../src/internal-scan.mjs";
import { runJwtAudit } from "../src/recon.mjs";

test("Internal Network Pentest: Nmap XML parser, critical port detection, outdated banners, and Lateral Movement Attack Chains", () => {
  const rep = runInternalImport({ generate_sample: true });
  assert.equal(rep.scan_type, "internal");
  assert.equal(rep.hosts_scanned, 4);
  assert.equal(rep.total_open_ports, 10);
  assert.ok(rep.findings.some((f) => f.id === "NET-PORT-445"));
  assert.ok(rep.findings.some((f) => f.id === "NET-PORT-2375" && f.severity === "critical"));
  assert.ok(rep.findings.some((f) => f.id === "NET-PORT-6379" && f.severity === "critical"));
  assert.ok(rep.findings.some((f) => f.id === "NET-OUTDATED-BANNER-22"));
  const chainIds = new Set(rep.attack_chains.map((c) => c.chain_id));
  assert.ok(chainIds.has("CHAIN-INTERNAL-RANSOMWARE-LATERAL"));
  assert.ok(chainIds.has("CHAIN-INTERNAL-CONTAINER-ESCAPE"));
  assert.ok(chainIds.has("CHAIN-INTERNAL-DATA-EXFIL"));
  assert.ok(chainIds.has("CHAIN-INTERNAL-CLEARTEXT-SNIFF"));
});

test("Nuclei JSONL import parses severity, template ID, and matched host", () => {
  const sample = JSON.stringify({
    "template-id": "cve-2024-3094",
    "matched-at": "https://intranet.corp.local",
    info: { name: "Exposed Admin Panel", severity: "high" },
  });
  const findings = parseNucleiJson(sample);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, "high");
  assert.ok(findings[0].id.includes("CVE-2024-3094"));
});

test("Internal Port Scanner Agent generator produces safe Windows PowerShell & Linux Python scripts", () => {
  const ps = buildInternalAgentScript("windows", "https://crusader-offence.crusader-ciber.workers.dev", "192.168.15.10");
  assert.ok(ps.includes("TcpClient"));
  assert.ok(ps.includes("192.168.15.10"));
  const py = buildInternalAgentScript("linux", "https://crusader-offence.crusader-ciber.workers.dev", "10.0.0.5");
  assert.ok(py.includes("socket.socket"));
  assert.ok(py.includes("10.0.0.5"));
});

test("JWT Security Auditor catches alg=none, missing exp, kid path traversal, and sensitive claims + composes Auth Bypass chain", () => {
  const b64u = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const badJwt = `${b64u({ alg: "none", typ: "JWT", kid: "../../etc/passwd" })}.${b64u({ sub: "admin", cpf: "111.222.333-44" })}.`;
  const rep = runJwtAudit({ token: badJwt });
  assert.equal(rep.scan_type, "jwt");
  assert.ok(rep.findings.some((f) => f.id === "JWT-ALG-NONE" && f.severity === "critical"));
  assert.ok(rep.findings.some((f) => f.id === "JWT-NO-EXP"));
  assert.ok(rep.findings.some((f) => f.id === "JWT-KID-INJECTION"));
  assert.ok(rep.findings.some((f) => f.id === "JWT-SENSITIVE-CLAIMS"));
  assert.ok(rep.attack_chains.some((c) => c.chain_id === "CHAIN-JWT-AUTH-BYPASS"));
});

test("Nmap XML parser rejects non-XML input", () => {
  assert.throws(() => parseNmapXml("not xml at all"), /Nmap XML inválido/);
});

test("Local TCP Scanner expands full /24 (254 IPs), blocks public IPs, and detects real open local TCP port + banner", async () => {
  assert.deepEqual(expandTargetHosts("192.168.15.1-3"), ["192.168.15.1", "192.168.15.2", "192.168.15.3"]);
  assert.equal(expandTargetHosts("192.168.15.0/24").length, 254);
  await assert.rejects(() => runLiveLocalPortScan("8.8.8.8", [80]), /Guardrail RoE/);

  const srv = net.createServer((sock) => {
    sock.write("SSH-2.0-OpenSSH_7.4_TEST\r\n");
    sock.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  try {
    const out = await runLiveLocalPortScan("127.0.0.1", [port], { timeoutMs: 500 });
    assert.equal(out.ips_probed, 1);
    assert.equal(out.hosts.length, 1);
    assert.equal(out.hosts[0].open_ports.length, 1);
    assert.equal(out.hosts[0].open_ports[0].port, port);
    assert.ok(out.hosts[0].open_ports[0].banner.includes("SSH-2.0-OpenSSH_7.4"));
  } finally {
    srv.close();
  }
});
