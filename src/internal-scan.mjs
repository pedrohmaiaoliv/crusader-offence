import { ensureOffenceSchema, hasOffenceDb } from "./db.mjs";
import { assertEngagementAllowsTarget, assertNoActiveKillSwitchForTarget, getEngagement } from "./engagements.mjs";
import { AppError, ERROR_CODES, randomId } from "./lib.mjs";

export const PORT_SERVICE_NAMES = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  135: "MSRPC",
  139: "NetBIOS-SSN",
  143: "IMAP",
  443: "HTTPS",
  445: "SMB (Microsoft-DS)",
  993: "IMAPS",
  995: "POP3S",
  1433: "MSSQL",
  1521: "Oracle DB",
  2375: "Docker API (No TLS)",
  2376: "Docker API (TLS)",
  3000: "Node/App/Open WebUI",
  3306: "MySQL/MariaDB",
  3389: "RDP",
  4000: "LiteLLM / AI Proxy",
  5000: "HTTP/Registry",
  5432: "PostgreSQL",
  5678: "n8n / AI Agent Orchestrator",
  5900: "VNC",
  6333: "Qdrant Vector DB (RAG)",
  6379: "Redis",
  7860: "LangFlow / Gradio AI Studio",
  8000: "HTTP Alt / ChromaDB / vLLM",
  8080: "HTTP Proxy/App",
  8188: "ComfyUI / GenAI API",
  8443: "HTTPS Alt",
  8788: "Crusader SOC Local",
  8789: "Crusader Offence Local",
  9000: "Portainer/App",
  9090: "Prometheus/Web",
  9200: "Elasticsearch",
  11434: "Ollama LLM Server",
  27017: "MongoDB",
};

const PORT_RISK_DB = {
  21: { sev: "high", name: "FTP", owasp: "A02:2021 Cleartext Protocol", title: "FTP (21) exposto na rede interna — credenciais em texto claro", rem: "Substitua FTP por SFTP (SSH) ou FTPS e bloqueie a porta 21 no firewall interno." },
  22: { sev: "low", name: "SSH", owasp: "A07:2021 Access Control", title: "SSH (22) acessível — verificar autenticação por chave e desabilitar root", rem: "Desabilite PasswordAuthentication e PermitRootLogin; restrinja SSH à VLAN de gerência/bastion." },
  23: { sev: "critical", name: "Telnet", owasp: "A02:2021 Cleartext Protocol", title: "Telnet (23) aberto — administração remota sem criptografia", rem: "Desative Telnet imediatamente e migre para SSHv2." },
  135: { sev: "medium", name: "MSRPC", owasp: "MITRE T1021", title: "Microsoft RPC (135) exposto na rede interna", rem: "Segmente portas RPC entre estações de trabalho (microssegmentação)." },
  139: { sev: "medium", name: "NetBIOS", owasp: "MITRE T1021.002", title: "NetBIOS Session (139) ativo — superfície legada de enumeração", rem: "Desabilite NetBIOS sobre TCP/IP nos adaptadores Windows." },
  445: { sev: "high", name: "SMB", owasp: "MITRE T1021.002 · Lateral Movement", title: "SMB (445) exposto — principal vetor de Ransomware e movimento lateral (EternalBlue/Pass-the-Hash)", rem: "Desative SMBv1, exija SMB Signing, bloqueie SMB estação-para-estação no firewall de host." },
  1433: { sev: "high", name: "MSSQL", owasp: "A01:2021 Exposed Database", title: "Microsoft SQL Server (1433) acessível na rede", rem: "Isole bancos de dados em sub-rede dedicada acessível apenas pelos servidores de aplicação." },
  2375: { sev: "critical", name: "Docker API", owasp: "MITRE T1610 · Container Escape", title: "Docker Daemon API (2375) exposto SEM TLS — RCE imediato como root", rem: "Feche a porta 2375 imediatamente; use apenas socket Unix local ou porta 2376 com mTLS." },
  3306: { sev: "high", name: "MySQL/MariaDB", owasp: "A01:2021 Exposed Database", title: "MySQL/MariaDB (3306) exposto na rede", rem: "Restrinja bind-address a 127.0.0.1 ou VLAN privada da aplicação + TLS obrigatório." },
  3389: { sev: "high", name: "RDP", owasp: "MITRE T1021.001 · Remote Services", title: "RDP (3389) aberto — alvo prioritário de brute-force e movimento lateral", rem: "Exija NLA + MFA, remova exposição direta e force acesso via Bastion/Zero Trust." },
  4000: { sev: "high", name: "LiteLLM Proxy", owasp: "OWASP LLM10 · MITRE ATLAS AML.T0040", title: "AI Gateway / LiteLLM (4000) exposto na LAN — risco de abuso de chaves LLM e Denial of Wallet", rem: "Exija autenticação Bearer por equipe, rate limit de tokens e restrinja o bind à VLAN interna de aplicações." },
  5432: { sev: "high", name: "PostgreSQL", owasp: "A01:2021 Exposed Database", title: "PostgreSQL (5432) exposto na rede", rem: "Configure pg_hba.conf restrito aos IPs das aplicações com scram-sha-256 e SSL." },
  5678: { sev: "high", name: "n8n Agent Orchestrator", owasp: "OWASP ASI02 · MITRE ATLAS AML.T0048", title: "Orquestrador de Agentes/Workflows n8n (5678) acessível na rede — risco de execução de credenciais e webhooks", rem: "Proteja o n8n atrás de Zero Trust / SSO + MFA, desative webhooks sem assinatura e isole credenciais." },
  5900: { sev: "high", name: "VNC", owasp: "A07:2021 Weak Remote Access", title: "VNC (5900) exposto na rede interna", rem: "Desative VNC direto ou encapsule exclusivamente sobre túnel SSH/VPN autenticada." },
  6333: { sev: "high", name: "Qdrant Vector DB", owasp: "OWASP LLM02 · MITRE ATLAS AML.T0024", title: "Banco Vetorial RAG Qdrant (6333) exposto — risco de extração de embeddings/base de conhecimento corporativa e RAG poisoning", rem: "Configure API Key obrigatória + TLS no Qdrant e isole a porta 6333 na rede privada do serviço de IA." },
  6379: { sev: "critical", name: "Redis", owasp: "A01:2021 Unauthenticated Service", title: "Redis (6379) exposto — risco de leitura de cache/sessões e RCE", rem: "Habilite ACL/requirepass, protected-mode yes e remova exposição fora do host/VPC." },
  7860: { sev: "medium", name: "LangFlow / Gradio AI", owasp: "OWASP LLM06 · Shadow AI", title: "Interface de IA LangFlow / Gradio (7860) exposta na LAN — possível Shadow AI sem governança ISO 42001", rem: "Exija autenticação forte, inventarie no registro ISO 42001 e restrinja acesso à VLAN autorizada." },
  8188: { sev: "medium", name: "ComfyUI GenAI", owasp: "OWASP LLM10 · Shadow AI", title: "API Generativa ComfyUI (8188) exposta na LAN — risco de abuso de GPU e execução de custom nodes", rem: "Faça bind em 127.0.0.1 ou exija proxy reverso autenticado com revisão de custom nodes." },
  9200: { sev: "high", name: "Elasticsearch", owasp: "A01:2021 Data Exposure", title: "Elasticsearch HTTP (9200) acessível na rede", rem: "Ative X-Pack Security + TLS e restrinja acesso por firewall interno." },
  11434: { sev: "high", name: "Ollama LLM", owasp: "OWASP LLM10 · MITRE ATLAS AML.T0040", title: "Servidor LLM Ollama (11434) exposto na rede — inferência não autenticada, exfiltração/pull de modelos e abuso de GPU", rem: "Configure OLLAMA_HOST=127.0.0.1:11434 ou proteja atrás de API Gateway autenticado com rate limit." },
  27017: { sev: "critical", name: "MongoDB", owasp: "A01:2021 Exposed Database", title: "MongoDB (27017) exposto — risco crítico de dump completo de dados", rem: "Ative authorization: enabled, TLS e isole na rede privada de dados." },
};

const SEVERITY_DEDUCTION = { critical: 25, high: 15, medium: 7, low: 3, info: 0 };

/**
 * Curated Banner -> Real CVE / CISA KEV vulnerability matcher for internal & Nmap scans.
 */
const BANNER_CVE_SIGNATURES = [
  {
    cve_id: "CVE-2024-6387",
    cvss: 8.1,
    severity: "critical",
    cisa_kev: false,
    re: /OpenSSH[_/\s]+(?:8\.[5-9]|9\.[0-7])(?:p\d+)?\b/i,
    title: "OpenSSH vulnerável a regreSSHion (RCE remoto não autenticado via race condition glibc)",
    remediation: "Atualize imediatamente para OpenSSH >= 9.8p1 ou aplique o patch da distribuição.",
  },
  {
    cve_id: "CVE-2021-41773",
    cvss: 9.8,
    severity: "critical",
    cisa_kev: true,
    re: /Apache(?:\/|\s+httpd\s+)2\.4\.(?:49|50)\b/i,
    title: "Apache HTTP Server 2.4.49/2.4.50 — Path Traversal & RCE (CISA KEV)",
    remediation: "Atualize o Apache HTTP Server para >= 2.4.51 imediatamente.",
  },
  {
    cve_id: "CVE-2011-2523",
    cvss: 9.8,
    severity: "critical",
    cisa_kev: false,
    re: /vsftpd\s+2\.3\.4\b/i,
    title: "vsftpd 2.3.4 Backdoor Command Execution (RCE crítico)",
    remediation: "Remova vsftpd 2.3.4 imediatamente e migre para SFTP.",
  },
  {
    cve_id: "CVE-2022-0543",
    cvss: 10.0,
    severity: "critical",
    cisa_kev: true,
    re: /Redis(?:\s+key-value\s+store)?\s+(?:5(?:\.\d+)*|6\.[0-2](?:\.\d+)*|7\.0\.0)\b/i,
    title: "Redis Lua Sandbox Escape — CVSS 10.0 RCE (CISA KEV em pacotes Debian/Ubuntu)",
    remediation: "Atualize o Redis e desabilite exposição externa + ative ACL/requirepass.",
  },
  {
    cve_id: "CVE-2024-23897",
    cvss: 9.8,
    severity: "critical",
    cisa_kev: true,
    // Excludes patched LTS 2.426.3+, 2.440.1+ (2.440.1/2.440.2/2.440.3) and weekly >= 2.442
    re: /Jenkins\s+2\.(?:[0-3]\d\d|4(?:[01]\d|2[0-5]|26\.[0-2]|2[7-9]|3\d|40(?![.\d])|41))\b/i,
    title: "Jenkins CLI Arbitrary File Read → RCE (CISA KEV — validar versão exata/LTS)",
    remediation: "Atualize o Jenkins para >= 2.442 ou LTS >= 2.426.3 imediatamente.",
  },
  {
    cve_id: "CVE-2017-0144",
    cvss: 9.8,
    severity: "critical",
    cisa_kev: true,
    // Strictly Windows SMBv1 (never map Samba 3.x Linux to Windows srv.sys EternalBlue!)
    re: /(?:SMBv1|Windows\s+(?:Server\s+200[38]|7|XP|Vista)[^,\n]*SMB)/i,
    title: "Windows SMBv1 exposto — vetor EternalBlue / WannaCry (CISA KEV)",
    remediation: "Desative SMBv1 imediatamente e aplique MS17-010 / atualize Windows Server.",
  },
  {
    cve_id: "CVE-2019-10149",
    cvss: 9.8,
    severity: "critical",
    cisa_kev: true,
    re: /Exim\s+4\.(?:8[7-9]|9[01])\b/i,
    title: "Exim 4.87–4.91 Remote Command Execution como root (CISA KEV)",
    remediation: "Atualize o Exim para >= 4.92 imediatamente.",
  },
  {
    cve_id: "CVE-2021-23017",
    cvss: 7.7,
    severity: "high",
    cisa_kev: false,
    re: /nginx\/(?:0\.|1\.(?:[0-9]|1[0-9]|20\.0))\b/i,
    title: "nginx < 1.20.1 — 1-byte memory overwrite no resolver DNS",
    remediation: "Atualize o nginx para >= 1.20.1 / 1.21.0+.",
  },
  {
    cve_id: "CVE-2018-15473",
    cvss: 5.3,
    severity: "medium",
    cisa_kev: false,
    re: /OpenSSH[_/\s]+(?:[4-6]\.|7\.[0-7])(?:p\d+)?\b/i,
    title: "OpenSSH <= 7.7 — Enumeração de usuários e versão EOL",
    remediation: "Atualize o OpenSSH para >= 9.8p1.",
  },
];

export function matchBannerCves(bannerText) {
  const b = String(bannerText || "").trim();
  if (!b) return [];
  const hits = [];
  for (const sig of BANNER_CVE_SIGNATURES) {
    if (sig.re.test(b)) hits.push(sig);
  }
  return hits;
}

function computeScore(findings) {
  let score = 100;
  for (const f of findings) score -= SEVERITY_DEDUCTION[f.severity] ?? 3;
  const bounded = Math.max(0, Math.min(100, score));
  const grade = bounded >= 95 ? "A+" : bounded >= 85 ? "A" : bounded >= 75 ? "B" : bounded >= 60 ? "C" : bounded >= 40 ? "D" : "F";
  return { score: bounded, grade };
}

/**
 * Pure-ESM Nmap XML parser (extracts hosts, open TCP/UDP ports, service names, products/versions, banners).
 */
export function parseNmapXml(xmlText) {
  const xml = String(xmlText || "");
  if (!/<nmaprun\b/i.test(xml) && !/<host\b/i.test(xml)) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Formato Nmap XML inválido (esperado <nmaprun> ou <host>)");
  }
  const hosts = [];
  const hostBlocks = [...xml.matchAll(/<host\b[^>]*>([\s\S]*?)<\/host>/gi)];
  for (const hb of hostBlocks) {
    const block = hb[1];
    const addrMatch = /<address\b[^>]*\baddr="([^"]+)"/i.exec(block);
    const ip = addrMatch ? addrMatch[1] : "unknown";
    const hnMatch = /<hostname\b[^>]*\bname="([^"]+)"/i.exec(block);
    const hostname = hnMatch ? hnMatch[1] : null;
    const ports = [];
    const portBlocks = [...block.matchAll(/<port\b([^>]*)>([\s\S]*?)<\/port>/gi)];
    for (const pb of portBlocks) {
      const pAttrs = pb[1];
      const pBody = pb[2];
      const stateM = /<state\b[^>]*\bstate="([^"]+)"/i.exec(pBody);
      if (!stateM || stateM[1].toLowerCase() !== "open") continue;
      const portId = Number((/\bportid="(\d+)"/i.exec(pAttrs) || [])[1] || 0);
      const proto = (/\bprotocol="([^"]+)"/i.exec(pAttrs) || [])[1] || "tcp";
      const svcM = /<service\b([^>]*)\/?>/i.exec(pBody);
      const svcAttrs = svcM ? svcM[1] : "";
      const service = (/\bname="([^"]+)"/i.exec(svcAttrs) || [])[1] || PORT_SERVICE_NAMES[portId] || "unknown";
      const product = (/\bproduct="([^"]+)"/i.exec(svcAttrs) || [])[1] || "";
      const version = (/\bversion="([^"]+)"/i.exec(svcAttrs) || [])[1] || "";
      const banner = [product, version].filter(Boolean).join(" ").trim();
      if (portId > 0) ports.push({ port: portId, proto, service, banner });
    }
    hosts.push({ ip, hostname, open_ports: ports });
  }
  return hosts;
}

/**
 * Nuclei JSON / JSONL parser.
 */
export function parseNucleiJson(rawText) {
  const txt = String(rawText || "").trim();
  let items = [];
  try {
    if (txt.startsWith("[")) {
      items = JSON.parse(txt);
    } else {
      items = txt
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l));
    }
  } catch {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "JSON/JSONL Nuclei inválido");
  }
  if (!Array.isArray(items) || items.length === 0) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Nenhum achado Nuclei válido encontrado");
  }
  return items.slice(0, 100).map((it, idx) => {
    const sev = String(it?.info?.severity || it?.severity || "medium").toLowerCase();
    const normSev = ["critical", "high", "medium", "low", "info"].includes(sev) ? sev : "medium";
    return {
      id: `NUCLEI-${String(it["template-id"] || it.templateID || idx + 1).toUpperCase().slice(0, 32)}`,
      severity: normSev,
      owasp: (it?.info?.classification?.["cve-id"] || [])[0] || "Nuclei Template Match",
      title: String(it?.info?.name || it["template-id"] || "Achado Nuclei"),
      evidence: `${it["matched-at"] || it.host || "-"} ${it["matcher-name"] ? `(${it["matcher-name"]})` : ""}`.trim(),
      remediation: String(it?.info?.remediation || "Aplique o patch do fabricante ou restrinja a superfície exposta."),
      verification_status: "CONFIRMED",
      evidence_score: 95,
    };
  });
}

export function evaluateInternalHosts(hosts, targetLabel, sourceKind, authCtx = {}, meta = {}) {
  const findings = [];
  const openPortSet = new Set();
  let totalOpenPorts = 0;

  const normalizedHosts = hosts.map((h) => {
    const hostPorts = (Array.isArray(h.open_ports) ? h.open_ports : []).map((p) => {
      const portNum = Number(p.port);
      const risk = PORT_RISK_DB[portNum];
      const serviceName =
        p.service && !String(p.service).startsWith("port-")
          ? p.service
          : PORT_SERVICE_NAMES[portNum] || `tcp/${portNum}`;
      return {
        port: portNum,
        proto: p.proto || "tcp",
        service: serviceName,
        banner: String(p.banner || "").trim(),
        http_title: p.http_title ? String(p.http_title).trim() : null,
        verified_vuln: p.verified_vuln || null,
        risk_level: p.verified_vuln ? "critical" : risk?.sev || "info",
      };
    });
    return {
      ip: h.ip || "unknown",
      hostname: h.hostname || null,
      open_ports: hostPorts,
    };
  });

  for (const h of normalizedHosts) {
    for (const p of h.open_ports) {
      totalOpenPorts += 1;
      const portNum = p.port;
      openPortSet.add(portNum);
      const risk = PORT_RISK_DB[portNum];

      // 1. Confirmed protocol-level active verification probes (Redis PONG, Docker /version, Elastic cluster, etc.)
      if (p.verified_vuln === "REDIS_UNAUTH_PONG") {
        findings.push({
          id: `NET-VERIFIED-REDIS-UNAUTH`,
          finding_uid: `NET-VERIFIED-REDIS-UNAUTH@${h.ip}:${portNum}`,
          host_ip: h.ip,
          port: portNum,
          severity: "critical",
          owasp: "A01:2021 Broken Access Control (Confirmed)",
          title: `${h.ip}:${portNum} — Redis SEM AUTENTICAÇÃO CONFIRMADO (+PONG)`,
          evidence: `Probe seguro PING retornou +PONG sem senha em ${h.ip}:${portNum}`,
          remediation: "Configure ACL / requirepass forte no Redis e faça bind apenas em 127.0.0.1.",
          verification_status: "CONFIRMED",
          evidence_score: 100,
        });
      } else if (p.verified_vuln === "DOCKER_UNAUTH_API") {
        findings.push({
          id: `NET-VERIFIED-DOCKER-RCE`,
          finding_uid: `NET-VERIFIED-DOCKER-RCE@${h.ip}:${portNum}`,
          host_ip: h.ip,
          port: portNum,
          severity: "critical",
          owasp: "MITRE T1610 · Container Escape (Confirmed)",
          title: `${h.ip}:${portNum} — Docker API SEM TLS/AUTH CONFIRMADO (RCE Root)`,
          evidence: `GET /version retornou JSON da Engine Docker em ${h.ip}:${portNum} (${p.banner})`,
          remediation: "Desative tcp://0.0.0.0:2375 imediatamente; use socket Unix ou mTLS na porta 2376.",
          verification_status: "CONFIRMED",
          evidence_score: 100,
        });
      } else if (p.verified_vuln === "ELASTIC_UNAUTH_CLUSTER") {
        findings.push({
          id: `NET-VERIFIED-ELASTIC-UNAUTH`,
          finding_uid: `NET-VERIFIED-ELASTIC-UNAUTH@${h.ip}:${portNum}`,
          host_ip: h.ip,
          port: portNum,
          severity: "critical",
          owasp: "A01:2021 Exposed Data Store (Confirmed)",
          title: `${h.ip}:${portNum} — Elasticsearch SEM AUTENTICAÇÃO CONFIRMADO`,
          evidence: `GET / expôs metadados do cluster sem login em ${h.ip}:${portNum} (${p.banner})`,
          remediation: "Habilite xpack.security.enabled: true + TLS imediatamente.",
          verification_status: "CONFIRMED",
          evidence_score: 100,
        });
      } else if (p.verified_vuln === "OLLAMA_UNAUTH_API") {
        findings.push({
          id: `NET-VERIFIED-OLLAMA-UNAUTH`,
          finding_uid: `NET-VERIFIED-OLLAMA-UNAUTH@${h.ip}:${portNum}`,
          host_ip: h.ip,
          port: portNum,
          severity: "critical",
          owasp: "OWASP LLM10 · MITRE ATLAS AML.T0040 (Confirmed)",
          title: `${h.ip}:${portNum} — Ollama LLM API SEM AUTENTICAÇÃO CONFIRMADO (/api/tags)`,
          evidence: `GET /api/tags retornou catálogo de modelos LLM sem credenciais em ${h.ip}:${portNum} (${p.banner})`,
          remediation: "Restrinja OLLAMA_HOST=127.0.0.1:11434 ou proteja atrás de AI Gateway com autenticação e rate limit.",
          verification_status: "CONFIRMED",
          evidence_score: 100,
        });
      } else if (p.verified_vuln === "QDRANT_UNAUTH_VECTORDB") {
        findings.push({
          id: `NET-VERIFIED-QDRANT-UNAUTH`,
          finding_uid: `NET-VERIFIED-QDRANT-UNAUTH@${h.ip}:${portNum}`,
          host_ip: h.ip,
          port: portNum,
          severity: "critical",
          owasp: "OWASP LLM02 · MITRE ATLAS AML.T0024 (Confirmed)",
          title: `${h.ip}:${portNum} — Qdrant Vector DB (RAG) SEM AUTENTICAÇÃO CONFIRMADO (/collections)`,
          evidence: `GET /collections expôs coleções de embeddings RAG sem API key em ${h.ip}:${portNum} (${p.banner})`,
          remediation: "Ative QDRANT__SERVICE__API_KEY + TLS imediatamente e isole o banco vetorial na VLAN privada.",
          verification_status: "CONFIRMED",
          evidence_score: 100,
        });
      } else if (risk) {
        findings.push({
          id: `NET-PORT-${portNum}`,
          finding_uid: `NET-PORT-${portNum}@${h.ip}`,
          host_ip: h.ip,
          port: portNum,
          severity: risk.sev,
          owasp: risk.owasp,
          title: `${h.ip}${h.hostname ? ` (${h.hostname})` : ""}:${portNum}/${p.proto} — ${risk.title}`,
          evidence: `Host ${h.ip} porta ${portNum}/${p.proto} ABERTA (${p.service}${p.banner ? ` · ${p.banner}` : ""})`,
          remediation: risk.rem,
          verification_status: "CONFIRMED",
          evidence_score: 96,
        });
      }

      // 2. Real Banner -> CVE / CISA KEV correlation + Outdated / EOL service banners
      const b = String(p.banner || "");
      const bannerCves = matchBannerCves(b);
      for (const cve of bannerCves) {
        findings.push({
          id: `NET-CVE-${cve.cve_id}`,
          finding_uid: `NET-CVE-${cve.cve_id}@${h.ip}:${portNum}`,
          host_ip: h.ip,
          port: portNum,
          severity: cve.severity,
          owasp: `A06:2021 Vulnerable Components · ${cve.cve_id}${cve.cisa_kev ? " · CISA KEV" : ""}`,
          cve_id: cve.cve_id,
          cvss: cve.cvss,
          cisa_kev: cve.cisa_kev,
          title: `${h.ip}:${portNum} — ${cve.cve_id} (CVSS ${cve.cvss}) · ${cve.title}`,
          evidence: `Banner capturado em ${h.ip}:${portNum}: ${b} (requer validação de backport de distro Linux/OS)${cve.cisa_kev ? " · PRESENTE NO CATÁLOGO CISA KEV" : ""}`,
          remediation: cve.remediation,
          verification_status: "LIKELY",
          evidence_score: 72,
        });
      }
      if (/(OpenSSH[_/\s]+[4-7]\.|Apache\/2\.2|IIS\/[67]\.|vsftpd\s+2\.3\.4|SMBv1|PHP\/[57]\.)/i.test(b)) {
        findings.push({
          id: `NET-OUTDATED-BANNER-${portNum}`,
          finding_uid: `NET-OUTDATED-BANNER-${portNum}@${h.ip}`,
          host_ip: h.ip,
          port: portNum,
          severity: "high",
          owasp: "A06:2021 Vulnerable & Outdated Components",
          title: `Serviço obsoleto/vulnerável detectado em ${h.ip}:${portNum} (${b})`,
          evidence: `Banner real capturado: ${b}`,
          remediation: "Atualize o serviço para versão suportada e valide CVEs aplicáveis.",
          verification_status: "CONFIRMED",
          evidence_score: 94,
        });
      }

      // 3. Exposed unencrypted internal admin/web panels on HTTP
      if (p.http_title && /(admin|login|jenkins|kibana|grafana|portainer|phpmyadmin|router|mikrotik|tomcat|swagger|dashboard)/i.test(p.http_title)) {
        findings.push({
          id: `NET-HTTP-PANEL-${portNum}`,
          finding_uid: `NET-HTTP-PANEL-${portNum}@${h.ip}`,
          host_ip: h.ip,
          port: portNum,
          severity: "medium",
          owasp: "A05:2021 Security Misconfiguration",
          title: `Painel/interface administrativa exposta em ${h.ip}:${portNum} ("${p.http_title}")`,
          evidence: `HTTP Title: "${p.http_title}" · Banner: ${p.banner || "HTTP"}`,
          remediation: "Restrinja painéis administrativos à VLAN de gerência / Zero Trust + MFA e force HTTPS.",
          verification_status: "CONFIRMED",
          evidence_score: 92,
        });
      }
    }
  }

  // Compose Internal Network Attack Chains PER HOST (prevents false cross-host chains!)
  const chains = [];
  const addedChainIds = new Set();
  for (const h of normalizedHosts) {
    const hp = new Set(h.open_ports.map((p) => p.port));
    if (hp.has(445) && hp.has(3389) && !addedChainIds.has("CHAIN-INTERNAL-RANSOMWARE-LATERAL")) {
      addedChainIds.add("CHAIN-INTERNAL-RANSOMWARE-LATERAL");
      chains.push({
        chain_id: "CHAIN-INTERNAL-RANSOMWARE-LATERAL",
        severity: "critical",
        mitre: "T1021.002 → T1021.001 → T1486",
        title: `Corredor de Ransomware & Movimento Lateral no host ${h.ip} (SMB 445 + RDP 3389 expostos)`,
        steps: [
          `1. Enumeração de compartilhamentos/AD via SMB (porta 445) no host ${h.ip}`,
          `2. Reuso de credenciais / Pass-the-Hash para login interativo via RDP (porta 3389) em ${h.ip}`,
          "3. Propagação lateral de ransomware em servidores internos",
        ],
      });
    }
    if (hp.has(2375) && !addedChainIds.has("CHAIN-INTERNAL-CONTAINER-ESCAPE")) {
      addedChainIds.add("CHAIN-INTERNAL-CONTAINER-ESCAPE");
      chains.push({
        chain_id: "CHAIN-INTERNAL-CONTAINER-ESCAPE",
        severity: "critical",
        mitre: "T1610 → T1611",
        title: `Execução Remota como Root via Docker API (2375) sem Autenticação em ${h.ip}`,
        steps: [
          `1. Conexão direta à porta TCP 2375 sem mTLS em ${h.ip}`,
          "2. Criação de container privilegiado montando '/' do host",
          "3. Comprometimento total (root) do servidor de infraestrutura",
        ],
      });
    }
    if ([1433, 3306, 5432, 6379, 27017, 9200].some((p) => hp.has(p)) && !addedChainIds.has("CHAIN-INTERNAL-DATA-EXFIL")) {
      addedChainIds.add("CHAIN-INTERNAL-DATA-EXFIL");
      chains.push({
        chain_id: "CHAIN-INTERNAL-DATA-EXFIL",
        severity: "high",
        mitre: "T1046 → T1005",
        title: `Exposição Direta de Bancos de Dados na Rede Interna em ${h.ip} (Risco LGPD Art. 48)`,
        steps: [
          `1. Descoberta de portas de banco/cache abertas no host ${h.ip} (SQL/Postgres/Redis/Mongo/Elastic)`,
          "2. Acesso direto a partir de estação comprometida sem segmentação de VLAN",
          "3. Extração em massa de dados pessoais/corporativos",
        ],
      });
    }
    if ([4000, 5678, 6333, 7860, 8188, 11434].some((p) => hp.has(p)) && !addedChainIds.has("CHAIN-INTERNAL-SHADOW-AI-EXPOSED")) {
      addedChainIds.add("CHAIN-INTERNAL-SHADOW-AI-EXPOSED");
      chains.push({
        chain_id: "CHAIN-INTERNAL-SHADOW-AI-EXPOSED",
        severity: "critical",
        mitre: "AML.T0040 → AML.T0024 → AML.T0048",
        title: `Infraestrutura de IA / Agentes / RAG Exposta em ${h.ip} (Shadow AI · ISO 42001)`,
        steps: [
          `1. Descoberta de serviços de IA/Agentes abertos em ${h.ip} (Ollama 11434 / Qdrant 6333 / LiteLLM 4000 / n8n 5678 / LangFlow 7860)`,
          "2. Consulta direta a modelos ou bases vetoriais RAG sem autenticação nem auditoria de prompts",
          "3. Exfiltração de dados corporativos via embeddings, abuso de GPU/tokens (Denial of Wallet) ou manipulação de fluxos de agentes",
        ],
      });
    }
    if ((hp.has(23) || hp.has(21)) && !addedChainIds.has("CHAIN-INTERNAL-CLEARTEXT-SNIFF")) {
      addedChainIds.add("CHAIN-INTERNAL-CLEARTEXT-SNIFF");
      chains.push({
        chain_id: "CHAIN-INTERNAL-CLEARTEXT-SNIFF",
        severity: "high",
        mitre: "T1040 → T1078",
        title: `Captura de Credenciais em Texto Claro em ${h.ip} (Telnet/FTP)`,
        steps: [
          `1. Tráfego Telnet (23) ou FTP (21) em ${h.ip} trafega senhas sem criptografia na LAN`,
          "2. Interceptação passiva (sniffing/ARP) recupera credenciais administrativas",
          "3. Elevação de privilégio e pivoteamento lateral",
        ],
      });
    }
  }

  const { score, grade } = computeScore(findings);
  return {
    scan_id: randomId("int"),
    scan_type: "internal",
    source_format: sourceKind,
    target: targetLabel,
    hosts_scanned: normalizedHosts.length,
    ips_probed: meta.ips_probed ?? normalizedHosts.length,
    duration_ms: meta.duration_ms ?? null,
    probe_id: meta.probe_id ?? null,
    total_open_ports: totalOpenPorts,
    hosts: normalizedHosts,
    score,
    grade,
    coverage_matrix: [
      { code: "NET-PORT-DISCOVERY", category: "Descoberta de Hosts & Portas TCP (Rede Interna)", status: "TESTED" },
      { code: "NET-SERVICE-BANNER", category: "Service Fingerprinting, HTTP Titles & Banners", status: "TESTED" },
      { code: "NET-PROTO-VERIFY", category: "Verificação Segura de Serviços sem Auth (Redis/Docker/Elastic)", status: "TESTED" },
      { code: "NET-LATERAL-SURFACE", category: "Análise de Movimento Lateral (SMB/RDP/DB/Docker)", status: "TESTED" },
    ],
    attack_chains: chains,
    findings,
    executed_by: authCtx.subject_id || "red_team",
    executed_at: new Date().toISOString(),
  };
}

export function runInternalImport(body, opts = {}) {
  const { authCtx = {} } = opts;
  if (body?.generate_sample === true) {
    const sampleXml = `<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -Pn 192.168.15.0/24">
  <host>
    <address addr="192.168.15.1" addrtype="ipv4"/>
    <hostnames><hostname name="GW-ROUTER-01.corp.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="MikroTik RouterOS"/></port>
      <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="MikroTik HTTPS"/></port>
      <port protocol="tcp" portid="53"><state state="open"/><service name="domain" product="ISC BIND"/></port>
    </ports>
  </host>
  <host>
    <address addr="192.168.15.10" addrtype="ipv4"/>
    <hostnames><hostname name="DC-TEMPLAR-01.corp.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" product="Windows SMB"/></port>
      <port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" product="Microsoft Terminal Services"/></port>
      <port protocol="tcp" portid="135"><state state="open"/><service name="msrpc"/></port>
    </ports>
  </host>
  <host>
    <address addr="192.168.15.22" addrtype="ipv4"/>
    <hostnames><hostname name="APP-DB-01.corp.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.4"/></port>
      <port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis key-value store" version="6.2"/></port>
      <port protocol="tcp" portid="2375"><state state="open"/><service name="docker" product="Docker Engine API"/></port>
    </ports>
  </host>
  <host>
    <address addr="192.168.15.50" addrtype="ipv4"/>
    <hostnames><hostname name="LEGACY-SW-01.corp.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="Cisco IOS telnetd"/></port>
    </ports>
  </host>
</nmaprun>`;
    const hosts = parseNmapXml(sampleXml);
    return evaluateInternalHosts(hosts, "192.168.15.0/24 (Lab Nmap Interno)", "nmap_xml_sample", authCtx, { ips_probed: 254 });
  }

  const format = String(body?.format || "auto").toLowerCase();
  if (Array.isArray(body?.hosts)) {
    const target = String(body.subnet || body.target || "Rede Interna (Agente Crusader)").slice(0, 100);
    return evaluateInternalHosts(body.hosts.slice(0, 256), target, body.source_format || "crusader_agent_json", authCtx, {
      ips_probed: body.ips_probed ?? body.hosts.length,
      duration_ms: body.duration_ms ?? null,
      probe_id: body.probe_id ?? null,
    });
  }

  const raw = String(body?.payload || "").trim();
  if (raw.length < 10) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Cole um Nmap XML, Nuclei JSON ou use o Agente/Red Probe Interno");
  }

  if (format === "nuclei" || (format === "auto" && (raw.startsWith("{") || raw.startsWith("[")))) {
    const findings = parseNucleiJson(raw);
    const { score, grade } = computeScore(findings);
    return {
      scan_id: randomId("nuc"),
      scan_type: "internal",
      source_format: "nuclei_json",
      target: String(body?.target || "Importação Nuclei JSON").slice(0, 100),
      hosts_scanned: new Set(findings.map((f) => f.evidence.split(" ")[0])).size,
      total_open_ports: findings.length,
      hosts: [],
      score,
      grade,
      coverage_matrix: [
        { code: "NUCLEI-TEMPLATES", category: "Importação de Achados Nuclei (CVE/Misconfig)", status: "TESTED" },
      ],
      attack_chains: [],
      findings,
      executed_by: authCtx.subject_id || "red_team",
      executed_at: new Date().toISOString(),
    };
  }

  const hosts = parseNmapXml(raw);
  const target = String(body?.target || hosts[0]?.ip || "Importação Nmap XML").slice(0, 100);
  return evaluateInternalHosts(hosts, target, "nmap_xml", authCtx);
}

/* ==================== CLOUD <-> LAN RED PROBE JOB QUEUE (KV) ==================== */

const PROBES_INDEX_KEY = "offence:probes:v1";
const PROBE_JOBS_KEY = "offence:probe_jobs:v1";
const PROBE_CONTROL_KEY = "offence:probe_control:v1";
const memoryProbes = new Map();
const memoryJobs = new Map();
const JOB_STATUS_RANK = { queued: 1, running: 2, completed: 3, failed: 3, aborted: 3, aborted_kill_switch: 3, expired: 3 };

function cacheJobInMemory(job) {
  if (!job?.job_id) return;
  memoryJobs.set(job.job_id, job);
  if (memoryJobs.size > 50) {
    const oldest = memoryJobs.keys().next().value;
    if (oldest) memoryJobs.delete(oldest);
  }
}

export async function getProbeControlState(env) {
  if (hasOffenceDb(env)) {
    try {
      await ensureOffenceSchema(env.OFFENCE_DB);
      const row = await env.OFFENCE_DB
        .prepare("SELECT enabled, updated_by, updated_at FROM offence_probe_control WHERE id = 1")
        .first();
      if (row) {
        return { enabled: Number(row.enabled) !== 0, updated_by: row.updated_by || null, updated_at: row.updated_at || null };
      }
    } catch {
      // fall through
    }
    return { enabled: true, updated_by: null, updated_at: null };
  }
  if (!env?.TI_KV) return { enabled: true, updated_by: null, updated_at: null };
  try {
    const raw = await env.TI_KV.get(PROBE_CONTROL_KEY, "json");
    if (raw && typeof raw.enabled === "boolean") return raw;
  } catch {
    // default enabled
  }
  return { enabled: true, updated_by: null, updated_at: null };
}

export async function setProbeControlState(env, enabled, authCtx = {}) {
  const state = {
    enabled: Boolean(enabled),
    updated_by: authCtx.email || authCtx.subject_id || "operator",
    updated_at: new Date().toISOString(),
  };
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    await env.OFFENCE_DB
      .prepare(
        `INSERT INTO offence_probe_control (id, enabled, updated_by, updated_at) VALUES (1, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, updated_by = excluded.updated_by, updated_at = excluded.updated_at`
      )
      .bind(state.enabled ? 1 : 0, state.updated_by, state.updated_at)
      .run();
    return state;
  }
  if (env?.TI_KV) {
    await env.TI_KV.put(PROBE_CONTROL_KEY, JSON.stringify(state));
  }
  return state;
}

export async function registerProbeHeartbeat(env, body) {
  if (!hasOffenceDb(env) && !env?.TI_KV) throw new AppError(ERROR_CODES.INTERNAL_ERROR, "OFFENCE_DB e TI_KV indisponíveis");
  const probeId = String(body?.probe_id || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 48);
  if (!probeId) throw new AppError(ERROR_CODES.VALIDATION_ERROR, "probe_id obrigatório");
  const nowIso = new Date().toISOString();
  const entry = {
    probe_id: probeId,
    hostname: String(body?.hostname || probeId).slice(0, 80),
    local_ips: Array.isArray(body?.local_ips) ? body.local_ips.slice(0, 8) : [],
    has_nmap: Boolean(body?.has_nmap),
    os: String(body?.os || "unknown").slice(0, 40),
    last_seen_at: nowIso,
  };
  memoryProbes.set(probeId, entry);
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    // D1 row upsert: 0 KV writes/day (saves 288 KV writes/day per Red Probe!)
    await env.OFFENCE_DB
      .prepare(
        `INSERT INTO offence_probes (probe_id, hostname, last_seen_at, data_json) VALUES (?, ?, ?, ?)
         ON CONFLICT(probe_id) DO UPDATE SET hostname = excluded.hostname, last_seen_at = excluded.last_seen_at, data_json = excluded.data_json`
      )
      .bind(probeId, entry.hostname, nowIso, JSON.stringify(entry))
      .run();
    return entry;
  }
  try {
    const prev = (await env.TI_KV.get(PROBES_INDEX_KEY, "json")) || [];
    const list = Array.isArray(prev) ? prev.filter((p) => p.probe_id !== probeId) : [];
    list.unshift(entry);
    await env.TI_KV.put(PROBES_INDEX_KEY, JSON.stringify(list.slice(0, 20)));
  } catch {
    // Graceful fallback when Cloudflare Free KV daily write quota (1,000/day) is temporarily reached
    entry.storage_mode = "memory_fallback_kv_quota";
  }
  return entry;
}

export async function listProbes(env) {
  const control = await getProbeControlState(env);
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const res = await env.OFFENCE_DB
      .prepare("SELECT data_json FROM offence_probes ORDER BY last_seen_at DESC LIMIT 30")
      .all();
    const nowMs = Date.now();
    const probes = (res?.results || [])
      .map((r) => {
        try { return JSON.parse(r.data_json); } catch { return null; }
      })
      .filter(Boolean)
      .map((p) => {
        const ageSec = Math.max(0, Math.round((nowMs - Date.parse(p.last_seen_at || 0)) / 1000));
        return { ...p, age_seconds: ageSec, online: ageSec <= 420 };
      });
    return { probes, control };
  }
  if (!env?.TI_KV) return { probes: [], control };
  const raw = (await env.TI_KV.get(PROBES_INDEX_KEY, "json").catch(() => [])) || [];
  const merged = new Map();
  for (const p of Array.isArray(raw) ? raw : []) merged.set(p.probe_id, p);
  for (const [k, v] of memoryProbes.entries()) {
    const existing = merged.get(k);
    if (!existing || Date.parse(v.last_seen_at || 0) >= Date.parse(existing.last_seen_at || 0)) {
      merged.set(k, v);
    }
  }
  const nowMs = Date.now();
  const probes = Array.from(merged.values()).map((p) => {
    const ageSec = Math.max(0, Math.round((nowMs - Date.parse(p.last_seen_at || 0)) / 1000));
    return { ...p, age_seconds: ageSec, online: ageSec <= 420 };
  });
  return { probes, control };
}

function isValidPrivateRfc1918Target(target) {
  const s = String(target || "").trim().replace(/^\[|\]$/g, "");
  // Dual-Stack IPv6 ULA single host (/128 only — never blind /64 sweep!)
  if (s.includes(":")) {
    const cleanV6 = s.replace(/\/128$/i, "").toLowerCase();
    if (cleanV6.includes("/") || cleanV6 === "::1" || cleanV6 === "::") return false;
    return /^(?:fc|fd)[0-9a-f]{2}:[0-9a-f:]+$/i.test(cleanV6);
  }
  const singleOrRange = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:-(\d{1,3})|\/(\d{1,2}))?$/.exec(s);
  if (!singleOrRange) return false;
  if ([singleOrRange[1], singleOrRange[2], singleOrRange[3], singleOrRange[4]].some((seg) => seg.length > 1 && seg.startsWith("0"))) {
    return false;
  }
  const a = Number(singleOrRange[1]);
  const b = Number(singleOrRange[2]);
  const c = Number(singleOrRange[3]);
  const d = Number(singleOrRange[4]);
  if ([a, b, c, d].some((n) => n < 0 || n > 255)) return false;
  if (singleOrRange[5] !== undefined) {
    const end = Number(singleOrRange[5]);
    if (end < d || end > 254) return false;
  }
  if (singleOrRange[6] !== undefined) {
    const bits = Number(singleOrRange[6]);
    if (bits < 24 || bits > 32) return false;
  }
  // Strictly RFC1918 LAN only for remote cloud probes (disallow 127.0.0.0/8 loopback remotely)
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

export async function enqueueProbeJob(env, body, authCtx = {}) {
  if (!hasOffenceDb(env) && !env?.TI_KV) throw new AppError(ERROR_CODES.INTERNAL_ERROR, "OFFENCE_DB e TI_KV indisponíveis");
  const control = await getProbeControlState(env);
  if (!control.enabled) {
    throw new AppError(
      ERROR_CODES.FORBIDDEN,
      "PROBE_PAUSED: O Red Probe está pausado no painel. Clique em '▶ Ativar Probe' antes de iniciar um scan."
    );
  }
  if (body?.authorized_scope !== true) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "RoE: marque 'Rede Interna Autorizada' antes de enfileirar scan");
  }
  const target = String(body?.target || "").trim();
  if (!isValidPrivateRfc1918Target(target)) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      "Alvo deve ser IP, faixa ou CIDR /24-/32 privado RFC1918 (10.x, 172.16-31.x, 192.168.x; loopback 127.x bloqueado via nuvem)"
    );
  }
  let engagementContext = null;
  let effectiveProfile = ["fast", "standard", "deep"].includes(body?.profile) ? body.profile : "standard";
  const engagementId = body?.engagement_id ? String(body.engagement_id).trim() : null;
  if (engagementId) {
    engagementContext = await assertEngagementAllowsTarget(env, engagementId, {
      kind: "cidr",
      target,
    });
    if (engagementContext.intensity_profile === "safe_passive") {
      effectiveProfile = "fast";
    }
  } else {
    await assertNoActiveKillSwitchForTarget(env, { kind: "cidr", target });
  }
  const nowIso = new Date().toISOString();
  const job = {
    job_id: randomId("job"),
    engagement_id: engagementId,
    engagement_context: engagementContext,
    probe_id: body?.probe_id ? String(body.probe_id).replace(/[^a-zA-Z0-9_-]/g, "") : "any",
    target,
    profile: effectiveProfile,
    status: "queued",
    created_by: authCtx.subject_id || "red_team",
    created_at: nowIso,
    started_at: null,
    completed_at: null,
    scan_id: null,
    summary: null,
  };
  cacheJobInMemory(job);
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    await env.OFFENCE_DB
      .prepare(
        `INSERT INTO offence_probe_jobs (job_id, engagement_id, probe_id, target, status, created_at, updated_at, data_json)
         VALUES (?, ?, ?, ?, 'queued', ?, ?, ?)`
      )
      .bind(job.job_id, engagementId, job.probe_id, target, nowIso, nowIso, JSON.stringify(job))
      .run();
    return job;
  }
  await env.TI_KV.put(`offence:job:${job.job_id}`, JSON.stringify(job), { expirationTtl: 86400 });
  const prev = (await env.TI_KV.get(PROBE_JOBS_KEY, "json")) || [];
  const list = Array.isArray(prev) ? prev : [];
  list.unshift(job);
  await env.TI_KV.put(PROBE_JOBS_KEY, JSON.stringify(list.slice(0, 25)));
  return job;
}

export async function claimNextProbeJob(env, probeId) {
  if (!hasOffenceDb(env) && !env?.TI_KV) return { job: null, probe_enabled: true };
  const control = await getProbeControlState(env);
  if (!control.enabled) {
    return { job: null, probe_enabled: false };
  }

  // Strongly-consistent atomic D1 job queue: eliminates duplicate LAN execution across concurrent Probes!
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const queued = await env.OFFENCE_DB
      .prepare(
        `SELECT job_id, data_json FROM offence_probe_jobs
         WHERE status = 'queued' AND (probe_id = 'any' OR probe_id = ?)
         ORDER BY created_at DESC LIMIT 20`
      )
      .bind(probeId)
      .all();
    for (const row of queued?.results || []) {
      let candidate;
      try { candidate = JSON.parse(row.data_json); } catch { continue; }
      const nowIso = new Date().toISOString();

      // Always check bound engagement AND global cross-engagement Kill Switch (fixes R7-M3 else-if gap!)
      let abortReason = null;
      let abortStatus = "aborted_kill_switch";
      if (candidate.engagement_id) {
        const eng = await getEngagement(env, candidate.engagement_id);
        if (!eng || eng.effective_status !== "active") {
          abortStatus = eng?.kill_switch_active ? "aborted_kill_switch" : "expired";
          abortReason = eng?.kill_switch_reason || `Engagement indisponível (${eng?.effective_status || "not_found"})`;
        }
      }
      if (!abortReason && candidate.target) {
        try {
          await assertNoActiveKillSwitchForTarget(env, { kind: "cidr", target: candidate.target });
        } catch (ksErr) {
          abortStatus = "aborted_kill_switch";
          abortReason = ksErr?.message || "Kill Switch ativo para esta sub-rede";
        }
      }
      if (abortReason) {
        const aborted = { ...candidate, status: abortStatus, completed_at: nowIso, abort_reason: abortReason };
        cacheJobInMemory(aborted);
        await env.OFFENCE_DB
          .prepare("UPDATE offence_probe_jobs SET status = ?, updated_at = ?, data_json = ? WHERE job_id = ? AND status = 'queued'")
          .bind(abortStatus, nowIso, JSON.stringify(aborted), candidate.job_id)
          .run();
        continue;
      }

      const claimed = { ...candidate, status: "running", probe_id: probeId, started_at: nowIso };
      const upd = await env.OFFENCE_DB
        .prepare("UPDATE offence_probe_jobs SET status = 'running', probe_id = ?, updated_at = ?, data_json = ? WHERE job_id = ? AND status = 'queued'")
        .bind(probeId, nowIso, JSON.stringify(claimed), candidate.job_id)
        .run();
      if (Number(upd?.meta?.changes ?? 0) > 0) {
        cacheJobInMemory(claimed);
        return { job: claimed };
      }
    }
    return { job: null };
  }

  const prev = (await env.TI_KV.get(PROBE_JOBS_KEY, "json")) || [];
  const list = Array.isArray(prev) ? prev : [];
  let listChanged = false;
  let claimedJob = null;

  for (let i = 0; i < list.length; i += 1) {
    const candidate = list[i];
    if (candidate.status !== "queued") continue;
    if (candidate.probe_id !== "any" && candidate.probe_id !== probeId) continue;

    const freshJob = await env.TI_KV.get(`offence:job:${candidate.job_id}`, "json").catch(() => null);
    if (freshJob && freshJob.status !== "queued") {
      list[i] = freshJob;
      listChanged = true;
      continue;
    }

    // Re-check bound engagement AND global cross-engagement Kill Switch before dispatch (fixes R7-M3!)
    let abortReason = null;
    let abortStatus = "aborted_kill_switch";
    if (candidate.engagement_id) {
      const eng = await getEngagement(env, candidate.engagement_id);
      if (!eng || eng.effective_status !== "active") {
        abortStatus = eng?.kill_switch_active ? "aborted_kill_switch" : "expired";
        abortReason = eng?.kill_switch_reason || `Engagement indisponível (${eng?.effective_status || "not_found"})`;
      }
    }
    if (!abortReason && candidate.target) {
      try {
        await assertNoActiveKillSwitchForTarget(env, { kind: "cidr", target: candidate.target });
      } catch (ksErr) {
        abortStatus = "aborted_kill_switch";
        abortReason = ksErr?.message || "Kill Switch ativo para esta sub-rede";
      }
    }
    if (abortReason) {
      const aborted = {
        ...candidate,
        status: abortStatus,
        completed_at: new Date().toISOString(),
        abort_reason: abortReason,
      };
      list[i] = aborted;
      cacheJobInMemory(aborted);
      await env.TI_KV.put(`offence:job:${aborted.job_id}`, JSON.stringify(aborted), { expirationTtl: 86400 });
      listChanged = true;
      continue;
    }

    claimedJob = { ...candidate, status: "running", probe_id: probeId, started_at: new Date().toISOString() };
    list[i] = claimedJob;
    cacheJobInMemory(claimedJob);
    await env.TI_KV.put(`offence:job:${claimedJob.job_id}`, JSON.stringify(claimedJob), { expirationTtl: 86400 });
    listChanged = true;
    break;
  }

  if (listChanged) {
    await env.TI_KV.put(PROBE_JOBS_KEY, JSON.stringify(list));
  }
  return { job: claimedJob };
}

export async function completeProbeJob(env, jobId, report, expectedProbeId = null, onValidated = null) {
  if (!hasOffenceDb(env) && !env?.TI_KV) return null;
  const cleanId = String(jobId || "").replace(/[^a-zA-Z0-9_-]/g, "");
  let existing = null;
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const row = await env.OFFENCE_DB.prepare("SELECT data_json FROM offence_probe_jobs WHERE job_id = ?").bind(cleanId).first();
    if (row?.data_json) existing = JSON.parse(row.data_json);
  } else {
    existing = await env.TI_KV.get(`offence:job:${cleanId}`, "json");
  }
  if (!existing) {
    throw new AppError(ERROR_CODES.NOT_FOUND, "Job de Red Probe não encontrado");
  }
  if (existing.status !== "running") {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, `Transição inválida: job está em estado '${existing.status}'`);
  }
  if (expectedProbeId && existing.probe_id && existing.probe_id !== expectedProbeId) {
    throw new AppError(ERROR_CODES.FORBIDDEN, "Ownership inválido: este job pertence a outro Red Probe");
  }
  if (typeof onValidated === "function") {
    await onValidated();
  }
  const nowIso = new Date().toISOString();
  const updated = {
    ...existing,
    status: "completed",
    completed_at: nowIso,
    scan_id: report.scan_id,
    summary: {
      hosts_scanned: report.hosts_scanned,
      ips_probed: report.ips_probed,
      total_open_ports: report.total_open_ports,
      grade: report.grade,
      score: report.score,
      findings_count: report.findings.length,
    },
  };
  cacheJobInMemory(updated);
  if (hasOffenceDb(env)) {
    await env.OFFENCE_DB
      .prepare("UPDATE offence_probe_jobs SET status = 'completed', updated_at = ?, data_json = ? WHERE job_id = ?")
      .bind(nowIso, JSON.stringify(updated), cleanId)
      .run();
    return updated;
  }
  await env.TI_KV.put(`offence:job:${cleanId}`, JSON.stringify(updated), { expirationTtl: 86400 });
  const prev = (await env.TI_KV.get(PROBE_JOBS_KEY, "json")) || [];
  if (Array.isArray(prev)) {
    const nextList = prev.map((j) => (j.job_id === cleanId ? updated : j));
    await env.TI_KV.put(PROBE_JOBS_KEY, JSON.stringify(nextList));
  }
  return updated;
}

export async function failProbeJob(env, jobId, reason, expectedProbeId = null) {
  if (!hasOffenceDb(env) && !env?.TI_KV) return null;
  const cleanId = String(jobId || "").replace(/[^a-zA-Z0-9_-]/g, "");
  let existing = null;
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const row = await env.OFFENCE_DB.prepare("SELECT data_json FROM offence_probe_jobs WHERE job_id = ?").bind(cleanId).first();
    if (row?.data_json) existing = JSON.parse(row.data_json);
  } else {
    existing = await env.TI_KV.get(`offence:job:${cleanId}`, "json");
  }
  if (!existing) {
    throw new AppError(ERROR_CODES.NOT_FOUND, "Job de Red Probe não encontrado");
  }
  if (existing.status !== "running" && existing.status !== "queued") {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, `Transição inválida: job está em estado '${existing.status}'`);
  }
  if (expectedProbeId && existing.probe_id && existing.probe_id !== "any" && existing.probe_id !== expectedProbeId) {
    throw new AppError(ERROR_CODES.FORBIDDEN, "Ownership inválido: este job pertence a outro Red Probe");
  }
  const nowIso = new Date().toISOString();
  const updated = {
    ...existing,
    status: "failed",
    completed_at: nowIso,
    error_reason: String(reason || "Probe execution failed").slice(0, 240),
  };
  cacheJobInMemory(updated);
  if (hasOffenceDb(env)) {
    await env.OFFENCE_DB
      .prepare("UPDATE offence_probe_jobs SET status = 'failed', updated_at = ?, data_json = ? WHERE job_id = ?")
      .bind(nowIso, JSON.stringify(updated), cleanId)
      .run();
    return updated;
  }
  await env.TI_KV.put(`offence:job:${cleanId}`, JSON.stringify(updated), { expirationTtl: 86400 });
  const prev = (await env.TI_KV.get(PROBE_JOBS_KEY, "json")) || [];
  if (Array.isArray(prev)) {
    const nextList = prev.map((j) => (j.job_id === cleanId ? updated : j));
    await env.TI_KV.put(PROBE_JOBS_KEY, JSON.stringify(nextList));
  }
  return updated;
}

export async function getProbeJob(env, jobId) {
  if ((!hasOffenceDb(env) && !env?.TI_KV) || !jobId) return null;
  const cleanId = String(jobId).replace(/[^a-zA-Z0-9_-]/g, "");
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const row = await env.OFFENCE_DB.prepare("SELECT data_json FROM offence_probe_jobs WHERE job_id = ?").bind(cleanId).first();
    if (row?.data_json) {
      try { return JSON.parse(row.data_json); } catch {}
    }
    return null;
  }
  const kvJob = await env.TI_KV.get(`offence:job:${cleanId}`, "json");
  const memJob = memoryJobs.get(cleanId) || null;
  if (memJob && (!kvJob || (JOB_STATUS_RANK[memJob.status] || 0) >= (JOB_STATUS_RANK[kvJob.status] || 0))) {
    return memJob;
  }
  return kvJob;
}

export function buildInternalAgentScript(osType, originUrl, subnet = "192.168.15.0/24") {
  const base = String(originUrl || "https://crusader-offence.crusader-ciber.workers.dev").replace(/\/$/, "");
  const cleanTarget = String(subnet || "192.168.15.0/24").replace(/[^0-9./,-]/g, "") || "192.168.15.0/24";

  if (osType === "probe") {
    return [
      `# Crusader Red Probe — Sensor Permanente na Rede Interna (Autenticado via HMAC-SHA256)`,
      `# Configure PROBE_HMAC_SECRET no ambiente ou .dev.vars antes de iniciar!`,
      `cd ./crusader-offence`,
      `$env:OFFENCE_CLOUD_URL="${base}"`,
      `$env:PROBE_HMAC_SECRET="<SUA_CHAVE_PROBE_HMAC>"`,
      `npm run probe`,
    ].join("\n");
  }

  if (osType === "windows") {
    return [
      `# Crusader Offence — Internal Port Scanner Agent (Windows PowerShell)`,
      `# Uso autorizado na sua LAN! Defina $env:AGENT_IMPORT_TOKEN (escopo mínimo: somente importação).`,
      `$TargetIP = "${cleanTarget.replace(/\/\d+$/, "")}"`,
      `$ApiKey = $env:AGENT_IMPORT_TOKEN`,
      `if (-not $ApiKey) { throw "Defina $env:AGENT_IMPORT_TOKEN (token dedicado de importação, nunca a chave mestra)." }`,
      `$Ports = @(21,22,23,53,80,135,139,443,445,1433,2375,3306,3389,5432,5900,6379,8080,8443,9200,27017)`,
      `$Open = @()`,
      `foreach ($p in $Ports) {`,
      `  $tcp = New-Object System.Net.Sockets.TcpClient`,
      `  $iar = $tcp.BeginConnect($TargetIP, $p, $null, $null)`,
      `  if ($iar.AsyncWaitHandle.WaitOne(350, $false) -and $tcp.Connected) {`,
      `    $Open += @{ port = $p; proto = "tcp"; service = "port-$p"; banner = "" }`,
      `    Write-Host "[ABERTA] \${TargetIP}:\${p}" -ForegroundColor Yellow`,
      `  }`,
      `  $tcp.Close()`,
      `}`,
      `$Payload = @{ subnet = $TargetIP; hosts = @(@{ ip = $TargetIP; hostname = $env:COMPUTERNAME; open_ports = $Open }) } | ConvertTo-Json -Depth 5`,
      `Invoke-RestMethod -Method Post -Uri "${base}/api/v1/internal/import" -Headers @{ "Authorization" = "Bearer $ApiKey" } -ContentType "application/json" -Body $Payload`,
    ].join("\n");
  }

  return [
    `# Crusader Offence — Full /24 Subnet Parallel Scanner (Linux/macOS Python 3)`,
    `# Defina AGENT_IMPORT_TOKEN (escopo mínimo: somente importação)! Ou use Nmap: nmap -sV -T4 -oX scan.xml ${cleanTarget}`,
    `python3 - <<'PY'`,
    `import concurrent.futures, ipaddress, json, os, socket, urllib.request`,
    `api_key = os.environ.get("AGENT_IMPORT_TOKEN", "")`,
    `assert api_key, "Defina AGENT_IMPORT_TOKEN (nunca use a chave mestra do operador em hosts da LAN)"`,
    `net = ipaddress.ip_network("${cleanTarget}", strict=False)`,
    `ports = [21,22,23,53,80,135,139,443,445,1433,2375,3306,3389,5432,5900,6379,8080,8443,9200,27017]`,
    `def scan_host(ip):`,
    `    found = []`,
    `    for p in ports:`,
    `        s = socket.socket(); s.settimeout(0.28)`,
    `        if s.connect_ex((ip, p)) == 0:`,
    `            banner = ""`,
    `            try: s.settimeout(0.35); banner = s.recv(100).decode("utf-8","ignore").strip()`,
    `            except Exception: pass`,
    `            found.append({"port": p, "proto": "tcp", "service": f"port-{p}", "banner": banner})`,
    `        s.close()`,
    `    return {"ip": ip, "hostname": None, "open_ports": found} if found else None`,
    `ips = [str(h) for h in list(net.hosts())[:254]]`,
    `with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:`,
    `    hosts = [r for r in ex.map(scan_host, ips) if r]`,
    `payload = json.dumps({"subnet": "${cleanTarget}", "ips_probed": len(ips), "hosts": hosts}).encode()`,
    `req = urllib.request.Request("${base}/api/v1/internal/import", data=payload, headers={"Content-Type":"application/json","Authorization":f"Bearer {api_key}"})`,
    `print(urllib.request.urlopen(req, timeout=20).read().decode())`,
    `PY`,
  ].join("\n");
}
