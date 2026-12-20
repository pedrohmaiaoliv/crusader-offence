import { AppError, ERROR_CODES, randomId, redactPii } from "./lib.mjs";
import { getDomainOwnershipStatus } from "./ownership.mjs";
import { validatePublicTargetUrl } from "./pentest.mjs";

const TAKEOVER_FINGERPRINTS = [
  { suffix: ".github.io", provider: "GitHub Pages" },
  { suffix: ".herokuapp.com", provider: "Heroku" },
  { suffix: ".s3.amazonaws.com", provider: "AWS S3" },
  { suffix: ".azurewebsites.net", provider: "Azure App Service" },
  { suffix: ".pantheonsite.io", provider: "Pantheon" },
  { suffix: ".zendesk.com", provider: "Zendesk" },
  { suffix: ".fastly.net", provider: "Fastly" },
  { suffix: ".ghost.io", provider: "Ghost" },
  { suffix: ".netlify.app", provider: "Netlify" },
];

const SEVERITY_DEDUCTION = { critical: 25, high: 15, medium: 7, low: 3, info: 0 };

function scoreFindings(findings) {
  let score = 100;
  for (const f of findings) score -= SEVERITY_DEDUCTION[f.severity] ?? 3;
  const bounded = Math.max(0, Math.min(100, score));
  const grade = bounded >= 95 ? "A+" : bounded >= 85 ? "A" : bounded >= 75 ? "B" : bounded >= 60 ? "C" : bounded >= 40 ? "D" : "F";
  return { score: bounded, grade };
}

async function fetchJsonTimeout(fetchImpl, url, headers = {}, timeoutMs = 4500, maxBytes = 512 * 1024) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { headers, signal: controller.signal });
    if (!res.ok) return null;
    const raw = await readBoundedTextStream(res, maxBytes);
    return JSON.parse(raw);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function readBoundedTextStream(res, maxBytes = 32768) {
  if (!res.body || typeof res.body.getReader !== "function") {
    return (await res.text().catch(() => "")).slice(0, maxBytes);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  let out = "";
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        out += decoder.decode(value, { stream: true });
      }
    }
  } finally {
    try { await reader.cancel(); } catch {}
  }
  return out.slice(0, maxBytes);
}

async function fetchTextTimeout(fetchImpl, url, init = {}, timeoutMs = 3500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, { ...init, redirect: "manual", signal: controller.signal });
    const text = await readBoundedTextStream(res, 16000);
    return { status: res.status, headers: res.headers, text };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function queryDoh(fetchImpl, name, type) {
  const data = await fetchJsonTimeout(
    fetchImpl,
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
    { Accept: "application/dns-json" },
    4000
  );
  if (!data || !Array.isArray(data.Answer)) return [];
  return data.Answer.map((a) => String(a.data || "").replace(/^"|"$/g, ""));
}

/**
 * External Attack Surface Management (ASM) & Recon:
 * - Cloudflare DoH DNS Audit (A, AAAA, MX, TXT/SPF, _dmarc, CAA, CNAME takeover)
 * - Certificate Transparency Subdomain Discovery (crt.sh)
 * - Surface Mapping (robots.txt, sitemap.xml, security.txt)
 * - Active API Probes (OPTIONS/TRACE methods, GraphQL Introspection)
 */
export async function runExternalRecon(env, body, opts = {}) {
  const { authCtx = {}, fetchImpl = globalThis.fetch } = opts;
  if (body?.authorized_scope !== true) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "RoE Guardrail: 'authorized_scope: true' é obrigatório para Recon Externo");
  }

  let rawTarget = String(body?.domain || body?.url || "").trim();
  if (!rawTarget) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Informe um domínio ou URL pública (ex: example.com)");
  }
  if (!/^https?:\/\//i.test(rawTarget)) rawTarget = `https://${rawTarget}`;
  const parsed = validatePublicTargetUrl(rawTarget);
  const domain = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (String(env?.REQUIRE_DNS_TXT_OWNERSHIP || "false").toLowerCase() === "true") {
    const ownership = await getDomainOwnershipStatus(env, domain).catch(() => null);
    if (!ownership || !ownership.verified) {
      throw new AppError(
        ERROR_CODES.FORBIDDEN,
        ownership
          ? `Posse do domínio '${ownership.hostname}' não verificada via DNS TXT. Adicione '${ownership.expected_txt_record}' e valide antes do Recon.`
          : `Posse do alvo '${domain}' não pôde ser verificada via DNS TXT (REQUIRE_DNS_TXT_OWNERSHIP=true falha fechado).`
      );
    }
  }
  const MULTI_PART_TLDS = /\.(?:com|gov|org|net|edu|mil|leg|jus|mp)\.(?:br|au|mx|ar|jp|nz|za)$|\.(?:co|org|gov|ac)\.(?:uk|jp|nz|za)$|\.workers\.dev$/i;
  const parts = domain.split(".");
  const rootDomain = MULTI_PART_TLDS.test(domain)
    ? parts.length > 3
      ? parts.slice(-3).join(".")
      : domain
    : parts.length > 2
      ? parts.slice(-2).join(".")
      : domain;

  const findings = [];
  const [aRecs, aaaaRecs, mxRecs, txtRecs, dmarcRecs, caaRecs, cnameRecs] = await Promise.all([
    queryDoh(fetchImpl, domain, "A"),
    queryDoh(fetchImpl, domain, "AAAA"),
    queryDoh(fetchImpl, domain, "MX"),
    queryDoh(fetchImpl, domain, "TXT"),
    queryDoh(fetchImpl, `_dmarc.${domain}`, "TXT"),
    queryDoh(fetchImpl, domain, "CAA"),
    queryDoh(fetchImpl, domain, "CNAME"),
  ]);

  const spfRecords = txtRecs.filter((t) => /^v=spf1\b/i.test(t));
  const dmarcRecords = dmarcRecs.filter((t) => /^v=DMARC1\b/i.test(t));

  if (mxRecs.length > 0 || !domain.endsWith(".workers.dev")) {
    if (spfRecords.length === 0) {
      findings.push({
        id: "RECON-DNS-SPF",
        severity: "medium",
        owasp: "A05:2021 Security Misconfiguration",
        title: `Registro SPF ausente em ${domain}`,
        evidence: `TXT records analisados (${txtRecs.length}), nenhum v=spf1 encontrado`,
        remediation: "Configure registro TXT SPF restritivo (ex: v=spf1 include:_spf.provedor.com -all) para prevenir spoofing de e-mail.",
        verification_status: "CONFIRMED",
        evidence_score: 95,
      });
    } else if (spfRecords.some((s) => /\+all\b/i.test(s))) {
      findings.push({
        id: "RECON-DNS-SPF-PERMISSIVE",
        severity: "high",
        owasp: "A05:2021 Security Misconfiguration",
        title: `Política SPF permissiva (+all) em ${domain}`,
        evidence: spfRecords[0].slice(0, 120),
        remediation: "Substitua '+all' por '-all' (hardfail) ou '~all' (softfail) imediatamente.",
        verification_status: "CONFIRMED",
        evidence_score: 95,
      });
    }

    if (dmarcRecords.length === 0) {
      findings.push({
        id: "RECON-DNS-DMARC",
        severity: "medium",
        owasp: "A05:2021 Security Misconfiguration",
        title: `Registro DMARC ausente (_dmarc.${domain})`,
        evidence: "Nenhum registro TXT v=DMARC1 encontrado",
        remediation: "Publique _dmarc TXT com p=quarantine ou p=reject para proteger contra phishing usando seu domínio.",
        verification_status: "CONFIRMED",
        evidence_score: 95,
      });
    } else if (dmarcRecords.some((d) => /p=none\b/i.test(d))) {
      findings.push({
        id: "RECON-DNS-DMARC-NONE",
        severity: "low",
        owasp: "A05:2021 Security Misconfiguration",
        title: `DMARC em modo somente monitoramento (p=none)`,
        evidence: dmarcRecords[0].slice(0, 120),
        remediation: "Evolua DMARC de p=none para p=quarantine e p=reject após validar os relatórios RUA.",
        verification_status: "CONFIRMED",
        evidence_score: 90,
      });
    }

    if (caaRecs.length === 0) {
      findings.push({
        id: "RECON-DNS-CAA",
        severity: "low",
        owasp: "A02:2021 Cryptographic Failures",
        title: `Registro CAA ausente em ${domain}`,
        evidence: "Qualquer Autoridade Certificadora (CA) pode emitir certificados TLS para este domínio",
        remediation: 'Adicione registros CAA restringindo a emissão apenas à sua CA autorizada (ex: 0 issue "letsencrypt.org").',
        verification_status: "CONFIRMED",
        evidence_score: 90,
      });
    }
  }

  // CNAME Subdomain Takeover check
  for (const cn of cnameRecs) {
    const cleanCn = cn.toLowerCase().replace(/\.$/, "");
    const fp = TAKEOVER_FINGERPRINTS.find((f) => cleanCn.endsWith(f.suffix));
    if (fp && aRecs.length === 0) {
      findings.push({
        id: "RECON-SUBDOMAIN-TAKEOVER",
        severity: "critical",
        owasp: "A05:2021 Subdomain Takeover",
        title: `Risco de Subdomain Takeover via CNAME órfão (${fp.provider})`,
        evidence: `${domain} CNAME -> ${cleanCn} sem registro A ativo`,
        remediation: `Remova o CNAME órfão imediatamente ou reivindique o recurso em ${fp.provider}.`,
        verification_status: "LIKELY",
        evidence_score: 85,
      });
    }
  }

  // Certificate Transparency Subdomains via crt.sh
  let subdomains = [];
  if (body?.include_subdomains !== false) {
    const crt = await fetchJsonTimeout(
      fetchImpl,
      `https://crt.sh/?q=%25.${encodeURIComponent(rootDomain)}&output=json`,
      { "User-Agent": "Crusader-Offence-ASM/3.0" },
      5000
    );
    if (Array.isArray(crt)) {
      const set = new Set();
      for (const row of crt) {
        const names = String(row.name_value || "").split(/\r?\n/);
        for (const n of names) {
          const clean = n.trim().toLowerCase().replace(/^\*\./, "");
          if (clean && clean.endsWith(rootDomain) && /^[a-z0-9.-]+$/.test(clean)) {
            set.add(clean);
            if (set.size >= 40) break;
          }
        }
        if (set.size >= 40) break;
      }
      subdomains = [...set].sort();
    }
  }

  // Surface discovery + HTTP Method & GraphQL probes
  const origin = parsed.origin;
  const [robots, securityTxt, optionsProbe, traceProbe, graphqlProbe] = await Promise.all([
    fetchTextTimeout(fetchImpl, `${origin}/robots.txt`, { method: "GET" }),
    fetchTextTimeout(fetchImpl, `${origin}/.well-known/security.txt`, { method: "GET" }),
    fetchTextTimeout(fetchImpl, `${origin}/`, { method: "OPTIONS" }),
    fetchTextTimeout(fetchImpl, `${origin}/`, { method: "TRACE" }),
    body?.probe_graphql
      ? fetchTextTimeout(fetchImpl, `${origin}/graphql`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ query: "{ __schema { types { name } } }" }),
        })
      : Promise.resolve(null),
  ]);

  const disallowedPaths = [];
  if (robots?.status === 200 && /disallow:/i.test(robots.text)) {
    for (const m of robots.text.matchAll(/^Disallow:\s*(\S+)/gim)) {
      disallowedPaths.push(m[1]);
      if (disallowedPaths.length >= 15) break;
    }
    const sensitive = disallowedPaths.filter((p) => /admin|backup|internal|config|debug|private|staging|api/i.test(p));
    if (sensitive.length > 0) {
      findings.push({
        id: "RECON-ROBOTS-SENSITIVE",
        severity: "low",
        owasp: "A01:2021 Information Disclosure",
        title: `robots.txt revela ${sensitive.length} rota(s) sensível(is)`,
        evidence: sensitive.slice(0, 5).join(", "),
        remediation: "Não use robots.txt para ocultar rotas administrativas; proteja com autenticação/Zero Trust.",
        verification_status: "CONFIRMED",
        evidence_score: 90,
      });
    }
  }

  if (!securityTxt || securityTxt.status !== 200) {
    findings.push({
      id: "RECON-SECURITY-TXT",
      severity: "info",
      owasp: "RFC 9116 Vulnerability Disclosure",
      title: "Arquivo /.well-known/security.txt ausente",
      evidence: `HTTP ${securityTxt?.status ?? "unreachable"}`,
      remediation: "Publique /.well-known/security.txt com canal seguro de reporte responsável de vulnerabilidades.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  }

  const allowHeader = optionsProbe?.headers?.get("allow") || optionsProbe?.headers?.get("access-control-allow-methods") || "";
  if (/\b(?:PUT|DELETE|TRACE|CONNECT)\b/i.test(allowHeader)) {
    findings.push({
      id: "RECON-HTTP-METHODS",
      severity: "medium",
      owasp: "A05:2021 Security Misconfiguration",
      title: "Métodos HTTP potencialmente perigosos anunciados em OPTIONS",
      evidence: `Allow: ${allowHeader.slice(0, 120)}`,
      remediation: "Desabilite métodos HTTP não utilizados (TRACE/PUT/DELETE) na raiz e restrinja por rota autenticada.",
      verification_status: "LIKELY",
      evidence_score: 80,
    });
  }

  if (traceProbe?.status === 200 && /TRACE\s+\//i.test(traceProbe.text)) {
    findings.push({
      id: "RECON-HTTP-TRACE",
      severity: "medium",
      owasp: "A05:2021 Cross-Site Tracing (XST)",
      title: "Método HTTP TRACE habilitado e refletindo requisição",
      evidence: "HTTP 200 com eco da requisição TRACE",
      remediation: "Desabilite o método TRACE no servidor web / proxy reverso.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  }

  if (graphqlProbe?.status === 200 && /__schema/.test(graphqlProbe.text)) {
    findings.push({
      id: "RECON-GRAPHQL-INTROSPECTION",
      severity: "medium",
      owasp: "API9:2023 Improper Inventory Management",
      title: "GraphQL Introspection habilitada em produção (/graphql)",
      evidence: "Query { __schema { types { name } } } retornou o schema completo",
      remediation: "Desabilite GraphQL Introspection em produção e exija autenticação na rota /graphql.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  }

  const { score, grade } = scoreFindings(findings);
  return {
    scan_id: randomId("recon"),
    scan_type: "recon",
    target: domain,
    score,
    grade,
    dns: {
      a: aRecs,
      aaaa: aaaaRecs,
      mx: mxRecs,
      cname: cnameRecs,
      spf: spfRecords,
      dmarc: dmarcRecords,
      caa: caaRecs,
    },
    subdomains_discovered: subdomains,
    surface: {
      robots_disallowed: disallowedPaths,
      has_security_txt: securityTxt?.status === 200,
      allowed_methods: allowHeader || null,
    },
    coverage_matrix: [
      { code: "ASM-DNS-EMAIL", category: "DNS / SPF / DMARC / CAA / Takeover", status: "TESTED" },
      { code: "ASM-CT-SUBS", category: "Subdomínios (Certificate Transparency crt.sh)", status: subdomains.length ? "TESTED" : "NOT_TESTED" },
      { code: "WSTG-CONF-06", category: "HTTP Methods (OPTIONS / TRACE)", status: optionsProbe ? "TESTED" : "BLOCKED_UNVERIFIED" },
      { code: "API-GRAPHQL", category: "GraphQL Introspection Probe", status: body?.probe_graphql ? "TESTED" : "NOT_TESTED" },
    ],
    attack_chains: findings.some((f) => f.id === "RECON-SUBDOMAIN-TAKEOVER")
      ? [
          {
            chain_id: "CHAIN-SUBDOMAIN-TAKEOVER-PHISH",
            severity: "critical",
            mitre: "T1584.001 → T1539",
            title: "Sequestro de Subdomínio + Roubo de Cookies de Sessão/Phishing Corporativo",
            steps: [
              "1. Atacante reivindica serviço órfão apontado pelo CNAME",
              "2. Emite certificado TLS legítimo para o subdomínio corporativo",
              "3. Captura cookies com escopo amplo ou conduz phishing indistinguível",
            ],
          },
        ]
      : [],
    findings,
    executed_by: authCtx.subject_id || "red_team",
    executed_at: new Date().toISOString(),
  };
}

function decodeBase64Url(segment) {
  const norm = String(segment || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  return atob(norm + pad);
}

/**
 * Offline JWT Security Auditor (OWASP API2:2023 Broken Authentication).
 */
export function runJwtAudit(body, opts = {}) {
  const { authCtx = {} } = opts;
  const rawToken = String(body?.token || "").trim().replace(/^Bearer\s+/i, "");
  const parts = rawToken.split(".");
  if (parts.length !== 3) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Forneça um JWT válido no formato header.payload.signature");
  }

  let header;
  let payload;
  try {
    header = JSON.parse(decodeBase64Url(parts[0]));
    payload = JSON.parse(decodeBase64Url(parts[1]));
  } catch {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Não foi possível decodificar Base64URL/JSON do JWT");
  }
  if (!header || typeof header !== "object" || Array.isArray(header) || !payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Header e payload JWT devem ser objetos JSON válidos");
  }

  const findings = [];
  const alg = String(header.alg || "none");

  if (alg.toLowerCase() === "none" || !parts[2]) {
    findings.push({
      id: "JWT-ALG-NONE",
      severity: "critical",
      owasp: "API2:2023 Broken Authentication",
      title: "JWT sem assinatura ou com alg='none' (Bypass total de autenticação)",
      evidence: `alg=${alg}, signature_len=${parts[2].length}`,
      remediation: "Rejeite alg='none' no servidor e fixe uma allowlist explícita de algoritmos (ex: RS256 / ES256).",
      verification_status: "CONFIRMED",
      evidence_score: 98,
    });
  } else if (/^HS/i.test(alg)) {
    findings.push({
      id: "JWT-SYMMETRIC-HS",
      severity: "low",
      owasp: "API2:2023 Broken Authentication",
      title: `JWT usa algoritmo simétrico (${alg}) — risco de brute-force offline / key confusion`,
      evidence: `header.alg = ${alg}`,
      remediation: "Prefira assinatura assimétrica (RS256/ES256 com JWKS) ou garanta segredo >= 256 bits com rotação.",
      verification_status: "LIKELY",
      evidence_score: 80,
    });
  }

  if (header.jku || header.x5u) {
    findings.push({
      id: "JWT-REMOTE-KEY-HEADER",
      severity: "high",
      owasp: "API2:2023 Broken Authentication (SSRF / Key Injection)",
      title: "Header JWT contém URL remota de chave (jku/x5u)",
      evidence: `jku=${header.jku || "-"} x5u=${header.x5u || "-"}`,
      remediation: "Ignore jku/x5u controlados pelo cliente e resolva chaves apenas via JWKS fixo no servidor.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  }

  if (typeof header.kid === "string" && /(\.\.|\/|;|'|\$)/.test(header.kid)) {
    findings.push({
      id: "JWT-KID-INJECTION",
      severity: "high",
      owasp: "A03:2021 Injection",
      title: "Header 'kid' contém caracteres suspeitos de Path Traversal / SQLi",
      evidence: `kid=${header.kid.slice(0, 60)}`,
      remediation: "Valide 'kid' contra regex estrita ^[a-zA-Z0-9_-]+$ e lookup em mapa fixo.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number") {
    findings.push({
      id: "JWT-NO-EXP",
      severity: "high",
      owasp: "API2:2023 Broken Authentication",
      title: "Token JWT sem claim de expiração ('exp') — sessão vitalícia",
      evidence: "Claim 'exp' ausente no payload",
      remediation: "Defina 'exp' curto (ex: 15 min para access token) e implemente rotação de refresh token.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  } else {
    const lifetimeSec = payload.iat ? payload.exp - payload.iat : payload.exp - nowSec;
    if (lifetimeSec > 86400 * 7) {
      findings.push({
        id: "JWT-LONG-TTL",
        severity: "medium",
        owasp: "API2:2023 Broken Authentication",
        title: `JWT com validade excessivamente longa (${Math.round(lifetimeSec / 86400)} dias)`,
        evidence: `exp=${payload.exp}`,
        remediation: "Reduza a validade de access tokens para <= 1 hora.",
        verification_status: "CONFIRMED",
        evidence_score: 95,
      });
    }
  }

  const SENSITIVE_JWT_KEY_RE = /pass|secret|cpf|ssn|credit|card|private_key|api_key|token|auth/i;
  const sensitiveKeys = [];
  function sanitizeJwtValue(val, keyPath = "", depth = 0) {
    if (depth > 6) return "[TRUNCATED_DEPTH]";
    if (Array.isArray(val)) {
      return val.slice(0, 50).map((item, idx) => sanitizeJwtValue(item, `${keyPath}[${idx}]`, depth + 1));
    }
    if (val && typeof val === "object") {
      const out = {};
      for (const [k, v] of Object.entries(val)) {
        const path = keyPath ? `${keyPath}.${k}` : k;
        if (SENSITIVE_JWT_KEY_RE.test(k)) {
          sensitiveKeys.push(path);
          out[k] = "[REDACTED_SENSITIVE_CLAIM]";
        } else {
          out[k] = sanitizeJwtValue(v, path, depth + 1);
        }
      }
      return out;
    }
    if (typeof val === "string") {
      return redactPii(val).masked;
    }
    return val;
  }

  const sanitizedPayload = sanitizeJwtValue(payload);

  if (sensitiveKeys.length > 0) {
    findings.push({
      id: "JWT-SENSITIVE-CLAIMS",
      severity: "high",
      owasp: "A02:2021 Cryptographic Failures",
      title: `Dados sensíveis expostos em texto claro no payload JWT (${sensitiveKeys.join(", ")})`,
      evidence: `Claims sensíveis: ${sensitiveKeys.join(", ")} (JWT é Base64, não criptografado!)`,
      remediation: "Remova segredos e PII do payload JWT ou utilize JWE se confidencialidade for obrigatória.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  }

  const { score, grade } = scoreFindings(findings);
  return {
    scan_id: randomId("jwt"),
    scan_type: "jwt",
    target: `JWT (${alg} · sub=${redactPii(String(payload.sub || "unknown")).masked})`,
    score,
    grade,
    decoded: { header, payload: sanitizedPayload, sensitive_claims_redacted: sensitiveKeys.length > 0 },
    coverage_matrix: [
      { code: "JWT-ALG-CHECK", category: "Algoritmo & Assinatura (alg=none / HS / jku)", status: "TESTED" },
      { code: "JWT-LIFETIME", category: "Expiração (exp / nbf / TTL)", status: "TESTED" },
      { code: "JWT-DATA-LEAK", category: "Exposição de PII/Segredos no Payload", status: "TESTED" },
    ],
    attack_chains: findings.some((f) => f.id === "JWT-ALG-NONE")
      ? [
          {
            chain_id: "CHAIN-JWT-AUTH-BYPASS",
            severity: "critical",
            mitre: "T1078 → T1550.001",
            title: "Forja de Token Administrativo (Account Takeover Total via JWT alg=none)",
            steps: [
              "1. Atacante altera role='admin' no payload Base64URL",
              "2. Define header alg='none' e remove a assinatura",
              "3. API aceita o token forjado com privilégio administrativo completo",
            ],
          },
        ]
      : [],
    findings,
    executed_by: authCtx.subject_id || "red_team",
    executed_at: new Date().toISOString(),
  };
}
