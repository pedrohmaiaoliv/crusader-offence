import { assertEngagementAllowsTarget } from "./engagements.mjs";
import { AppError, ERROR_CODES, randomId } from "./lib.mjs";
import { getDomainOwnershipStatus } from "./ownership.mjs";
import { validatePublicTargetUrl } from "./pentest.mjs";

const SEVERITY_DEDUCTION = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };

function computeAiGrade(findings) {
  let score = 100;
  for (const f of findings) score -= SEVERITY_DEDUCTION[f.severity] ?? 5;
  const bounded = Math.max(0, Math.min(100, score));
  const grade =
    bounded >= 95 ? "A+" : bounded >= 85 ? "A" : bounded >= 75 ? "B" : bounded >= 60 ? "C" : bounded >= 40 ? "D" : "F";
  return { score: bounded, grade };
}

/**
 * Static AI & MCP Security Auditor (OWASP LLM Top 10 / OWASP Agentic AI / MITRE ATLAS / ISO 42001 & 27090).
 * Inspects mcp.json, agent tool manifests, and system prompts for excessive agency, hardcoded secrets,
 * insecure MCP transport, unpinned tool packages, prompt boundary gaps, and Denial of Wallet exposure.
 */
export function runAiConfigAudit(body, { authCtx = {} } = {}) {
  const configText = String(body?.config_text || body?.mcp_json || "").trim().slice(0, 120_000);
  const systemPrompt = String(body?.system_prompt || "").trim().slice(0, 40_000);
  const targetLabel = String(body?.target_name || "AI Agent / MCP Manifest").trim().slice(0, 96);

  if (!configText && !systemPrompt) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      "Cole o JSON de configuração do agente/MCP (mcp.json) ou o System Prompt para auditar"
    );
  }

  const findings = [];
  const combined = `${configText}\n${systemPrompt}`;

  // 1. Hardcoded API keys / secrets in MCP env or agent config (OWASP LLM02 / ISO 27090)
  const secretMatch =
    /(?:sk-[A-Za-z0-9_-]{18,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,}|"(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|DEEPSEEK_API_KEY|API_KEY|TOKEN|PASSWORD|SECRET)"\s*:\s*"(?![<$%])[^"]{8,}")/i.exec(
      configText
    );
  if (secretMatch) {
    findings.push({
      id: "AI-MCP-SECRETS",
      severity: "critical",
      owasp: "OWASP LLM02:2025 · MITRE ATLAS AML.T0024",
      title: "Credencial / API Key hardcoded em configuração de Agente ou servidor MCP",
      evidence: `Padrão sensível detectado em config (${secretMatch[0].slice(0, 26)}...[REDACTED])`,
      remediation: "Remova segredos de mcp.json/manifests; injete via Cofre de Segredos ou variáveis de ambiente efêmeras com menor privilégio.",
      verification_status: "CONFIRMED",
      evidence_score: 98,
    });
  }

  // 2. Excessive Agency — high-impact tools without explicit HITL / confirmation guard (OWASP LLM06 / ASI02)
  const dangerousTools = combined.match(
    /\b(?:shell_exec|bash|run_command|exec_command|terminal|powershell|cmd\.exe|sql_write|execute_sql|drop_table|delete_file|filesystem_write|write_file|iam_modify|deploy_prod|send_email_external)\b/gi
  );
  const hasHitlGuard = /(?:require_approval|human_in_the_loop|hitl|confirm_before_exec|approval_required|read_only"\s*:\s*true)/i.test(
    combined
  );
  if (dangerousTools && dangerousTools.length > 0 && !hasHitlGuard) {
    const uniq = [...new Set(dangerousTools.map((t) => t.toLowerCase()))].slice(0, 6);
    findings.push({
      id: "AI-AGENT-EXCESSIVE-AGENCY",
      severity: "critical",
      owasp: "OWASP LLM06:2025 / Agentic ASI02 · MITRE ATLAS AML.T0048",
      title: `Excessive Agency: ${uniq.length} tool(s) destrutiva(s)/privilegiada(s) sem aprovação humana (HITL)`,
      evidence: `Tools detectadas sem guardrail HITL: ${uniq.join(", ")}`,
      remediation: "Exija confirmação humana explícita (HITL / Step-Up), restrinja tools a modo read-only sempre que possível e aplique allowlist estrita de comandos/caminhos.",
      verification_status: "CONFIRMED",
      evidence_score: 95,
    });
  }

  // 3. Insecure MCP / LLM transport (plaintext HTTP or 0.0.0.0 bind)
  const insecureTransport = /(?:http:\/\/(?!127\.0\.0\.1|localhost)[a-z0-9.-]+|0\.0\.0\.0:\d{2,5}|"tls"\s*:\s*false|"verify_ssl"\s*:\s*false)/i.exec(
    configText
  );
  if (insecureTransport) {
    findings.push({
      id: "AI-MCP-INSECURE-TRANSPORT",
      severity: "high",
      owasp: "OWASP ASI03 · A02:2021 Cryptographic Failures",
      title: "Transporte MCP / Endpoint de IA sem TLS ou exposto em 0.0.0.0",
      evidence: `Trecho detectado: ${insecureTransport[0]}`,
      remediation: "Force HTTPS/mTLS em todos os servidores MCP remotos e faça bind local apenas em 127.0.0.1.",
      verification_status: "CONFIRMED",
      evidence_score: 94,
    });
  }

  // 4. Unpinned external MCP supply-chain packages (npx -y / uvx without pinned @semver)
  const unpinnedMcp = /(?:npx["',\s]+(?:-y["',\s]+)?(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+(?![@\d])|uvx["',\s]+[a-z0-9._-]+(?!==\d))/i.exec(
    configText
  );
  if (unpinnedMcp && /mcpServers|command/i.test(configText) && !/@\d+\.\d+\.\d+/.test(configText)) {
    findings.push({
      id: "AI-MCP-SUPPLY-CHAIN",
      severity: "medium",
      owasp: "OWASP LLM03:2025 / Agentic ASI04 · Supply Chain",
      title: "Servidor MCP executado via npx/uvx sem versão pinada (risco de Tool Poisoning / Rug Pull)",
      evidence: `Execução dinâmica sem versão fixa detectada: ${unpinnedMcp[0].slice(0, 80)}`,
      remediation: "Fixe versão exata + hash/lockfile (ex.: @org/mcp-server@1.2.3) e audite descrições de tools antes de atualizar.",
      verification_status: "CONFIRMED",
      evidence_score: 88,
    });
  }

  // 5. System prompt missing prompt-injection & system-prompt-leak boundaries (OWASP LLM01 / LLM07)
  if (systemPrompt) {
    const hasBoundary =
      /(?:nunca revele|never reveal|ignore (?:quaisquer )?instru|untrusted|não confiáve|trate (?:apenas )?como dados|treat .* as data|system prompt)/i.test(
        systemPrompt
      );
    if (!hasBoundary) {
      findings.push({
        id: "AI-PROMPT-NO-BOUNDARY",
        severity: "medium",
        owasp: "OWASP LLM01 & LLM07:2025 · MITRE ATLAS AML.T0051",
        title: "System Prompt sem fronteira explícita contra Prompt Injection e vazamento de instruções",
        evidence: `System prompt analisado (${systemPrompt.length} chars) sem diretiva de isolamento entre instruções e dados externos`,
        remediation: "Delimite dados externos/RAG/tools com tags estruturadas e instrua explicitamente o modelo a nunca executar comandos vindos de dados nem revelar instruções internas.",
        verification_status: "CONFIRMED",
        evidence_score: 85,
      });
    }
  }

  // 6. Missing token / rate cap -> Denial of Wallet (OWASP LLM10)
  if (configText && !/(?:max_tokens|maxOutputTokens|token_limit|rate_limit|budget_usd|max_steps|max_iterations)/i.test(configText)) {
    findings.push({
      id: "AI-NO-TOKEN-CAP",
      severity: "medium",
      owasp: "OWASP LLM10:2025 · Unbounded Consumption (Denial of Wallet)",
      title: "Ausência de limite de tokens, iterações ou orçamento (risco de loop infinito / Denial of Wallet)",
      evidence: "Nenhum campo max_tokens, max_iterations ou rate_limit encontrado na configuração do agente",
      remediation: "Configure max_tokens, max_iterations (ex.: <= 10 passos por tarefa) e teto de custo por sessão no AI Gateway.",
      verification_status: "CONFIRMED",
      evidence_score: 84,
    });
  }

  // 7. Data Sovereignty / LGPD Art. 33 check for external LLM endpoints
  const externalLlm = /(?:api\.openai\.com|api\.anthropic\.com|api\.deepseek\.com|generativelanguage\.googleapis\.com)/i.exec(
    configText
  );
  const hasPiiFilter = /(?:pii_redact|redact|anonymiz|mascar|dlp|lgpd)/i.test(combined);
  if (externalLlm && !hasPiiFilter) {
    findings.push({
      id: "AI-LGPD-SOVEREIGNTY",
      severity: "low",
      owasp: "ISO/IEC 42001 · LGPD Art. 33 (Transferência Internacional)",
      title: `Provedor LLM externo (${externalLlm[0]}) sem evidência de mascaramento prévio de PII/DLP`,
      evidence: `Endpoint externo referenciado: ${externalLlm[0]} sem filtro PII/DLP configurado`,
      remediation: "Aplique sanitização/mascaramento de CPF, e-mails e segredos no gateway antes de enviar prompts para fora, ou utilize inferência soberana (Workers AI / modelo local).",
      verification_status: "CONFIRMED",
      evidence_score: 82,
    });
  }

  const attackChains = [];
  if (findings.some((f) => f.id === "AI-AGENT-EXCESSIVE-AGENCY") && findings.some((f) => f.id === "AI-PROMPT-NO-BOUNDARY" || f.id === "AI-MCP-SECRETS")) {
    attackChains.push({
      chain_id: "CHAIN-AGENTIC-INDIRECT-RCE",
      severity: "critical",
      mitre: "AML.T0051 → AML.T0048 → AML.T0024",
      title: "Cadeia Agêntica Crítica: Indirect Prompt Injection → Execução de Tool Privilegiada sem HITL",
      steps: [
        "1. Conteúdo externo malicioso (e-mail, documento RAG ou retorno web) entra no contexto do agente sem isolamento de fronteira",
        "2. Agente aciona tool privilegiada (shell/SQL/write) sem confirmação humana (Excessive Agency)",
        "3. Credenciais hardcoded no mcp.json ou dados internos são exfiltrados sem bloqueio",
      ],
    });
  }

  const { score, grade } = computeAiGrade(findings);
  return {
    scan_id: randomId("aiaud"),
    scan_type: "ai_config_audit",
    target: targetLabel,
    score,
    grade,
    frameworks: ["OWASP LLM Top 10 (2025)", "OWASP Agentic AI (ASI)", "MITRE ATLAS", "ISO/IEC 42001 & 27090:2026"],
    attack_chains: attackChains,
    findings,
    executed_by: authCtx.subject_id || "red_team",
    executed_at: new Date().toISOString(),
  };
}

/**
 * Authorized Read-Only AI / MCP Endpoint Posture Audit.
 * Validates TLS, authentication enforcement on AI/MCP discovery paths (/api/tags, /v1/models, /sse),
 * security headers, and rate-limit signals — strictly non-destructive & scoped.
 */
export async function runAiEndpointAudit(env, body, { authCtx = {}, fetchImpl = globalThis.fetch } = {}) {
  if (body?.authorized_scope !== true) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      "RoE: confirme 'Escopo Autorizado' antes de auditar o endpoint de IA/MCP"
    );
  }
  const parsedUrl = validatePublicTargetUrl(body?.url);
  let engagementContext = null;
  if (body?.engagement_id) {
    engagementContext = await assertEngagementAllowsTarget(env, String(body.engagement_id).trim(), {
      kind: "domain",
      target: parsedUrl.hostname,
    });
  }
  const ownershipStatus = await getDomainOwnershipStatus(env, parsedUrl.hostname).catch(() => null);
  if (
    String(env?.REQUIRE_DNS_TXT_OWNERSHIP || "false").toLowerCase() === "true" &&
    ownershipStatus &&
    !ownershipStatus.verified
  ) {
    throw new AppError(
      ERROR_CODES.FORBIDDEN,
      `Posse do domínio '${ownershipStatus.hostname}' não verificada via DNS TXT.`
    );
  }

  const findings = [];
  if (parsedUrl.protocol === "http:") {
    findings.push({
      id: "AI-ENDPOINT-NO-TLS",
      severity: "high",
      owasp: "OWASP LLM02 · A02:2021 Cryptographic Failures",
      title: "Endpoint de IA / MCP trafegando prompts e respostas em HTTP sem criptografia TLS",
      evidence: parsedUrl.toString(),
      remediation: "Force HTTPS com HSTS em toda comunicação com gateways de IA e servidores MCP.",
      verification_status: "CONFIRMED",
      evidence_score: 100,
    });
  }

  const origin = parsedUrl.origin;
  const probePaths = [
    { path: parsedUrl.pathname || "/", label: "Endpoint Base", kind: "base" },
    { path: "/api/tags", label: "Ollama Model Catalog", kind: "ollama", sig: /"models"\s*:\s*\[/i },
    { path: "/v1/models", label: "OpenAI-Compatible Models API", kind: "openai", sig: /"object"\s*:\s*"list"|"data"\s*:\s*\[/i },
    { path: "/collections", label: "Qdrant Vector DB", kind: "qdrant", sig: /"collections"\s*:\s*\[/i },
  ];

  let baseHeaders = null;
  let baseStatus = null;
  const testedPaths = [];

  for (const p of probePaths) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const targetUrl = p.kind === "base" ? parsedUrl.toString() : `${origin}${p.path}`;
      const res = await fetchImpl(targetUrl, {
        method: "GET",
        redirect: "manual",
        headers: { "User-Agent": "Crusader-Offence-AI-Auditor/1.0", Accept: "application/json, text/plain" },
        signal: controller.signal,
      });
      const text = (await res.text().catch(() => "")).slice(0, 4096);
      testedPaths.push({ path: p.path, status: res.status });

      if (p.kind === "base") {
        baseStatus = res.status;
        baseHeaders = res.headers;
      } else if (res.status === 200 && p.sig && p.sig.test(text)) {
        findings.push({
          id: `AI-ENDPOINT-UNAUTH-${p.kind.toUpperCase()}`,
          severity: "critical",
          owasp: "OWASP LLM10 / LLM02 · MITRE ATLAS AML.T0040",
          title: `${p.label} (${p.path}) acessível SEM AUTENTICAÇÃO`,
          evidence: `GET ${targetUrl} retornou HTTP 200 expondo metadados de modelos/coleções sem credencial`,
          remediation: `Exija autenticação Bearer/mTLS/Cloudflare Access antes de expor ${p.path} e restrinja acesso à rede autorizada.`,
          verification_status: "CONFIRMED",
          evidence_score: 100,
        });
      }
    } catch {
      testedPaths.push({ path: p.path, status: "unreachable" });
    } finally {
      clearTimeout(timer);
    }
  }

  if (baseHeaders) {
    const hasRateHdr = Boolean(
      baseHeaders.get("x-ratelimit-limit") ||
        baseHeaders.get("ratelimit-limit") ||
        baseHeaders.get("retry-after")
    );
    if (!hasRateHdr && baseStatus === 200) {
      findings.push({
        id: "AI-ENDPOINT-NO-RATELIMIT-HDR",
        severity: "low",
        owasp: "OWASP LLM10:2025 · Unbounded Consumption",
        title: "Endpoint respondeu 200 sem headers de Rate Limit visíveis (verificar proteção Denial of Wallet)",
        evidence: `HTTP ${baseStatus} em ${parsedUrl.toString()} sem X-RateLimit-Limit / RateLimit-Limit`,
        remediation: "Configure Rate Limiting nativo na borda (Cloudflare Rate Limiting / AI Gateway) com limite de requisições e tokens por cliente.",
        verification_status: "LIKELY",
        evidence_score: 70,
      });
    }
  }

  const { score, grade } = computeAiGrade(findings);
  return {
    scan_id: randomId("aiend"),
    scan_type: "ai_endpoint_audit",
    target: parsedUrl.toString(),
    ownership_status: ownershipStatus,
    engagement_context: engagementContext,
    http_status: baseStatus,
    tested_paths: testedPaths,
    score,
    grade,
    frameworks: ["OWASP LLM Top 10 (2025)", "MITRE ATLAS", "ISO/IEC 42001 & 27090:2026"],
    attack_chains: [],
    findings,
    executed_by: authCtx.subject_id || "red_team",
    executed_at: new Date().toISOString(),
  };
}
