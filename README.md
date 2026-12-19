# CRUSADER OFFENCE — Red Team, Pentest Híbrido & Auditoria de IA/MCP

Plataforma ofensiva (Red Team · Pentest Externo, Rede Interna & AI/MCP Security) da **Suíte Crusader**, executada sobre **Cloudflare Workers + KV + Service Bindings** com arquitetura híbrida **Cloud + Red Probe LAN**.

- **Produção:** `https://crusader-offence.crusader-ciber.workers.dev`
- **Irmão Blue Team (SOC):** [`pedrohmaiaoliv/crusader-soc`](https://github.com/pedrohmaiaoliv/crusader-soc) (`https://crusader-soc.crusader-ciber.workers.dev`)
- **Observatório OSINT (Kingdom):** [`pedrohmaiaoliv/crusader-koc`](https://github.com/pedrohmaiaoliv/crusader-koc) (`https://crusader-kingdom-of-ciber.crusader-ciber.workers.dev`)

---

## Arquitetura Híbrida (Nuvem ↔ Rede Interna)

```mermaid
flowchart LR
  UI["Console Red Team (SPA CSP script-src 'self')"] -->|"Cookie HttpOnly / CF Access JWT"| OFF["Crusader Offence Worker"]
  OFF --> KV[("Cloudflare KV (Engagements, Fila Probe, Laudos)")]
  PROBE["Crusader Red Probe (LAN Windows/Linux)"] -->|"Outbound HTTPS + HMAC-SHA256 v2 (Nonce)"| OFF
  PROBE -->|"Scan TCP /24 + Nmap + Banners + Shadow AI"| LAN["Rede Interna Autorizada (RFC1918 / IPv6 ULA)"]
  OFF -->|"Service Binding SOC_SVC + Purple Bridge HMAC"| SOC["Crusader SOC (GRC Risk Register)"]
```

---

## Capacidades Principais

1. **Engagements (Rules of Engagement — RoE) & Kill Switch (`src/engagements.mjs`):**
   - Contratos de autorização com escopo explícito (CIDRs IPv4, hosts IPv6 ULA `/128` e domínios), janela de vigência, perfil de intensidade e **Kill Switch instantâneo por Engagement** (aborta jobs pendentes e bloqueia novas execuções).
2. **Recon Externo, Posse DNS TXT & Web DAST (`src/recon.mjs`, `src/ownership.mjs`, `src/pentest.mjs`):**
   - Verificação de posse de domínio via **DNS TXT (DoH)** com desafio HMAC-SHA256 derivado de `OWNERSHIP_HMAC_SECRET` dedicado.
   - Recon DNS (SPF, DMARC, CAA), subdomínios (`crt.sh`), checagens de superfície web, headers de segurança, análise de bundles JS e proteção anti-SSRF IPv4/IPv6 (bloqueando loopback, IMDS `169.254.169.254`, RFC1918, ULA `fc00::/7` e link-local `fe80::/10` sem falsos bloqueios em domínios públicos `fc*`/`fd*`).
3. **Rede Interna Dual-Stack & Crusader Red Probe (`src/internal-scan.mjs`, `scripts/red-probe.mjs`, `scripts/local-server.mjs`):**
   - **Red Probe LAN:** sensor de saída HTTPS assinado com **HMAC-SHA256 v2 + nonce anti-replay**, controle de **Ativar/Pausar na nuvem**, detecção automática de `nmap`, scanner TCP paralelo (`/24` completa + IPv6 ULA) e detecção de portas **Shadow AI** (Ollama `11434`, Qdrant `6333`, LiteLLM `4000`, n8n `5678`, LangFlow `7860`, ComfyUI `8188`).
   - Importador **Nmap XML** e **Nuclei JSONL** autenticado via `AGENT_IMPORT_TOKEN` de privilégio mínimo (restrito a `/api/v1/internal/import`), com correlação Banner→CVE/CISA KEV classificada honestamente como `LIKELY` (devido a backports de distribuições) e cadeias de ataque isoladas por host.
4. **AppSec: Auditor JWT & SAST/SCA (`src/recon.mjs`, `src/pentest.mjs`):**
   - Auditoria de tokens JWT (`alg=none`, `kid` path traversal, ausência de `exp`, claims sensíveis) com composição de cadeia `CHAIN-JWT-AUTH-BYPASS`.
   - Regras estáticas SAST + consulta de CVEs no **OSV.dev** via `package.json` (revisão externa via DeepSeek desativada por padrão, exigindo opt-in `ALLOW_EXTERNAL_LLM_DEEPSEEK="true"`).
5. **AI & MCP Security Auditor (`src/ai-audit.mjs`):**
   - Parser estruturado `JSON.parse()` para manifestos `mcp.json` / agentes: detecta **Excessive Agency** (exigindo `require_approval === true` por servidor/tool), segredos hardcoded (100% redigidos via `redactPii`), supply-chain `npx`/`uvx` sem versão pinada, transporte sem TLS, ausência de limites de tokens/iterações e falta de fronteira em System Prompt (OWASP LLM Top 10, Agentic ASI, MITRE ATLAS).
   - Auditoria não-destrutiva de endpoints de IA/MCP (`/api/tags`, `/v1/models`, `/collections`) com leitura streaming limitada.
6. **Ponte Purple Team (`SOC_SVC`):**
   - Promoção autenticada de achados direto para o registro de riscos GRC do **Crusader SOC** via Service Binding + HMAC-SHA256 (`INTERNAL_BRIDGE_SECRET`).

---

## Transparência Arquitetural (Controles Profundos vs. Hygiene Checks)

| Módulo | Natureza Real | Limite / Escopo Honesto |
|---|---|---|
| **Red Probe LAN + TCP/Nmap + Shadow AI** | **Varredura Real de Rede** | Executa TCP connect, banners e probes seguros reais na LAN autorizada (RFC1918/ULA). |
| **AI & MCP Config Auditor** | **Análise Estruturada JSON** | Parseia árvores `mcpServers`/tools reais; fallback regex apenas quando a entrada não é JSON válido. |
| **JWT Auditor & Engagements RoE** | **Verificação Determinística** | Valida cabeçalho/claims JWT e bloqueia escopo fora do contrato antes da execução. |
| **Web DAST & SAST** | **Hygiene Checks Rápidos** | Verifica headers, bundles JS, sinks estáticos e CVEs OSV.dev; não substitui DAST autenticado completo (Burp/ZAP) nem SAST AST compilado (Semgrep/CodeQL). |
| **Banner → CVE Matcher** | **Indicador `LIKELY`** | Correlação por versão de banner (distros Linux aplicam backports; sempre validar com patch-level local). |

---

## Segurança & Autenticação (Zero Trust)

- **Fail-Closed em Produção (`ENV_MODE="production"`):** exige **Cloudflare Access JWT (RS256 JWKS com validação estrita de `iss`, `aud`, `kid` exato e `amr` MFA)** ou **Sessão de Operador** (`OPERATOR_ACCESS_KEY` independente da chave do SOC, cookie `HttpOnly; Secure; SameSite=Strict`, `mfa_verified: false` honesto).
- **Rate Limiting na Borda (`AUTH_LIMITER`):** aplicado em login, `Authorization: Bearer` e `/api/v1/internal/import`.
- **Segredos Dedicados:** `OPERATOR_ACCESS_KEY`, `PROBE_HMAC_SECRET`, `AGENT_IMPORT_TOKEN`, `OWNERSHIP_HMAC_SECRET` e `INTERNAL_BRIDGE_SECRET` isolados por função.

---

## Como Rodar Localmente

```bash
# 1. Rodar testes automatizados (18 suítes)
npm test

# 2. Conectar o Red Probe LAN à nuvem (lê PROBE_HMAC_SECRET do .dev.vars)
npm run probe

# 3. (Opcional Windows) Instalar/remover Red Probe no logon automático
npm run probe:install
npm run probe:uninstall

# 4. Subir console local com scanner TCP /24 nativo (http://127.0.0.1:8789)
node scripts/local-server.mjs
```

## Deploy na Cloudflare

```bash
npm run build
cf deploy --prebuilt --secrets-file .dev.vars
```
> **Nunca** versione `.dev.vars` (já bloqueado no `.gitignore`).
