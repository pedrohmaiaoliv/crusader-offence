# CRUSADER OFFENCE — Red Team & Pentest Híbrido

Plataforma ofensiva (Red Team / AppSec / Pentest Híbrido) da **Suíte Crusader**, construída sobre **Cloudflare Workers + KV + Service Bindings** com arquitetura híbrida **Cloud + Red Probe LAN**.

- **Produção:** `https://crusader-offence.crusader-ciber.workers.dev`
- **Irmão Blue Team (SOC):** [`pedrohmaiaoliv/crusader-soc`](https://github.com/pedrohmaiaoliv/crusader-soc) (`https://crusader-soc.crusader-ciber.workers.dev`)
- **Observatório OSINT:** `https://crusader-kingdom-of-ciber.crusader-ciber.workers.dev`

## Capacidades Principais
1. **Recon Externo & ASM (`src/recon.mjs`):** DNS via Cloudflare DoH (SPF, DMARC, CAA), descoberta de subdomínios (`crt.sh`), checagem de Subdomain Takeover, `robots.txt`/`security.txt`, `OPTIONS/TRACE` e GraphQL Introspection.
2. **Rede Interna & Portas (`src/internal-scan.mjs`, `scripts/local-server.mjs`, `scripts/red-probe.mjs`):**
   - Scanner TCP paralelo local (`/24` completa — 254 IPs) com verificação de protocolos (Redis, Docker API, Elasticsearch, HTTP Title/Server, SSH/FTP banners).
   - **Crusader Red Probe:** sensor LAN de saída HTTPS assinado com **HMAC-SHA256** (`PROBE_HMAC_SECRET`) para executar scans na rede interna a partir do painel na nuvem.
   - Importador de **Nmap XML** e **Nuclei JSONL** com detecção de cadeias de movimentação lateral.
3. **Web DAST & Auditor JWT (`src/pentest.mjs`, `src/recon.mjs`):** Headers de segurança, análise de bundles JS, auditoria de tokens JWT (`alg=none`, `kid` injection, ausência de `exp`, claims sensíveis).
4. **Código SAST & SCA (`src/pentest.mjs`):** Regras estáticas + consulta de CVEs no **OSV.dev** via `package.json` + parecer opcional com IA.
5. **Ponte Purple Team (`SOC_SVC`):** Promoção direta de achados para o registro de riscos GRC do **Crusader SOC** com assinatura **HMAC-SHA256** serviço-a-serviço (`INTERNAL_BRIDGE_SECRET`).

## Segurança & Autenticação (Zero Trust)
- Modo padrão de deploy: **`ENV_MODE="production"`** (*fail-closed*).
- Suporte a **Cloudflare Access JWT (RS256 JWKS)** e **Login de Operador** (`OPERATOR_ACCESS_KEY`) com cookie criptografado `HttpOnly; Secure; SameSite=Strict`.
- Servidor local protegido contra **DNS Rebinding** (`Host` estrito loopback), **CSRF** (`Origin`/`Sec-Fetch-Site`) e DoS de payload (limite 2 MB).
- Red Probes autenticados com HMAC-SHA256 + janela anti-replay (90s) e bloqueio de loopback remoto (`127.0.0.0/8`).

## Como Rodar Localmente
```bash
# 1. Rodar testes automatizados
npm test

# 2. Subir o console local com scanner TCP /24 nativo (http://127.0.0.1:8789)
node scripts/local-server.mjs

# 3. Conectar o Red Probe LAN à nuvem (requer PROBE_HMAC_SECRET no .dev.vars ou ambiente)
npm run probe
```

## Deploy na Cloudflare
```bash
node scripts/build.mjs
cf deploy --prebuilt --secrets-file .dev.vars
```
> **Nunca** versione `.dev.vars` (já bloqueado no `.gitignore`).
