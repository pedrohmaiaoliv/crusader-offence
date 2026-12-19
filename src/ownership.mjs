import { hmacSha256B64Url } from "./auth.mjs";
import { AppError, ERROR_CODES } from "./lib.mjs";

const OWNED_SUITE_HOSTS = new Set([
  "crusader-soc.crusader-ciber.workers.dev",
  "crusader-offence.crusader-ciber.workers.dev",
  "crusader-kingdom-of-ciber.crusader-ciber.workers.dev",
]);

export function extractTargetHostname(rawInput) {
  const s = String(rawInput || "").trim();
  if (!s) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Informe um domínio ou URL pública para verificar posse");
  }
  let host = s;
  if (/^https?:\/\//i.test(s)) {
    try {
      host = new URL(s).hostname;
    } catch {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, "URL inválida para verificação de posse");
    }
  } else {
    host = s.split("/")[0].split(":")[0];
  }
  const clean = host.toLowerCase().replace(/\.+$/, "").trim();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(clean)) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, `Hostname inválido para DNS TXT: '${clean}'`);
  }
  return clean;
}

export function isOwnedSuiteDomain(hostname) {
  const clean = String(hostname || "").toLowerCase().trim();
  return OWNED_SUITE_HOSTS.has(clean);
}

export async function computeOwnershipTxtRecord(hostname, env = {}) {
  // Never derive public DNS TXT tokens directly from OPERATOR_ACCESS_KEY (prevents offline cracking oracle!)
  const dedicatedSecret =
    typeof env?.OWNERSHIP_HMAC_SECRET === "string" && env.OWNERSHIP_HMAC_SECRET.length >= 16
      ? env.OWNERSHIP_HMAC_SECRET
      : null;
  const fallbackSecret =
    typeof env?.INTERNAL_BRIDGE_SECRET === "string" && env.INTERNAL_BRIDGE_SECRET.length >= 16
      ? `ownership-subkey:${env.INTERNAL_BRIDGE_SECRET}`
      : env?.ENV_MODE === "local-demo"
        ? "local-demo-ownership-hmac-key"
        : null;
  const key = dedicatedSecret || fallbackSecret;
  if (!key) {
    throw new AppError(
      ERROR_CODES.INTERNAL_ERROR,
      "OWNERSHIP_HMAC_SECRET não configurada em produção — recusa gerar desafio DNS TXT com chave fraca"
    );
  }
  const mac = await hmacSha256B64Url(key, `crusader-ownership-v2:${hostname.toLowerCase()}`);
  return `crusader-verify=${mac.replace(/[^a-zA-Z0-9]/g, "").slice(0, 22).toLowerCase()}`;
}

export async function getDomainOwnershipStatus(env, rawTarget) {
  const hostname = extractTargetHostname(rawTarget);
  const expectedTxt = await computeOwnershipTxtRecord(hostname, env);

  if (isOwnedSuiteDomain(hostname)) {
    return {
      hostname,
      verified: true,
      method: "crusader_suite_owned",
      expected_txt_record: expectedTxt,
      verified_at: null,
      instruction: "Domínio nativo da Suíte Crusader — posse pré-autorizada.",
    };
  }

  if (env?.TI_KV) {
    try {
      const cached = await env.TI_KV.get(`offence:verified_domain:${hostname}`, "json");
      if (cached && cached.verified && cached.token === expectedTxt) {
        return {
          hostname,
          verified: true,
          method: "dns_txt_verified",
          expected_txt_record: expectedTxt,
          verified_at: cached.verified_at || null,
          instruction: "Posse confirmada via registro DNS TXT (cache válido por 30 dias).",
        };
      }
    } catch {
      // ignore KV error
    }
  }

  return {
    hostname,
    verified: false,
    method: "unverified",
    expected_txt_record: expectedTxt,
    verified_at: null,
    instruction: `Crie um registro DNS TXT no domínio '${hostname}' com o valor '${expectedTxt}' e clique em Verificar Posse DNS TXT.`,
  };
}

/**
 * Queries Cloudflare DNS-over-HTTPS (DoH) for TXT records on the target hostname
 * and verifies whether the deterministic `crusader-verify=<token>` record is present.
 */
export async function verifyDomainOwnershipDnsTxt(env, rawTarget, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const hostname = extractTargetHostname(rawTarget);
  const expectedTxt = await computeOwnershipTxtRecord(hostname, env);

  if (isOwnedSuiteDomain(hostname)) {
    return {
      hostname,
      verified: true,
      method: "crusader_suite_owned",
      expected_txt_record: expectedTxt,
      txt_records_found: [],
      verified_at: new Date().toISOString(),
    };
  }

  const dohUrl = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=TXT`;
  let res;
  try {
    res = await fetchImpl(dohUrl, {
      method: "GET",
      headers: { Accept: "application/dns-json", "User-Agent": "Crusader-Offence-Ownership-Verifier/1.0" },
    });
  } catch (err) {
    throw new AppError(ERROR_CODES.UPSTREAM_UNAVAILABLE, `Falha ao consultar DNS-over-HTTPS: ${err?.message || "network_error"}`);
  }
  if (!res.ok) {
    throw new AppError(ERROR_CODES.UPSTREAM_UNAVAILABLE, `DNS-over-HTTPS retornou HTTP ${res.status}`);
  }

  const dnsJson = await res.json().catch(() => ({}));
  const answers = Array.isArray(dnsJson?.Answer) ? dnsJson.Answer : [];
  const txtValues = answers
    .filter((a) => Number(a?.type) === 16 && typeof a?.data === "string")
    .map((a) => a.data.replace(/^"|"$/g, "").replace(/"\s*"/g, "").trim());

  const matched = txtValues.some((v) => v.includes(expectedTxt));
  const nowIso = new Date().toISOString();
  if (matched && env?.TI_KV) {
    try {
      await env.TI_KV.put(
        `offence:verified_domain:${hostname}`,
        JSON.stringify({
          hostname,
          verified: true,
          token: expectedTxt,
          verified_at: nowIso,
          verified_by: opts.actorId || "operator",
        }),
        { expirationTtl: 60 * 60 * 24 * 30 }
      );
    } catch {
      // ignore KV write failure
    }
  }

  return {
    hostname,
    verified: matched,
    method: matched ? "dns_txt_verified" : "dns_txt_not_found",
    expected_txt_record: expectedTxt,
    txt_records_found: txtValues.slice(0, 10),
    verified_at: matched ? nowIso : null,
    instruction: matched
      ? `Posse do domínio '${hostname}' confirmada via DNS TXT!`
      : `Registro '${expectedTxt}' não encontrado nos TXT de '${hostname}'. Adicione-o no seu provedor DNS e tente novamente.`,
  };
}
