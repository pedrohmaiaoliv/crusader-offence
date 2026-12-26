import { appendOffenceAudit, ensureOffenceSchema, hasOffenceDb } from "./db.mjs";
import { AppError, ERROR_CODES, randomId } from "./lib.mjs";

const ENGAGEMENTS_KEY = "offence:engagements:v1";
const PROBE_JOBS_KEY = "offence:probe_jobs:v1";
const VALID_PROFILES = new Set(["safe_passive", "standard_discovery", "deep_audit"]);

const memFallback = new Map();

function ipToUint32(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip || "").trim());
  if (!m) return null;
  // Reject leading-zero octets (e.g. 10.010.0.1) to prevent JS decimal vs Linux/macOS octal resolution mismatch
  if ([m[1], m[2], m[3], m[4]].some((seg) => seg.length > 1 && seg.startsWith("0"))) return null;
  const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octs.some((n) => n < 0 || n > 255)) return null;
  return (((octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3]) >>> 0);
}

function isPrivateRfc1918Ip(ipNum) {
  const a = (ipNum >>> 24) & 0xff;
  const b = (ipNum >>> 16) & 0xff;
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

function ipv6ToBigInt(rawIp) {
  const s = String(rawIp || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!s.includes(":")) return null;
  const parts = s.split("::");
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(":") : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const missing = parts.length === 2 ? 8 - (left.length + right.length) : 0;
  if (missing < 0 || (parts.length === 1 && left.length !== 8)) return null;
  const full = [...left, ...Array(missing).fill("0"), ...right];
  if (full.length !== 8) return null;
  let val = 0n;
  for (const h of full) {
    if (!/^[0-9a-f]{1,4}$/.test(h)) return null;
    val = (val << 16n) | BigInt(parseInt(h, 16));
  }
  return val;
}

function isPrivateUlaIpv6(val) {
  // RFC 4193 Unique Local Address fc00::/7 (top 7 bits == 0b1111110 -> 0xfc or 0xfd in first byte)
  const topByte = Number((val >> 120n) & 0xffn);
  return topByte === 0xfc || topByte === 0xfd;
}

/**
 * Dual-Stack IPv4 (RFC1918) + IPv6 (ULA fc00::/7) target bounds parser.
 * Supports single IPv4, IPv4 range (a.b.c.1-50), IPv4 CIDR (/16-/32), and IPv6 ULA host/CIDR (/48-/128).
 */
export function parseIpv4TargetBounds(raw, { minPrefix = 16, minIpv6Prefix = 48 } = {}) {
  const s = String(raw || "").trim().replace(/^\[|\]$/g, "");

  // IPv6 ULA (fc00::/7) dual-stack support
  if (s.includes(":")) {
    const [addrPart, prefixPart] = s.split("/");
    const baseVal = ipv6ToBigInt(addrPart);
    if (baseVal === null) return null;
    let start = baseVal;
    let end = baseVal;
    if (prefixPart !== undefined) {
      const prefix = Number(prefixPart);
      if (!Number.isInteger(prefix) || prefix < minIpv6Prefix || prefix > 128) return null;
      const hostBits = BigInt(128 - prefix);
      const mask = hostBits === 128n ? 0n : (((1n << 128n) - 1n) >> hostBits) << hostBits;
      start = baseVal & mask;
      end = start | ((1n << hostBits) - 1n);
    }
    if (!isPrivateUlaIpv6(start) || !isPrivateUlaIpv6(end)) return null;
    return { family: "ipv6", start, end, raw: s };
  }

  const m = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\/(\d{1,2})|-(\d{1,3}))?$/.exec(s);
  if (!m) return null;
  const baseNum = ipToUint32(m[1]);
  if (baseNum === null) return null;

  let start = baseNum;
  let end = baseNum;

  if (m[2] !== undefined) {
    const prefix = Number(m[2]);
    if (!Number.isInteger(prefix) || prefix < minPrefix || prefix > 32) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    start = (baseNum & mask) >>> 0;
    end = (start | (~mask >>> 0)) >>> 0;
  } else if (m[3] !== undefined) {
    const endOctet = Number(m[3]);
    const startOctet = baseNum & 0xff;
    if (!Number.isInteger(endOctet) || endOctet < startOctet || endOctet > 255) return null;
    start = baseNum;
    end = ((baseNum & 0xffffff00) | endOctet) >>> 0;
  }

  if (!isPrivateRfc1918Ip(start) || !isPrivateRfc1918Ip(end)) return null;
  return { family: "ipv4", start: BigInt(start), end: BigInt(end), raw: s };
}

function normalizeList(input) {
  if (Array.isArray(input)) {
    return input.map((v) => String(v || "").trim()).filter(Boolean);
  }
  if (typeof input === "string") {
    return input
      .split(/[\n,;]+/)
      .map((v) => v.trim())
      .filter(Boolean);
  }
  return [];
}

function normalizeDomainRule(raw) {
  let s = String(raw || "").trim().toLowerCase();
  if (!s) return null;
  if (/^https?:\/\//.test(s)) {
    try {
      s = new URL(s).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  s = s.replace(/\/.*$/, "").replace(/:\d+$/, "").replace(/\.+$/, "");
  const wildcard = s.startsWith("*.");
  const core = wildcard ? s.slice(2) : s;
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(core)) {
    return null;
  }
  return wildcard ? `*.${core}` : core;
}

function domainMatchesRule(hostname, rule) {
  const host = String(hostname || "").toLowerCase().replace(/\.+$/, "");
  const r = String(rule || "").toLowerCase();
  if (!host || !r) return false;
  if (r.startsWith("*.")) {
    const suffix = r.slice(2);
    return host === suffix || host.endsWith(`.${suffix}`);
  }
  return host === r;
}

async function readStore(env) {
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const res = await env.OFFENCE_DB
      .prepare("SELECT data_json FROM offence_engagements ORDER BY created_at DESC LIMIT 100")
      .all();
    return (res?.results || [])
      .map((r) => {
        try {
          return JSON.parse(r.data_json);
        } catch {
          return null;
        }
      })
      .filter(Boolean);
  }
  if (env?.TI_KV) {
    try {
      const data = await env.TI_KV.get(ENGAGEMENTS_KEY, "json");
      return Array.isArray(data) ? data : [];
    } catch {
      return [];
    }
  }
  return memFallback.get(ENGAGEMENTS_KEY) || [];
}

async function writeStore(env, list) {
  const bounded = list.slice(0, 50);
  if (env?.TI_KV) {
    await env.TI_KV.put(ENGAGEMENTS_KEY, JSON.stringify(bounded));
  } else {
    memFallback.set(ENGAGEMENTS_KEY, bounded);
  }
}

async function upsertEngagementRecord(env, engagement) {
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const nowIso = new Date().toISOString();
    await env.OFFENCE_DB
      .prepare(
        `INSERT INTO offence_engagements (
          engagement_id, name, kill_switch_active, starts_at, expires_at, created_at, updated_at, data_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(engagement_id) DO UPDATE SET
          name = excluded.name,
          kill_switch_active = excluded.kill_switch_active,
          starts_at = excluded.starts_at,
          expires_at = excluded.expires_at,
          updated_at = excluded.updated_at,
          data_json = excluded.data_json`
      )
      .bind(
        engagement.engagement_id,
        engagement.name,
        engagement.kill_switch_active ? 1 : 0,
        engagement.starts_at,
        engagement.expires_at,
        engagement.created_at,
        nowIso,
        JSON.stringify(engagement)
      )
      .run();
    return;
  }
  const list = await readStore(env);
  const idx = list.findIndex((e) => e.engagement_id === engagement.engagement_id);
  if (idx >= 0) list[idx] = engagement;
  else list.unshift(engagement);
  await writeStore(env, list);
}

export function computeEffectiveStatus(eng, nowMs = Date.now()) {
  if (eng.kill_switch_active) return "killed";
  const startMs = Date.parse(eng.starts_at);
  const expMs = Date.parse(eng.expires_at);
  if (Number.isFinite(expMs) && nowMs > expMs) return "expired";
  if (Number.isFinite(startMs) && nowMs < startMs) return "scheduled";
  return "active";
}

function decorateEngagement(eng, nowMs = Date.now()) {
  return {
    ...eng,
    effective_status: computeEffectiveStatus(eng, nowMs),
  };
}

export async function listEngagements(env, nowMs = Date.now()) {
  const list = await readStore(env);
  return {
    engagements: list.map((e) => decorateEngagement(e, nowMs)),
  };
}

export async function getEngagement(env, engagementId, nowMs = Date.now()) {
  const clean = String(engagementId || "").trim();
  if (!clean) return null;
  const list = await readStore(env);
  const found = list.find((e) => e.engagement_id === clean);
  return found ? decorateEngagement(found, nowMs) : null;
}

export async function createEngagement(env, body, authCtx = {}) {
  const name = String(body?.name || "").trim().slice(0, 80);
  if (name.length < 3) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Informe um nome válido para o Engagement (mínimo 3 caracteres)");
  }
  const authorizedBy = String(body?.authorized_by || authCtx.email || authCtx.subject_id || "").trim().slice(0, 100);
  if (authorizedBy.length < 3) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Informe quem autorizou o escopo (authorized_by)");
  }

  const rawCidrs = normalizeList(body?.allowed_cidrs);
  const validCidrs = [];
  for (const c of rawCidrs) {
    const parsed = parseIpv4TargetBounds(c, { minPrefix: 16, minIpv6Prefix: 48 });
    if (!parsed) {
      throw new AppError(
        ERROR_CODES.VALIDATION_ERROR,
        `CIDR/IP privado inválido em allowed_cidrs: '${c}' (permitido IPv4 RFC1918 /16-/32 ou IPv6 ULA fc00::/7 /48-/128)`
      );
    }
    validCidrs.push(parsed.raw);
  }

  const rawDomains = normalizeList(body?.allowed_domains);
  const validDomains = [];
  for (const d of rawDomains) {
    const norm = normalizeDomainRule(d);
    if (!norm) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, `Domínio inválido em allowed_domains: '${d}'`);
    }
    validDomains.push(norm);
  }

  if (validCidrs.length === 0 && validDomains.length === 0) {
    throw new AppError(
      ERROR_CODES.VALIDATION_ERROR,
      "Defina pelo menos uma sub-rede interna (allowed_cidrs) ou domínio autorizado (allowed_domains)"
    );
  }

  const nowMs = Date.now();
  let startMs = nowMs;
  if (body?.starts_at !== undefined && body?.starts_at !== null && String(body.starts_at).trim() !== "") {
    startMs = Date.parse(body.starts_at);
    if (Number.isNaN(startMs)) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, "starts_at inválido (use formato ISO-8601)");
    }
  }
  const startsAt = new Date(startMs).toISOString();

  const MAX_DURATION_MS = 720 * 3600 * 1000; // 30 days hard cap
  let expiresAt;
  if (body?.expires_at !== undefined && body?.expires_at !== null && String(body.expires_at).trim() !== "") {
    const expMs = Date.parse(body.expires_at);
    if (Number.isNaN(expMs)) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, "expires_at inválido (use formato ISO-8601)");
    }
    if (expMs - startMs > MAX_DURATION_MS) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Janela máxima do Engagement é de 30 dias (720 horas)");
    }
    expiresAt = new Date(expMs).toISOString();
  } else {
    const hours = Number(body?.duration_hours ?? 24);
    if (!Number.isFinite(hours) || hours < 1 || hours > 720) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, "duration_hours deve estar entre 1 e 720 horas (30 dias)");
    }
    expiresAt = new Date(startMs + hours * 3600 * 1000).toISOString();
  }

  if (Date.parse(expiresAt) <= startMs) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "expires_at deve ser posterior a starts_at");
  }

  const profile = VALID_PROFILES.has(body?.intensity_profile) ? body.intensity_profile : "standard_discovery";

  const engagement = {
    engagement_id: randomId("eng"),
    name,
    authorized_by: authorizedBy,
    allowed_cidrs: [...new Set(validCidrs)],
    allowed_domains: [...new Set(validDomains)],
    starts_at: startsAt,
    expires_at: expiresAt,
    intensity_profile: profile,
    notes: String(body?.notes || "").trim().slice(0, 300),
    kill_switch_active: false,
    kill_switch_reason: null,
    kill_switch_updated_by: null,
    kill_switch_updated_at: null,
    created_by: authCtx.email || authCtx.subject_id || "red_team",
    created_at: new Date(nowMs).toISOString(),
  };

  await upsertEngagementRecord(env, engagement);
  return decorateEngagement(engagement, nowMs);
}

function normalizeDomainTarget(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  try {
    const u = new URL(/^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`);
    return u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  } catch {
    return trimmed
      .toLowerCase()
      .replace(/^[a-z]+:\/\//i, "")
      .split(/[/?#]/)[0]
      .replace(/:\d+$/, "")
      .replace(/^\[|\]$/g, "")
      .replace(/\.+$/, "");
  }
}

function cidrOverlapsAny(target, allowedCidrs = []) {
  const reqBounds = parseIpv4TargetBounds(target, { minPrefix: 24, minIpv6Prefix: 128 });
  if (!reqBounds) return false;
  return (allowedCidrs || []).some((c) => {
    const b = parseIpv4TargetBounds(c, { minPrefix: 16, minIpv6Prefix: 48 });
    return Boolean(b && b.family === reqBounds.family && reqBounds.start <= b.end && reqBounds.end >= b.start);
  });
}

export async function toggleEngagementKillSwitch(env, engagementId, body, authCtx = {}) {
  const existing = await getEngagement(env, engagementId);
  if (!existing) {
    throw new AppError(ERROR_CODES.NOT_FOUND, `Engagement '${engagementId}' não encontrado`);
  }
  const active = Boolean(body?.active);
  const reason = String(body?.reason || (active ? "Kill Switch acionado pelo operador" : "Reativado pelo operador")).trim().slice(0, 200);
  const nowIso = new Date().toISOString();

  const { effective_status: _drop, ...baseEng } = existing;
  const updated = {
    ...baseEng,
    kill_switch_active: active,
    kill_switch_reason: reason,
    kill_switch_updated_by: authCtx.email || authCtx.subject_id || "red_team",
    kill_switch_updated_at: nowIso,
  };
  // Atomic row-level write in D1 eliminates concurrent RMW lost-update on Kill Switch!
  await upsertEngagementRecord(env, updated);

  // If Kill Switch was activated, immediately abort any queued/running probe jobs bound to or overlapping this engagement
  let abortedJobs = 0;
  if (active && hasOffenceDb(env)) {
    try {
      await ensureOffenceSchema(env.OFFENCE_DB);
      const res = await env.OFFENCE_DB
        .prepare("SELECT job_id, engagement_id, target, data_json FROM offence_probe_jobs WHERE status IN ('queued', 'running')")
        .all();
      for (const row of res?.results || []) {
        const matchesBound = row.engagement_id === engagementId;
        const matchesOverlappingCidr = Boolean(row.target && cidrOverlapsAny(row.target, updated.allowed_cidrs));
        if (matchesBound || matchesOverlappingCidr) {
          let parsed = {};
          try { parsed = JSON.parse(row.data_json); } catch {}
          const aborted = {
            ...parsed,
            status: "aborted_kill_switch",
            completed_at: nowIso,
            abort_reason: reason,
          };
          const upd = await env.OFFENCE_DB
            .prepare(
              `UPDATE offence_probe_jobs SET status = 'aborted_kill_switch', updated_at = ?, data_json = ?
               WHERE job_id = ? AND status IN ('queued', 'running')`
            )
            .bind(nowIso, JSON.stringify(aborted), row.job_id)
            .run();
          if (Number(upd?.meta?.changes ?? 0) > 0) abortedJobs += 1;
        }
      }
    } catch {
      // non-fatal
    }
  } else if (active && env?.TI_KV) {
    try {
      const jobs = (await env.TI_KV.get(PROBE_JOBS_KEY, "json")) || [];
      if (Array.isArray(jobs)) {
        let changed = false;
        const nextJobs = [];
        for (const j of jobs) {
          const isActiveJob = j.status === "queued" || j.status === "running";
          const matchesBound = j.engagement_id === engagementId;
          const matchesOverlappingCidr = Boolean(j.target && cidrOverlapsAny(j.target, updated.allowed_cidrs));
          if (isActiveJob && (matchesBound || matchesOverlappingCidr)) {
            const aborted = {
              ...j,
              status: "aborted_kill_switch",
              completed_at: nowIso,
              abort_reason: reason,
            };
            await env.TI_KV.put(`offence:job:${j.job_id}`, JSON.stringify(aborted), { expirationTtl: 86400 });
            nextJobs.push(aborted);
            abortedJobs += 1;
            changed = true;
          } else {
            nextJobs.push(j);
          }
        }
        if (changed) {
          await env.TI_KV.put(PROBE_JOBS_KEY, JSON.stringify(nextJobs));
        }
      }
    } catch {
      // ignore KV abort failure
    }
  }

  return {
    engagement: decorateEngagement(updated),
    aborted_probe_jobs: abortedJobs,
  };
}

export async function deleteEngagement(env, engagementId, authCtx = {}) {
  const existing = await getEngagement(env, engagementId);
  if (!existing) {
    throw new AppError(ERROR_CODES.NOT_FOUND, `Engagement '${engagementId}' não encontrado`);
  }
  if (existing.kill_switch_active) {
    throw new AppError(
      ERROR_CODES.FORBIDDEN,
      "KILL_SWITCH_ACTIVE: Desative o Kill Switch via Step-Up MFA antes de excluir este Engagement."
    );
  }
  if (hasOffenceDb(env)) {
    await ensureOffenceSchema(env.OFFENCE_DB);
    const del = await env.OFFENCE_DB
      .prepare("DELETE FROM offence_engagements WHERE engagement_id = ?")
      .bind(engagementId)
      .run();
    if (Number(del?.meta?.changes ?? 0) === 0) {
      throw new AppError(ERROR_CODES.NOT_FOUND, `Engagement '${engagementId}' não encontrado`);
    }
    await appendOffenceAudit(env, {
      event_type: "engagement_deleted",
      actor_id: authCtx?.email || authCtx?.subject_id || "red_team",
      payload: { engagement_id: engagementId, name: existing.name },
    });
    return { deleted: true, engagement_id: engagementId };
  }
  const list = await readStore(env);
  const next = list.filter((e) => e.engagement_id !== engagementId);
  if (next.length === list.length) {
    throw new AppError(ERROR_CODES.NOT_FOUND, `Engagement '${engagementId}' não encontrado`);
  }
  await writeStore(env, next);
  return { deleted: true, engagement_id: engagementId };
}

/**
 * Strictly enforces Engagement RoE:
 * 1. Engagement exists
 * 2. Kill Switch is OFF
 * 3. Current time is inside [starts_at, expires_at]
 * 4. Target IP/CIDR or domain is strictly within allowed_cidrs / allowed_domains
 */
export async function assertEngagementAllowsTarget(env, engagementId, { kind, target, nowMs = Date.now() }) {
  const eng = await getEngagement(env, engagementId, nowMs);
  if (!eng) {
    throw new AppError(ERROR_CODES.NOT_FOUND, `Engagement '${engagementId}' não encontrado`);
  }
  if (eng.kill_switch_active) {
    throw new AppError(
      ERROR_CODES.FORBIDDEN,
      `KILL_SWITCH_ACTIVE: O Engagement '${eng.name}' está bloqueado pelo Kill Switch (${eng.kill_switch_reason || "parada de emergência"}).`
    );
  }
  if (eng.effective_status === "scheduled") {
    throw new AppError(
      ERROR_CODES.FORBIDDEN,
      `ENGAGEMENT_NOT_STARTED: A janela autorizada de '${eng.name}' inicia apenas em ${eng.starts_at}.`
    );
  }
  if (eng.effective_status === "expired") {
    throw new AppError(
      ERROR_CODES.FORBIDDEN,
      `ENGAGEMENT_EXPIRED: A janela autorizada de '${eng.name}' expirou em ${eng.expires_at}.`
    );
  }

  if (kind === "cidr") {
    const reqBounds = parseIpv4TargetBounds(target, { minPrefix: 24, minIpv6Prefix: 128 });
    if (!reqBounds) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, `Alvo de rede inválido: '${target}'`);
    }
    const allowed = eng.allowed_cidrs.some((c) => {
      const b = parseIpv4TargetBounds(c, { minPrefix: 16, minIpv6Prefix: 48 });
      return Boolean(b && b.family === reqBounds.family && reqBounds.start >= b.start && reqBounds.end <= b.end);
    });
    if (!allowed) {
      throw new AppError(
        ERROR_CODES.FORBIDDEN,
        `OUT_OF_ROE_SCOPE: O alvo '${target}' está FORA das sub-redes autorizadas do Engagement '${eng.name}' (${eng.allowed_cidrs.join(", ") || "nenhuma"}).`
      );
    }
  } else if (kind === "domain") {
    const host = normalizeDomainTarget(target);
    const allowed = eng.allowed_domains.some((rule) => domainMatchesRule(host, rule));
    if (!allowed) {
      throw new AppError(
        ERROR_CODES.FORBIDDEN,
        `OUT_OF_ROE_SCOPE: O domínio '${host}' está FORA dos domínios autorizados do Engagement '${eng.name}' (${eng.allowed_domains.join(", ") || "nenhum"}).`
      );
    }
  }

  // Always enforce global cross-engagement Kill Switch so a second overlapping engagement can NEVER bypass an emergency stop!
  await assertNoActiveKillSwitchForTarget(env, { kind, target });

  return {
    engagement_id: eng.engagement_id,
    name: eng.name,
    authorized_by: eng.authorized_by,
    intensity_profile: eng.intensity_profile,
    window: `${eng.starts_at} → ${eng.expires_at}`,
    verified_at: new Date(nowMs).toISOString(),
  };
}

/**
 * Ensures omitting engagement_id can NEVER bypass an active Kill Switch on a matching target scope.
 */
export async function assertNoActiveKillSwitchForTarget(env, { kind, target }) {
  const list = await readStore(env);
  if (!Array.isArray(list) || list.length === 0) return;
  for (const eng of list) {
    if (!eng?.kill_switch_active) continue;
    if (kind === "cidr") {
      const reqBounds = parseIpv4TargetBounds(target, { minPrefix: 24, minIpv6Prefix: 128 });
      if (!reqBounds) continue;
      const hit = (eng.allowed_cidrs || []).some((c) => {
        const b = parseIpv4TargetBounds(c, { minPrefix: 16, minIpv6Prefix: 48 });
        return Boolean(b && b.family === reqBounds.family && reqBounds.start <= b.end && reqBounds.end >= b.start);
      });
      if (hit) {
        throw new AppError(
          ERROR_CODES.FORBIDDEN,
          `KILL_SWITCH_ACTIVE: O alvo '${target}' pertence ao escopo bloqueado pelo Kill Switch do Engagement '${eng.name}' (${eng.kill_switch_reason || "parada de emergência"}).`
        );
      }
    } else if (kind === "domain") {
      const host = normalizeDomainTarget(target);
      const hit = (eng.allowed_domains || []).some((rule) => domainMatchesRule(host, rule));
      if (hit) {
        throw new AppError(
          ERROR_CODES.FORBIDDEN,
          `KILL_SWITCH_ACTIVE: O domínio '${host}' pertence ao escopo bloqueado pelo Kill Switch do Engagement '${eng.name}' (${eng.kill_switch_reason || "parada de emergência"}).`
        );
      }
    }
  }
}
