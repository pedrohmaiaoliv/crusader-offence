/**
 * Crusader Offence — Zero-Trust Authentication & Cryptographic Verification
 *
 * Supports:
 * 1. Cloudflare Access JWT (RS256 verified against team JWKS + aud + exp)
 * 2. Signed HttpOnly Operator Session Cookie (HMAC-SHA256, SameSite=Strict) via OPERATOR_ACCESS_KEY
 * 3. Red Probe Sensor HMAC-SHA256 Request Signing (anti-replay timestamp + body digest)
 * 4. Purple Team Service-to-Service Bridge HMAC-SHA256 Signing
 * 5. Local-only demo mode (ONLY when ENV_MODE === "local-demo" AND explicitly allowed)
 */

import { claimOffenceReplayNonce, hasOffenceDb } from "./db.mjs";
import { AppError, ERROR_CODES } from "./lib.mjs";

const SESSION_COOKIE_NAME = "crusader_offence_sess";
const SESSION_TTL_SEC = 12 * 3600; // 12 hours
const MAX_CLOCK_SKEW_SEC = 90;

const jwksCache = new Map();
const rateBuckets = new Map();
const probeNonceCache = new Map();

function b64urlEncode(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i += 1) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlDecode(str) {
  const padded = String(str || "").replace(/-/g, "+").replace(/_/g, "/") + "===".slice((String(str || "").length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(text) {
  const data = new TextEncoder().encode(String(text || ""));
  const buf = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function timingSafeEqualStr(a, b) {
  const ha = await sha256Hex(String(a || ""));
  const hb = await sha256Hex(String(b || ""));
  if (ha.length !== hb.length) return false;
  let diff = 0;
  for (let i = 0; i < ha.length; i += 1) {
    diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i);
  }
  return diff === 0;
}

export async function hmacSha256B64Url(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(String(message)));
  return b64urlEncode(new Uint8Array(sig));
}

export function checkRateLimit(bucketKey, maxPerMinute = 30) {
  const nowMin = Math.floor(Date.now() / 60000);
  const entry = rateBuckets.get(bucketKey);
  if (entry && entry.min === nowMin && entry.count >= maxPerMinute) {
    return false;
  }
  rateBuckets.set(bucketKey, { min: nowMin, count: entry && entry.min === nowMin ? entry.count + 1 : 1 });
  // Evict expired minutes first, then oldest FIFO entries (NEVER clear() whole map — prevents flood bypass)
  if (rateBuckets.size > 1000) {
    for (const [k, v] of rateBuckets.entries()) {
      if (v.min < nowMin) rateBuckets.delete(k);
    }
    if (rateBuckets.size > 1000) {
      let toDrop = rateBuckets.size - 800;
      for (const k of rateBuckets.keys()) {
        if (toDrop <= 0) break;
        rateBuckets.delete(k);
        toDrop -= 1;
      }
    }
  }
  return true;
}

export async function checkNativeOrEdgeRateLimit(limiterBinding, bucketKey, maxPerMinute = 30) {
  if (limiterBinding && typeof limiterBinding.limit === "function") {
    try {
      const { success } = await limiterBinding.limit({ key: String(bucketKey || "global") });
      return Boolean(success);
    } catch {
      // fall through
    }
  }
  return checkRateLimit(bucketKey, maxPerMinute);
}

export async function verifyAgentImportToken(request, env) {
  const secret = env?.AGENT_IMPORT_TOKEN;
  if (!secret || secret.length < 16) return null;
  const authHdr = request.headers.get("Authorization") || "";
  if (!authHdr.startsWith("Bearer ")) return null;
  const token = authHdr.slice(7).trim();
  if (!token || !(await timingSafeEqualStr(token, secret))) return null;
  return {
    authenticated: true,
    auth_mode: "agent_import_token",
    email: null,
    subject_id: "lan-import-agent",
    role: "import_only_agent",
    mfa_verified: false,
    logout_url: null,
  };
}

function parseCookies(cookieHeader) {
  const out = {};
  for (const part of String(cookieHeader || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

async function fetchJwks(teamDomain) {
  const cleanDomain = String(teamDomain || "").replace(/^https?:\/\//, "").replace(/\/.*$/, "").trim();
  if (!cleanDomain) return null;
  const cached = jwksCache.get(cleanDomain);
  if (cached && Date.now() - cached.ts < 10 * 60 * 1000) return cached.keys;
  const res = await fetch(`https://${cleanDomain}/cdn-cgi/access/certs`, { headers: { Accept: "application/json" } });
  if (!res.ok) return null;
  const data = await res.json();
  const keys = Array.isArray(data?.keys) ? data.keys : [];
  jwksCache.set(cleanDomain, { ts: Date.now(), keys });
  return keys;
}

export async function verifyCfAccessJwt(token, env) {
  if (!token || !env?.CF_ACCESS_TEAM_DOMAIN || !env?.CF_ACCESS_AUD) return null;
  const parts = String(token).split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1])));
    if (header?.alg !== "RS256") return null;

    const cleanDomain = String(env.CF_ACCESS_TEAM_DOMAIN).replace(/^https?:\/\//, "").replace(/\/.*$/, "").trim();
    const expectedIss = `https://${cleanDomain}`;
    if (String(payload?.iss || "").replace(/\/+$/, "") !== expectedIss) return null;

    const now = Math.floor(Date.now() / 1000);
    if (typeof payload?.exp !== "number" || payload.exp < now - 30) return null;
    if (payload.nbf !== undefined && (typeof payload.nbf !== "number" || payload.nbf > now + 30)) return null;

    const audList = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audList.includes(env.CF_ACCESS_AUD)) return null;

    const keys = await fetchJwks(cleanDomain);
    if (!keys || !keys.length) return null;
    if (!header.kid) return null;
    const jwk = keys.find((k) => k.kid === header.kid);
    if (!jwk) return null;

    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const sigBytes = b64urlDecode(parts[2]);
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, sigBytes, signingInput);
    if (!valid) return null;

    const email = String(payload.email || payload.sub || "").trim();
    if (!email) return null;
    const amr = Array.isArray(payload.amr) ? payload.amr.map((v) => String(v).toLowerCase()) : [];
    const hasMfa = amr.some((v) => ["mfa", "hwk", "otp", "swk", "fido", "webauthn"].includes(v));
    return {
      authenticated: true,
      auth_mode: "cf_access_sso",
      email,
      subject_id: email,
      role: "red_team_lead",
      mfa_verified: hasMfa,
      logout_url: "/cdn-cgi/access/logout",
    };
  } catch {
    return null;
  }
}

function resolveOffenceSessionSigningKey(secretOrEnv, mfaVerified = false) {
  if (typeof secretOrEnv === "string") {
    if (!secretOrEnv || secretOrEnv.length < 16) return null;
    if (mfaVerified) return null; // Never sign mfa=true cookie with static Factor-1 string alone
    return `off.sess.std.v2|${secretOrEnv}`;
  }
  const env = secretOrEnv || {};
  // Fail-closed: default to production whenever ENV_MODE is omitted (never fall back to OWNERSHIP_HMAC_SECRET)
  const isProd = String(env.ENV_MODE || "production").toLowerCase() !== "local-demo";
  const dedicatedSessionSecret =
    typeof env.SESSION_SIGNING_SECRET === "string" && env.SESSION_SIGNING_SECRET.length >= 16
      ? env.SESSION_SIGNING_SECRET
      : null;
  // In production, fail closed without dedicated SESSION_SIGNING_SECRET (never fall back to INTERNAL_BRIDGE_SECRET!)
  const baseSecret = isProd
    ? dedicatedSessionSecret
    : dedicatedSessionSecret ||
      (typeof env.OWNERSHIP_HMAC_SECRET === "string" && env.OWNERSHIP_HMAC_SECRET.length >= 16 && env.OWNERSHIP_HMAC_SECRET) ||
      (typeof env.OPERATOR_ACCESS_KEY === "string" && env.OPERATOR_ACCESS_KEY.length >= 16 ? `legacy-op:${env.OPERATOR_ACCESS_KEY}` : null);
  if (!baseSecret) return null;
  if (mfaVerified) {
    const totpSecret = typeof env.TOTP_MFA_SECRET === "string" ? env.TOTP_MFA_SECRET.trim() : "";
    if (totpSecret.length < 16) return null;
    return `off.sess.mfa.v2|${baseSecret}|${totpSecret}`;
  }
  return `off.sess.std.v2|${baseSecret}`;
}

export async function createOperatorSessionCookie(
  actor,
  secretOrEnv,
  isHttps = true,
  { mfa = false, mfa_at = null, scope = "operator", ttlSec = SESSION_TTL_SEC } = {}
) {
  const now = Math.floor(Date.now() / 1000);
  const mfaVerified = Boolean(mfa);
  const normalizedScope = scope === "cf_access_step_up" ? "cf_access_step_up" : "operator";
  const effectiveTtl = normalizedScope === "cf_access_step_up" ? Math.min(900, Math.max(60, Number(ttlSec) || 900)) : Math.max(60, Number(ttlSec) || SESSION_TTL_SEC);
  const signingKey = resolveOffenceSessionSigningKey(secretOrEnv, mfaVerified);
  if (!signingKey) {
    throw new AppError(
      ERROR_CODES.UNAUTHENTICATED,
      mfaVerified
        ? "Cannot sign MFA cookie without SESSION_SIGNING_SECRET and TOTP_MFA_SECRET"
        : "Dedicated SESSION_SIGNING_SECRET is required in production"
    );
  }
  const payload = {
    v: 2,
    scope: normalizedScope,
    sub: actor.subject_id || "operator",
    email: actor.email || "operator@crusader-offence.local",
    role: "red_team_lead",
    mfa: mfaVerified,
    mfa_at: mfaVerified ? (typeof mfa_at === "number" ? mfa_at : now) : null,
    iat: now,
    exp: now + effectiveTtl,
  };
  const encoded = b64urlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const scopeTag = mfaVerified ? "mfa" : "std";
  const sig = await hmacSha256B64Url(signingKey, `sess.v2.${scopeTag}.${encoded}`);
  const attrs = [
    `${SESSION_COOKIE_NAME}=${encoded}.${sig}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${effectiveTtl}`,
  ];
  if (isHttps) attrs.push("Secure");
  return attrs.join("; ");
}

export function clearOperatorSessionCookie(isHttps = true) {
  const attrs = [`${SESSION_COOKIE_NAME}=`, "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"];
  if (isHttps) attrs.push("Secure");
  return attrs.join("; ");
}

async function verifyOperatorCookieOnly(request, env, { allowStepUpScope = false } = {}) {
  const cookies = parseCookies(request.headers.get("Cookie"));
  const raw = cookies[SESSION_COOKIE_NAME];
  if (!raw || !raw.includes(".")) return null;
  const [encoded, sig] = raw.split(".", 2);
  if (!encoded || !sig) return null;

  try {
    const payload = JSON.parse(new TextDecoder().decode(b64urlDecode(encoded)));
    const now = Math.floor(Date.now() / 1000);
    if (!payload?.exp || payload.exp < now) return null;
    // CF Access Step-Up cookie MUST NEVER authenticate standalone without Cf-Access-Jwt-Assertion!
    if (payload.scope === "cf_access_step_up" && !allowStepUpScope) return null;

    const claimedMfa = payload.mfa === true;
    const signingKey = resolveOffenceSessionSigningKey(env, claimedMfa);
    if (!signingKey) return null;
    const scopeTag = claimedMfa ? "mfa" : "std";
    const expected = await hmacSha256B64Url(signingKey, `sess.v2.${scopeTag}.${encoded}`);
    if (!(await timingSafeEqualStr(sig, expected))) return null;

    const mfaAge =
      claimedMfa && typeof payload.mfa_at === "number" ? now - payload.mfa_at : Infinity;
    const mfaOk = mfaAge >= -5 && mfaAge <= 900;
    return {
      authenticated: true,
      auth_mode: mfaOk ? "operator_totp" : "operator_session",
      cookie_scope: payload.scope || "operator",
      email: String(payload.email || "operator@crusader-offence"),
      subject_id: String(payload.sub || "operator"),
      role: "red_team_lead",
      mfa_verified: mfaOk,
      step_up_method: mfaOk ? "totp_rfc6238" : null,
      step_up_expires_in_sec: mfaOk ? Math.max(0, 900 - Math.max(0, mfaAge)) : null,
      logout_url: "/api/v1/auth/logout",
    };
  } catch {
    return null;
  }
}

export async function verifyOperatorSession(request, env) {
  const secret = env?.OPERATOR_ACCESS_KEY;

  // 1. Check Authorization: Bearer <OPERATOR_ACCESS_KEY> (only when OPERATOR_ACCESS_KEY is configured)
  if (secret && secret.length >= 16) {
    const authHdr = request.headers.get("Authorization") || "";
    if (authHdr.startsWith("Bearer ")) {
      const token = authHdr.slice(7).trim();
      if (token && (await timingSafeEqualStr(token, secret))) {
        return {
          authenticated: true,
          auth_mode: "operator_api_key",
          email: "operator@crusader-offence",
          subject_id: "operator-api",
          role: "red_team_lead",
          mfa_verified: false,
          logout_url: null,
        };
      }
    }
  }

  // 2. Check signed HttpOnly cookie (rejects cf_access_step_up cookies for standalone auth!)
  return verifyOperatorCookieOnly(request, env, { allowStepUpScope: false });
}

export async function resolveActor(request, env) {
  // 1. Cryptographically verified Cloudflare Access JWT (merge cookie-only TOTP Step-Up if JWT lacked MFA)
  const jwt = request.headers.get("Cf-Access-Jwt-Assertion");
  if (jwt) {
    const cfActor = await verifyCfAccessJwt(jwt, env);
    if (cfActor) {
      if (!cfActor.mfa_verified) {
        const opStepUp = await verifyOperatorCookieOnly(request, env, { allowStepUpScope: true });
        const sameIdentity =
          opStepUp &&
          (opStepUp.subject_id === cfActor.subject_id ||
            (opStepUp.email && cfActor.email && opStepUp.email.toLowerCase() === cfActor.email.toLowerCase()));
        if (opStepUp?.mfa_verified && sameIdentity) {
          return {
            ...cfActor,
            mfa_verified: true,
            step_up_method: opStepUp.step_up_method || "totp_rfc6238",
            step_up_expires_in_sec: opStepUp.step_up_expires_in_sec ?? null,
          };
        }
      }
      return cfActor;
    }
  }

  // 2. Cryptographically signed Operator Session Cookie or Bearer Key
  const opActor = await verifyOperatorSession(request, env);
  if (opActor) return opActor;

  // 3. Explicit local-demo mode (ONLY when ENV_MODE is explicitly "local-demo" — NEVER default!)
  if (env?.ENV_MODE === "local-demo") {
    const demoHdr = request.headers.get("X-Crusader-Demo-Actor");
    if (demoHdr) {
      const [role, subject] = demoHdr.includes(":") ? demoHdr.split(":", 2) : ["red_team", demoHdr];
      return {
        authenticated: true,
        auth_mode: "demo_local",
        email: `${subject}@crusader-offence.local`,
        subject_id: subject,
        role,
        mfa_verified: request.headers.get("X-Crusader-Demo-MFA") !== "false",
        logout_url: null,
      };
    }
  }

  return {
    authenticated: false,
    auth_mode: "unauthenticated",
    email: null,
    subject_id: "anonymous",
    role: "anonymous",
    mfa_verified: false,
    logout_url: null,
  };
}

export async function signProbeHeaders(probeId, method, pathname, bodyText, secret, nonceOpt = null) {
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = String(nonceOpt || crypto.randomUUID().replace(/-/g, "").slice(0, 24));
  const bodyHash = await sha256Hex(bodyText || "");
  const sig = await hmacSha256B64Url(
    secret,
    `probe.v2.${probeId}.${ts}.${nonce}.${method.toUpperCase()}.${pathname}.${bodyHash}`
  );
  return {
    "X-Crusader-Probe-Id": probeId,
    "X-Crusader-Probe-Ts": ts,
    "X-Crusader-Probe-Nonce": nonce,
    "X-Crusader-Probe-Sig": sig,
  };
}

export async function verifyProbeRequest(request, pathname, bodyText, env) {
  const secret = env?.PROBE_HMAC_SECRET;
  const probeId = String(request.headers.get("X-Crusader-Probe-Id") || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 48);
  const tsRaw = request.headers.get("X-Crusader-Probe-Ts");
  const nonceRaw = String(request.headers.get("X-Crusader-Probe-Nonce") || "").replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 48);
  const sig = request.headers.get("X-Crusader-Probe-Sig");

  if (!secret || secret.length < 16) return null;
  if (!probeId || !tsRaw || !sig) return null;

  const ts = Number(tsRaw);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > MAX_CLOCK_SKEW_SEC) return null;

  const bodyHash = await sha256Hex(bodyText || "");
  let validSig = false;
  if (nonceRaw) {
    const expectedV2 = await hmacSha256B64Url(
      secret,
      `probe.v2.${probeId}.${tsRaw}.${nonceRaw}.${request.method.toUpperCase()}.${pathname}.${bodyHash}`
    );
    validSig = await timingSafeEqualStr(sig, expectedV2);
  } else if (env?.ENV_MODE === "local-demo") {
    // Legacy v1 compatibility allowed ONLY in local-demo; production requires v2 anti-replay nonce!
    const expectedV1 = await hmacSha256B64Url(
      secret,
      `probe.v1.${probeId}.${tsRaw}.${request.method.toUpperCase()}.${pathname}.${bodyHash}`
    );
    validSig = await timingSafeEqualStr(sig, expectedV1);
  }
  if (!validSig) return null;

  // Anti-replay enforcement: memory check on all requests + KV persistence on mutating POSTs (prevents 14.4k/day KV exhaustion on idle GET /poll!)
  const replayToken = nonceRaw ? `${probeId}:${nonceRaw}` : `${probeId}:v1:${tsRaw}:${sig.slice(0, 24)}`;
  const nowMs = Date.now();
  const memSeen = probeNonceCache.get(replayToken);
  if (memSeen && memSeen > nowMs) return null;
  if (probeNonceCache.size > 1000) {
    for (const [k, exp] of probeNonceCache.entries()) {
      if (exp <= nowMs) probeNonceCache.delete(k);
    }
  }
  // Anti-replay enforcement: atomic D1 (zero KV writes!) on all mutating POSTs when OFFENCE_DB is bound,
  // with TI_KV fallback on job-result writes; fail-closed in production on replay store failure.
  const isCriticalProbeWrite = request.method.toUpperCase() !== "GET" && pathname !== "/api/v1/probes/register" && pathname !== "/api/v1/probes/poll";
  const isProd = String(env?.ENV_MODE || "production").toLowerCase() !== "local-demo";
  if (nonceRaw && isCriticalProbeWrite) {
    const ttlSec = MAX_CLOCK_SKEW_SEC + 30;
    if (hasOffenceDb(env)) {
      try {
        const claimed = await claimOffenceReplayNonce(env.OFFENCE_DB, `probe:${replayToken}`, Math.floor(nowMs / 1000), ttlSec);
        if (!claimed) return null;
      } catch {
        if (isProd) return null;
      }
    } else if (env?.TI_KV) {
      try {
        const kvKey = `probe:nonce:${replayToken}`;
        const existing = await env.TI_KV.get(kvKey);
        if (existing) return null;
        await env.TI_KV.put(kvKey, "1", { expirationTtl: ttlSec });
      } catch {
        if (isProd) return null;
      }
    }
  }
  probeNonceCache.set(replayToken, nowMs + (MAX_CLOCK_SKEW_SEC + 30) * 1000);

  return {
    authenticated: true,
    auth_mode: "probe_hmac",
    probe_id: probeId,
    subject_id: probeId,
    role: "red_probe",
    mfa_verified: false,
    nonce_verified: Boolean(nonceRaw),
  };
}

export async function signPurpleBridgeHeaders(
  actor,
  bodyText,
  secret,
  { method = "POST", pathname = "/api/v2/pentest/promote-risk", nonce = null } = {}
) {
  const ts = String(Math.floor(Date.now() / 1000));
  const sub = String(actor?.subject_id || actor?.email || "red_team").replace(/[^a-zA-Z0-9._@:-]/g, "").slice(0, 64);
  const role = "grc_officer";
  const reqNonce = String(nonce || crypto.randomUUID().replace(/-/g, ""));
  const upperMethod = String(method || "POST").toUpperCase();
  const bodyHash = await sha256Hex(bodyText || "");
  const sig = await hmacSha256B64Url(
    secret,
    `bridge.v2.${role}.${sub}.${ts}.${reqNonce}.${upperMethod}.${pathname}.${bodyHash}`
  );
  return {
    "Content-Type": "application/json",
    "X-Crusader-Bridge-Actor": `${role}:${sub}`,
    "X-Crusader-Bridge-Ts": ts,
    "X-Crusader-Bridge-Nonce": reqNonce,
    "X-Crusader-Bridge-Sig": sig,
  };
}
