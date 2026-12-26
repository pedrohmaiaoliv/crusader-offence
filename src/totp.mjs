/**
 * Native RFC 6238 / RFC 4226 TOTP (Time-based One-Time Password) in Pure WebCrypto.
 * Compatible with Google Authenticator, Authy, 1Password, Microsoft Authenticator & Bitwarden.
 */

import { claimOffenceReplayNonce, ensureOffenceSchema } from "./db.mjs";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const TOTP_STEP_SEC = 30;
const TOTP_DIGITS = 6;
const usedStepsMemory = new Map();
const lastAcceptedStepMemory = new Map();

export function base32Encode(bytes) {
  const input = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < input.length; i += 1) {
    value = (value << 8) | input[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function base32Decode(raw) {
  const clean = String(raw || "")
    .toUpperCase()
    .replace(/[\s=-]+/g, "");
  if (!clean || clean.length < 16) return null;
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx === -1) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length < 10) return null;
  return new Uint8Array(out);
}

export function generateTotpSecret(byteLength = 20) {
  const bytes = new Uint8Array(Math.max(16, byteLength));
  globalThis.crypto.getRandomValues(bytes);
  return base32Encode(bytes);
}

function constantTimeEquals(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function computeHotp(secretBytes, counterBigInt, digits = TOTP_DIGITS) {
  const counterBuf = new ArrayBuffer(8);
  const view = new DataView(counterBuf);
  const high = Number((counterBigInt >> 32n) & 0xffffffffn);
  const low = Number(counterBigInt & 0xffffffffn);
  view.setUint32(0, high, false);
  view.setUint32(4, low, false);

  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, counterBuf));
  const offset = sig[sig.length - 1] & 0x0f;
  const binary =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(binary % 10 ** digits).padStart(digits, "0");
}

export async function generateTotpCode(base32Secret, { timestampMs = Date.now(), periodSec = TOTP_STEP_SEC, digits = TOTP_DIGITS } = {}) {
  const secretBytes = base32Decode(base32Secret);
  if (!secretBytes) throw new Error("Invalid Base32 TOTP secret");
  const step = BigInt(Math.floor(timestampMs / 1000 / periodSec));
  return computeHotp(secretBytes, step, digits);
}

export async function verifyTotpCode(
  base32Secret,
  candidateCode,
  { timestampMs = Date.now(), windowSteps = 1, periodSec = TOTP_STEP_SEC, replayNamespace = "offence", kv = null, db = null, failClosed = false } = {}
) {
  const secretBytes = base32Decode(base32Secret);
  if (!secretBytes) return { valid: false, reason: "totp_not_configured" };
  const code = String(candidateCode || "").replace(/\s+/g, "");
  if (!/^\d{6}$/.test(code)) return { valid: false, reason: "invalid_format" };

  const currentStep = Math.floor(timestampMs / 1000 / periodSec);
  let matchedStep = null;

  for (let delta = -windowSteps; delta <= windowSteps; delta += 1) {
    const stepNum = currentStep + delta;
    if (stepNum < 0) continue;
    const expected = await computeHotp(secretBytes, BigInt(stepNum), TOTP_DIGITS);
    if (constantTimeEquals(code, expected)) {
      matchedStep = stepNum;
    }
  }

  if (matchedStep === null) {
    return { valid: false, reason: "invalid_code" };
  }

  const replayKey = `${replayNamespace}:${matchedStep}:${code}`;
  const lastStepKey = `${replayNamespace}:last_step`;
  const nowMs = Date.now();
  const memLastStep = lastAcceptedStepMemory.get(lastStepKey);
  if (typeof memLastStep === "number" && matchedStep <= memLastStep) {
    return { valid: false, reason: "totp_replay_detected" };
  }
  const memExp = usedStepsMemory.get(replayKey);
  if (memExp && memExp > nowMs) {
    return { valid: false, reason: "totp_replay_detected" };
  }
  if (usedStepsMemory.size > 500) {
    for (const [k, exp] of usedStepsMemory.entries()) {
      if (exp <= nowMs) usedStepsMemory.delete(k);
    }
  }
  const ttlSec = Math.max(60, periodSec * (windowSteps * 2 + 4));
  let replayPersistedInD1 = false;
  if (db && typeof db.prepare === "function") {
    try {
      const nowSec = Math.floor(nowMs / 1000);
      await ensureOffenceSchema(db);
      const claimed = await claimOffenceReplayNonce(db, `totp:used:${replayKey}`, nowSec, ttlSec);
      if (!claimed) {
        return { valid: false, reason: "totp_replay_detected" };
      }
      const MONO_STEP_BASE = 10_000_000_000;
      const d1LastFp = `totp:last_step:${replayNamespace}`;
      const lastRow = await db
        .prepare("SELECT expires_at FROM offence_replay_nonces WHERE fp = ?")
        .bind(d1LastFp)
        .first();
      const prevRaw = lastRow ? Number(lastRow.expires_at) : NaN;
      const prevStep = Number.isFinite(prevRaw) ? (prevRaw >= MONO_STEP_BASE ? prevRaw - MONO_STEP_BASE : prevRaw) : -1;
      if (prevStep >= 0 && matchedStep <= prevStep) {
        return { valid: false, reason: "totp_replay_detected" };
      }
      await db
        .prepare(
          `INSERT INTO offence_replay_nonces (fp, expires_at) VALUES (?, ?)
           ON CONFLICT(fp) DO UPDATE SET expires_at = MAX(offence_replay_nonces.expires_at, excluded.expires_at)`
        )
        .bind(d1LastFp, MONO_STEP_BASE + matchedStep)
        .run();
      replayPersistedInD1 = true;
    } catch {
      // fall through to KV / failClosed check
    }
  }
  let replayPersistedInKv = false;
  if (!replayPersistedInD1 && kv && typeof kv.get === "function" && typeof kv.put === "function") {
    try {
      const kvKey = `totp:used:${replayKey}`;
      const kvLastKey = `totp:last_step:${replayNamespace}`;
      const [seen, kvLastRaw] = await Promise.all([kv.get(kvKey), kv.get(kvLastKey)]);
      const kvLastStep = kvLastRaw !== null && kvLastRaw !== undefined ? Number(kvLastRaw) : null;
      if (seen || (Number.isFinite(kvLastStep) && kvLastStep !== null && matchedStep <= kvLastStep)) {
        return { valid: false, reason: "totp_replay_detected" };
      }
      await Promise.all([
        kv.put(kvKey, "1", { expirationTtl: ttlSec }),
        kv.put(kvLastKey, String(matchedStep), { expirationTtl: ttlSec }),
      ]);
      replayPersistedInKv = true;
    } catch {
      // handled by failClosed check below
    }
  }
  if (failClosed && (db || kv) && !replayPersistedInD1 && !replayPersistedInKv) {
    return { valid: false, reason: "totp_replay_store_unavailable" };
  }
  usedStepsMemory.set(replayKey, nowMs + ttlSec * 1000);
  lastAcceptedStepMemory.set(lastStepKey, matchedStep);

  return { valid: true, step: matchedStep };
}

export function buildOtpAuthUri({ secret, accountName = "operator@crusader", issuer = "Crusader Offence" }) {
  const cleanSecret = String(secret || "").toUpperCase().replace(/[\s=-]+/g, "");
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  const iss = encodeURIComponent(issuer);
  return `otpauth://totp/${label}?secret=${cleanSecret}&issuer=${iss}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_STEP_SEC}`;
}
