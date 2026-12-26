import { timingSafeEqualStr } from "./auth.mjs";
import { randomId } from "./lib.mjs";

const OAUTH_STATE_COOKIE = "crusader_offence_oauth_state";
const OAUTH_STATE_TTL_SEC = 300;

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(String(message)));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || "").split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function resolveStateSecret(env) {
  const s = String(env?.SESSION_SIGNING_SECRET || env?.OPERATOR_ACCESS_KEY || "").trim();
  return s.length >= 16 ? s : null;
}

function clearStateCookieHeader(isHttps) {
  return `${OAUTH_STATE_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${isHttps ? "; Secure" : ""}`;
}

export async function buildGitHubOAuthStart(request, env, callbackPath = "/api/v1/auth/github/callback") {
  const url = new URL(request.url);
  const isHttps = url.protocol === "https:";
  const clientId = String(env?.GITHUB_OAUTH_CLIENT_ID || "").trim();
  const clientSecret = String(env?.GITHUB_OAUTH_CLIENT_SECRET || "").trim();
  const allowedRaw = String(env?.GITHUB_OAUTH_ALLOWED_USERS || "").trim();
  const stateSecret = resolveStateSecret(env);

  if (!clientId || !clientSecret || !allowedRaw || !stateSecret) {
    return new Response(null, {
      status: 302,
      headers: {
        Location: `${url.origin}/?oauth_error=github_not_configured`,
        "Cache-Control": "no-store",
      },
    });
  }

  const nonce = randomId("gho");
  const ts = Math.floor(Date.now() / 1000);
  const payload = `${nonce}.${ts}`;
  const sig = await hmacHex(stateSecret, payload);
  const state = `${payload}.${sig}`;
  const redirectUri = `${url.origin}${callbackPath}`;

  const authUrl = new URL("https://github.com/login/oauth/authorize");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", "read:user user:email");
  authUrl.searchParams.set("state", state);

  const stateCookie = `${OAUTH_STATE_COOKIE}=${state}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${OAUTH_STATE_TTL_SEC}${isHttps ? "; Secure" : ""}`;
  return new Response(null, {
    status: 302,
    headers: {
      Location: authUrl.toString(),
      "Set-Cookie": stateCookie,
      "Cache-Control": "no-store",
    },
  });
}

export async function verifyGitHubOAuthCallback(
  request,
  env,
  callbackPath = "/api/v1/auth/github/callback",
  fetchImpl = globalThis.fetch
) {
  const url = new URL(request.url);
  const isHttps = url.protocol === "https:";
  const clearCookie = clearStateCookieHeader(isHttps);

  const clientId = String(env?.GITHUB_OAUTH_CLIENT_ID || "").trim();
  const clientSecret = String(env?.GITHUB_OAUTH_CLIENT_SECRET || "").trim();
  const allowedUsers = new Set(
    String(env?.GITHUB_OAUTH_ALLOWED_USERS || "")
      .split(/[,\s]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
  const stateSecret = resolveStateSecret(env);
  if (!clientId || !clientSecret || allowedUsers.size === 0 || !stateSecret) {
    return { ok: false, reason: "github_not_configured", clearCookie };
  }

  const code = String(url.searchParams.get("code") || "").trim();
  const state = String(url.searchParams.get("state") || "").trim();
  const cookies = parseCookies(request.headers.get("Cookie"));
  const cookieState = String(cookies[OAUTH_STATE_COOKIE] || "").trim();

  if (!code || !state || !cookieState || !(await timingSafeEqualStr(state, cookieState))) {
    return { ok: false, reason: "invalid_oauth_state", clearCookie };
  }

  const parts = state.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "invalid_oauth_state", clearCookie };
  }
  const [nonce, tsStr, sig] = parts;
  const ts = Number(tsStr);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > OAUTH_STATE_TTL_SEC) {
    return { ok: false, reason: "expired_oauth_state", clearCookie };
  }
  const expectedSig = await hmacHex(stateSecret, `${nonce}.${tsStr}`);
  if (!(await timingSafeEqualStr(sig, expectedSig))) {
    return { ok: false, reason: "invalid_oauth_state", clearCookie };
  }

  const tokenRes = await fetchImpl("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "User-Agent": "Crusader-Offence-OAuth/1.0",
    },
    body: JSON.stringify({
      client_id: clientId,
      client_secret: clientSecret,
      code,
      redirect_uri: `${url.origin}${callbackPath}`,
    }),
  });
  if (!tokenRes.ok) {
    return { ok: false, reason: "github_token_exchange_failed", clearCookie };
  }
  const tokenJson = await tokenRes.json().catch(() => ({}));
  const accessToken = String(tokenJson?.access_token || "").trim();
  if (!accessToken) {
    return { ok: false, reason: "github_token_missing", clearCookie };
  }

  const userRes = await fetchImpl("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "Crusader-Offence-OAuth/1.0",
    },
  });
  if (!userRes.ok) {
    return { ok: false, reason: "github_profile_failed", clearCookie };
  }
  const userJson = await userRes.json().catch(() => ({}));
  const login = String(userJson?.login || "").trim().toLowerCase();
  if (!login || !allowedUsers.has(login)) {
    return { ok: false, reason: "unauthorized_github_user", login, clearCookie };
  }

  const email =
    String(userJson?.email || `${login}@users.noreply.github.com`)
      .replace(/[^a-zA-Z0-9._@+-]/g, "")
      .slice(0, 80) || `${login}@users.noreply.github.com`;

  return { ok: true, login, email, clearCookie };
}
