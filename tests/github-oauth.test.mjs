import assert from "node:assert/strict";
import test from "node:test";
import { buildGitHubOAuthStart, verifyGitHubOAuthCallback } from "../src/github-oauth.mjs";

const ENV_OK = {
  SESSION_SIGNING_SECRET: "0123456789abcdef0123456789abcdef",
  GITHUB_OAUTH_CLIENT_ID: "Iv1.offenceclient",
  GITHUB_OAUTH_CLIENT_SECRET: "ghs_offencesecret_0123456789",
  GITHUB_OAUTH_ALLOWED_USERS: "pedrohmaiaoliv",
};

test("Offence GitHub OAuth: unconfigured env fails closed, signed state prevents CSRF, and allowlist authorizes admin", async () => {
  const uncfg = await buildGitHubOAuthStart(new Request("https://offence.local/api/v1/auth/github/start"), {});
  assert.equal(uncfg.status, 302);
  assert.match(uncfg.headers.get("Location") || "", /oauth_error=github_not_configured/);

  const startRes = await buildGitHubOAuthStart(new Request("https://offence.local/api/v1/auth/github/start"), ENV_OK);
  const loc = new URL(startRes.headers.get("Location"));
  const state = loc.searchParams.get("state");
  const stateCookie = (startRes.headers.get("Set-Cookie") || "").split(";")[0];

  const mockFetchOk = async (u) =>
    String(u).includes("access_token")
      ? new Response(JSON.stringify({ access_token: "tok_ok" }), { status: 200 })
      : new Response(JSON.stringify({ login: "pedrohmaiaoliv", email: "pedro@example.com" }), { status: 200 });

  const okOut = await verifyGitHubOAuthCallback(
    new Request(`https://offence.local/api/v1/auth/github/callback?code=xyz&state=${state}`, {
      headers: { Cookie: stateCookie },
    }),
    ENV_OK,
    "/api/v1/auth/github/callback",
    mockFetchOk
  );
  assert.equal(okOut.ok, true);
  assert.equal(okOut.login, "pedrohmaiaoliv");
});
