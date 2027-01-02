import {
  checkNativeOrEdgeRateLimit,
  checkRateLimit,
  clearOperatorSessionCookie,
  createOperatorSessionCookie,
  resolveActor,
  timingSafeEqualStr,
  verifyAgentImportToken,
  verifyProbeRequest,
} from "./auth.mjs";
import { runAiConfigAudit, runAiEndpointAudit, runAiGuardrailEval } from "./ai-audit.mjs";
import { getAsmStatus, runContinuousAsm } from "./asm-continuous.mjs";
import {
  assertEngagementAllowsTarget,
  assertNoActiveKillSwitchForTarget,
  createEngagement,
  deleteEngagement,
  listEngagements,
  toggleEngagementKillSwitch,
} from "./engagements.mjs";
import {
  buildInternalAgentScript,
  claimNextProbeJob,
  completeProbeJob,
  enqueueProbeJob,
  failProbeJob,
  getProbeJob,
  listProbes,
  registerProbeHeartbeat,
  runInternalImport,
  setProbeControlState,
} from "./internal-scan.mjs";
import { appendOffenceAudit } from "./db.mjs";
import { AppError, ERROR_CODES, randomId } from "./lib.mjs";
import { getDomainOwnershipStatus, verifyDomainOwnershipDnsTxt } from "./ownership.mjs";
import {
  getPentestReport,
  listPentestHistory,
  recordFindingRetest,
  runDastScan,
  runSastScan,
  saveScanHistory,
  updateReportTlp,
} from "./pentest.mjs";
import { buildPurpleMatrixResponse, promoteFindingToSocGrc, pushOffenceSummaryToSoc, pushRetestSyncToSoc } from "./purple-bridge.mjs";
import { runExternalRecon, runJwtAudit } from "./recon.mjs";
import { verifyTotpCode } from "./totp.mjs";
import { buildGitHubOAuthStart, verifyGitHubOAuthCallback } from "./github-oauth.mjs";

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
  "Cache-Control": "no-store",
};

function jsonRes(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...SECURITY_HEADERS, ...extraHeaders },
  });
}

function getClientIp(request) {
  return request.headers.get("CF-Connecting-IP") || request.headers.get("X-Real-IP") || "local";
}

function parseJsonStrict(rawText) {
  if (!rawText || !String(rawText).trim()) return {};
  try {
    const parsed = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Corpo JSON deve ser um objeto");
    }
    return parsed;
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "JSON inválido no corpo da requisição");
  }
}

const bearerFailLockout = new Map();

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const traceId = randomId("off");

    if (!url.pathname.startsWith("/api/")) {
      if (env?.ASSETS && typeof env.ASSETS.fetch === "function") {
        const assetRes = await env.ASSETS.fetch(request);
        const h = new Headers(assetRes.headers);
        if (!h.has("X-Frame-Options")) h.set("X-Frame-Options", "DENY");
        if (!h.has("X-Content-Type-Options")) h.set("X-Content-Type-Options", "nosniff");
        if (!h.has("Referrer-Policy")) h.set("Referrer-Policy", "no-referrer");
        if (!h.has("Permissions-Policy")) h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
        if (!h.has("Strict-Transport-Security")) h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        if (!h.has("Content-Security-Policy")) {
          h.set(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
          );
        }
        return new Response(assetRes.body, { status: assetRes.status, statusText: assetRes.statusText, headers: h });
      }
      return new Response("Not Found", { status: 404 });
    }

    try {
      const clientIp = getClientIp(request);

      // Minimal public health check (no internal architecture / env_mode leaks)
      if (url.pathname === "/api/v1/health" && request.method === "GET") {
        return jsonRes({
          ok: true,
          service: "crusader-offence",
          version: "4.1-hardened",
          status: "operational",
          timestamp: new Date().toISOString(),
        });
      }

      // Operator Login / Logout (HttpOnly, SameSite=Strict HMAC session cookie)
      if (url.pathname === "/api/v1/auth/login" && request.method === "POST") {
        const allowed = await checkNativeOrEdgeRateLimit(env?.AUTH_LIMITER, `login:${clientIp}`, 10);
        if (!allowed) {
          return jsonRes({ error: { code: "RATE_LIMITED", message: "Muitas tentativas de login. Aguarde 1 minuto." } }, 429);
        }
        const expectedKey = env?.OPERATOR_ACCESS_KEY;
        if (!expectedKey || expectedKey.length < 16) {
          throw new AppError(ERROR_CODES.UNAUTHENTICATED, "OPERATOR_ACCESS_KEY não configurada no servidor");
        }
        const body = parseJsonStrict(await request.text());
        const provided = String(body?.access_key || "").trim();
        if (!provided || !(await timingSafeEqualStr(provided, expectedKey))) {
          throw new AppError(ERROR_CODES.UNAUTHENTICATED, "Chave de acesso de operador inválida");
        }
        const email = String(body?.email || "operator@crusader-offence").replace(/[^a-zA-Z0-9._@+-]/g, "").slice(0, 80) || "operator@crusader-offence";
        const actorObj = { subject_id: email.split("@")[0] || "operator", email, role: "red_team_lead" };
        const totpCode = String(body?.totp_code || "").replace(/\s+/g, "");
        let mfaVerified = false;
        let mfaAt = null;
        if (totpCode) {
          if (!env?.TOTP_MFA_SECRET || String(env.TOTP_MFA_SECRET).trim().length < 16) {
            throw new AppError(ERROR_CODES.VALIDATION_ERROR, "TOTP_MFA_SECRET não configurado neste ambiente");
          }
          // Shared TOTP seed MUST use shared replay namespace so varying body.email can NEVER replay a 6-digit code!
          const isProdEnv = String(env?.ENV_MODE || "production").toLowerCase() !== "local-demo";
          const totpCheck = await verifyTotpCode(env.TOTP_MFA_SECRET, totpCode, {
            replayNamespace: "offence-totp:shared-v1",
            kv: env?.TI_KV,
            db: env?.OFFENCE_DB,
            failClosed: isProdEnv,
          });
          if (!totpCheck.valid) {
            throw new AppError(ERROR_CODES.UNAUTHENTICATED, `Código 2FA (TOTP) inválido (${totpCheck.reason})`);
          }
          mfaVerified = true;
          mfaAt = Math.floor(Date.now() / 1000);
        }
        const cookie = await createOperatorSessionCookie(actorObj, env, url.protocol === "https:", {
          mfa: mfaVerified,
          mfa_at: mfaAt,
        });
        return jsonRes(
          {
            ok: true,
            authenticated: true,
            actor: actorObj,
            mfa_verified: mfaVerified,
            step_up_method: mfaVerified ? "totp_rfc6238" : null,
            step_up_expires_in_sec: mfaVerified ? 900 : null,
          },
          200,
          { "Set-Cookie": cookie }
        );
      }

      if (url.pathname === "/api/v1/auth/step-up" && request.method === "POST") {
        const allowed = await checkNativeOrEdgeRateLimit(env?.AUTH_LIMITER, `totp:${clientIp}`, 10);
        if (!allowed) {
          return jsonRes({ error: { code: "RATE_LIMITED", message: "Muitas tentativas de 2FA. Aguarde 1 minuto." } }, 429);
        }
        const currentActor = await resolveActor(request, env);
        if (!currentActor.authenticated) {
          throw new AppError(ERROR_CODES.UNAUTHENTICATED, "Sessão autenticada obrigatória para Step-Up 2FA");
        }
        if (!env?.TOTP_MFA_SECRET || String(env.TOTP_MFA_SECRET).trim().length < 16) {
          throw new AppError(ERROR_CODES.VALIDATION_ERROR, "TOTP_MFA_SECRET não configurado neste ambiente");
        }
        const body = parseJsonStrict(await request.text());
        const totpCode = String(body?.totp_code || "").replace(/\s+/g, "");
        const isProdEnvStep = String(env?.ENV_MODE || "production").toLowerCase() !== "local-demo";
        const totpCheck = await verifyTotpCode(env.TOTP_MFA_SECRET, totpCode, {
          replayNamespace: "offence-totp:shared-v1",
          kv: env?.TI_KV,
          db: env?.OFFENCE_DB,
          failClosed: isProdEnvStep,
        });
        if (!totpCheck.valid) {
          throw new AppError(ERROR_CODES.UNAUTHENTICATED, `Código 2FA (TOTP) inválido (${totpCheck.reason})`);
        }
        const nowSec = Math.floor(Date.now() / 1000);
        const isCfSso = currentActor.auth_mode === "cf_access_sso";
        const cookie = await createOperatorSessionCookie(
          { subject_id: currentActor.subject_id, email: currentActor.email || "operator@crusader-offence", role: currentActor.role },
          env,
          url.protocol === "https:",
          {
            mfa: true,
            mfa_at: nowSec,
            scope: isCfSso ? "cf_access_step_up" : "operator",
            ttlSec: isCfSso ? 900 : undefined,
          }
        );
        return jsonRes(
          { ok: true, authenticated: true, mfa_verified: true, step_up_method: "totp_rfc6238", step_up_expires_in_sec: 900 },
          200,
          { "Set-Cookie": cookie }
        );
      }

      if (url.pathname === "/api/v1/auth/logout" && request.method === "POST") {
        const cookie = clearOperatorSessionCookie(url.protocol === "https:");
        return jsonRes({ ok: true, authenticated: false }, 200, { "Set-Cookie": cookie });
      }

      if (url.pathname === "/api/v1/auth/github/start" && request.method === "GET") {
        return buildGitHubOAuthStart(request, env, "/api/v1/auth/github/callback");
      }

      if (url.pathname === "/api/v1/auth/github/callback" && request.method === "GET") {
        const allowed = await checkNativeOrEdgeRateLimit(env?.AUTH_LIMITER, `gh_oauth:${clientIp}`, 10);
        if (!allowed) {
          return new Response(null, { status: 302, headers: { Location: `${url.origin}/?oauth_error=rate_limited`, "Cache-Control": "no-store" } });
        }
        const cb = await verifyGitHubOAuthCallback(request, env, "/api/v1/auth/github/callback");
        const headers = new Headers({ "Cache-Control": "no-store" });
        headers.append("Set-Cookie", cb.clearCookie);
        if (!cb.ok) {
          headers.set("Location", `${url.origin}/?oauth_error=${encodeURIComponent(cb.reason)}`);
          return new Response(null, { status: 302, headers });
        }
        const actorObj = { subject_id: `gh-${cb.login}`, email: cb.email, role: "red_team_lead" };
        const sessionCookie = await createOperatorSessionCookie(actorObj, env, url.protocol === "https:", {
          mfa: false,
          mfa_at: null,
        });
        headers.append("Set-Cookie", sessionCookie);
        await appendOffenceAudit(env, {
          event_type: "github_oauth_login",
          actor_id: cb.email,
          payload: { github_login: cb.login },
        }).catch(() => {});
        headers.set("Location", `${url.origin}/`);
        return new Response(null, { status: 302, headers });
      }

      // Probe sensor machine-to-machine routes (authenticated via dedicated HMAC-SHA256 sensor key!)
      const isProbeRegister = url.pathname === "/api/v1/probes/register" && request.method === "POST";
      const isProbePoll = url.pathname === "/api/v1/probes/poll" && (request.method === "GET" || request.method === "POST");
      const jobResM = /^\/api\/v1\/probes\/jobs\/([a-zA-Z0-9_-]+)\/result$/.exec(url.pathname);
      const isProbeResult = Boolean(jobResM && request.method === "POST");

      if (isProbeRegister || isProbePoll || isProbeResult) {
        if (!checkRateLimit(`probe:${clientIp}`, 60)) {
          return jsonRes({ error: { code: "RATE_LIMITED", message: "Probe rate limit excedido" } }, 429);
        }
        const rawBody = request.method === "GET" ? "" : await request.text();
        let probeActor = await verifyProbeRequest(request, url.pathname, rawBody, env);
        if (!probeActor && env?.ENV_MODE === "local-demo") {
          const demoActor = await resolveActor(request, env);
          if (demoActor.authenticated) {
            probeActor = { ...demoActor, probe_id: url.searchParams.get("probe_id") || demoActor.subject_id };
          }
        }
        if (!probeActor) {
          throw new AppError(ERROR_CODES.UNAUTHENTICATED, "Assinatura HMAC-SHA256 de Red Probe obrigatória");
        }

        if (isProbeRegister) {
          const body = parseJsonStrict(rawBody);
          const probe = await registerProbeHeartbeat(env, { ...body, probe_id: probeActor.probe_id || body.probe_id });
          return jsonRes({ ok: true, probe });
        }

        if (isProbePoll) {
          const probeId = probeActor.probe_id || url.searchParams.get("probe_id") || "probe-default";
          return jsonRes(await claimNextProbeJob(env, probeId));
        }

        if (isProbeResult) {
          const body = parseJsonStrict(rawBody);
          if (body?.status === "failed") {
            const failedJob = await failProbeJob(env, jobResM[1], body?.error || body?.reason, probeActor.probe_id);
            return jsonRes({ ok: true, job: failedJob });
          }
          const report = runInternalImport(body, { authCtx: probeActor });
          // Validate job state & ownership first, then persist report BEFORE marking job completed (strictWrite protects against KV 429)
          const job = await completeProbeJob(env, jobResM[1], report, probeActor.probe_id, () =>
            saveScanHistory(env, report, { strictWrite: true })
          );
          if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(pushOffenceSummaryToSoc(env, probeActor));
          return jsonRes({ ok: true, job, scan_id: report.scan_id });
        }
      }

      // Least-privilege LAN Agent import route: enforce lockout BEFORE secret verification to eliminate 429 vs 401 oracle (R7-A1)
      if (url.pathname === "/api/v1/internal/import" && request.method === "POST") {
        const importLocked = bearerFailLockout.get(`import:${clientIp}`);
        if (importLocked && importLocked > Date.now()) {
          return jsonRes({ error: { code: "RATE_LIMITED", message: "Limite de tentativas de importação excedido. Aguarde 1 minuto." } }, 429);
        }
        if (importLocked) bearerFailLockout.delete(`import:${clientIp}`);

        const resolved = await resolveActor(request, env);
        const importActor = resolved.authenticated ? resolved : await verifyAgentImportToken(request, env);
        if (!importActor || !importActor.authenticated) {
          const importFailAllowed = await checkNativeOrEdgeRateLimit(env?.AUTH_LIMITER, `import-fail:${clientIp}`, 10);
          if (!importFailAllowed) {
            const nowMs = Date.now();
            bearerFailLockout.set(`import:${clientIp}`, nowMs + 60_000);
            if (bearerFailLockout.size > 1000) {
              for (const [k, exp] of bearerFailLockout.entries()) {
                if (exp <= nowMs) bearerFailLockout.delete(k);
              }
              if (bearerFailLockout.size > 1000) {
                const oldest = bearerFailLockout.keys().next().value;
                if (oldest) bearerFailLockout.delete(oldest);
              }
            }
            return jsonRes({ error: { code: "RATE_LIMITED", message: "Limite de tentativas de importação excedido" } }, 429);
          }
          throw new AppError(
            ERROR_CODES.UNAUTHENTICATED,
            "Autenticação obrigatória (Sessão Operador ou AGENT_IMPORT_TOKEN dedicado)"
          );
        }
        if (!checkRateLimit(`import-ok:${importActor.subject_id || clientIp}`, 30)) {
          return jsonRes({ error: { code: "RATE_LIMITED", message: "Limite de importações excedido" } }, 429);
        }
        const body = parseJsonStrict(await request.text());
        const report = runInternalImport(body, { authCtx: importActor });
        await saveScanHistory(env, report);
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(pushOffenceSummaryToSoc(env, importActor));
        return jsonRes(report);
      }

      // Check prior Bearer failure lockout BEFORE validating token; only charge AUTH_LIMITER on FAILED Bearer auth!
      // Prevents valid Bearer clients (e.g. 2s job polling = 30 req/min) from hitting false HTTP 429 on 10/60s AUTH_LIMITER!
      const hasBearerHdr = (request.headers.get("Authorization") || "").startsWith("Bearer ");
      if (hasBearerHdr) {
        const lockedUntil = bearerFailLockout.get(clientIp);
        if (lockedUntil && lockedUntil > Date.now()) {
          return jsonRes({ error: { code: "RATE_LIMITED", message: "Muitas tentativas inválidas de autenticação Bearer. Aguarde 1 minuto." } }, 429);
        }
        if (lockedUntil) bearerFailLockout.delete(clientIp);
      }

      // Human / Operator identity resolution (fail-closed!)
      const actor = await resolveActor(request, env);

      if (hasBearerHdr && !actor.authenticated) {
        const bearerFailAllowed = await checkNativeOrEdgeRateLimit(env?.AUTH_LIMITER, `bearer-fail:${clientIp}`, 10);
        if (!bearerFailAllowed) {
          const nowMs = Date.now();
          bearerFailLockout.set(clientIp, nowMs + 60_000);
          if (bearerFailLockout.size > 1000) {
            for (const [k, exp] of bearerFailLockout.entries()) {
              if (exp <= nowMs) bearerFailLockout.delete(k);
            }
          }
          return jsonRes({ error: { code: "RATE_LIMITED", message: "Limite de tentativas inválidas de Bearer excedido" } }, 429);
        }
      }

      if (url.pathname === "/api/v1/me" && request.method === "GET") {
        return jsonRes({
          ...actor,
          totp_configured: Boolean(env?.TOTP_MFA_SECRET && String(env.TOTP_MFA_SECRET).trim().length >= 16),
          login_supported: Boolean(env?.OPERATOR_ACCESS_KEY && env.OPERATOR_ACCESS_KEY.length >= 16),
          suite: {
            soc: "https://crusader-soc.crusader-ciber.workers.dev",
            offence: "https://crusader-offence.crusader-ciber.workers.dev",
            kingdom: "https://crusader-kingdom-of-ciber.crusader-ciber.workers.dev",
          },
        });
      }

      if (!actor.authenticated) {
        throw new AppError(
          ERROR_CODES.UNAUTHENTICATED,
          "Autenticação Zero Trust obrigatória (Cloudflare Access SSO ou Login de Operador)"
        );
      }

      if (!checkRateLimit(`api:${actor.subject_id}:${clientIp}`, 60)) {
        return jsonRes({ error: { code: "RATE_LIMITED", message: "Limite de requisições por minuto excedido" } }, 429);
      }

      const requireStepUpIfConfigured = (actionLabel) => {
        const totpConfigured = Boolean(env?.TOTP_MFA_SECRET && String(env.TOTP_MFA_SECRET).trim().length >= 16);
        if (totpConfigured && !actor.mfa_verified) {
          throw new AppError(
            ERROR_CODES.STEP_UP_REQUIRED,
            `STEP_UP_REQUIRED: Autenticação 2FA (TOTP RFC 6238 <= 15 min) obrigatória para ${actionLabel}`
          );
        }
      };

      const scheduleSummarySync = () => {
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(pushOffenceSummaryToSoc(env, actor));
      };

      if (url.pathname === "/api/v1/engagements" && request.method === "GET") {
        return jsonRes(await listEngagements(env));
      }

      if (url.pathname === "/api/v1/engagements" && request.method === "POST") {
        requireStepUpIfConfigured("criar Engagement RoE");
        const body = parseJsonStrict(await request.text());
        const created = await createEngagement(env, body, actor);
        await appendOffenceAudit(env, {
          event_type: "engagement_created",
          actor_id: actor.email || actor.subject_id,
          payload: { engagement_id: created.engagement_id, name: created.name, cidrs: created.allowed_cidrs, domains: created.allowed_domains },
        });
        return jsonRes({ ok: true, engagement: created }, 201);
      }

      const engKillM = /^\/api\/v1\/engagements\/([a-zA-Z0-9_-]+)\/kill-switch$/.exec(url.pathname);
      if (engKillM && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        // Activating Kill Switch (truthy active) is always immediate; ANY deactivation (!Boolean(body?.active)) requires Step-Up 2FA!
        if (!Boolean(body?.active)) {
          requireStepUpIfConfigured("desativar Kill Switch de Engagement");
        }
        const res = await toggleEngagementKillSwitch(env, engKillM[1], body, actor);
        await appendOffenceAudit(env, {
          event_type: Boolean(body?.active) ? "kill_switch_activated" : "kill_switch_deactivated",
          actor_id: actor.email || actor.subject_id,
          payload: { engagement_id: engKillM[1], active: Boolean(body?.active), aborted_probe_jobs: res.aborted_probe_jobs },
        });
        return jsonRes({ ok: true, ...res });
      }

      const engDelM = /^\/api\/v1\/engagements\/([a-zA-Z0-9_-]+)$/.exec(url.pathname);
      if (engDelM && request.method === "DELETE") {
        requireStepUpIfConfigured("excluir Engagement RoE");
        return jsonRes(await deleteEngagement(env, engDelM[1], actor));
      }

      if (url.pathname === "/api/v1/targets/ownership-challenge" && request.method === "GET") {
        const targetParam = url.searchParams.get("url") || url.searchParams.get("domain") || "";
        return jsonRes(await getDomainOwnershipStatus(env, targetParam));
      }

      if (url.pathname === "/api/v1/targets/verify-ownership" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const target = body?.url || body?.domain || body?.hostname || "";
        const result = await verifyDomainOwnershipDnsTxt(env, target, { actorId: actor.subject_id });
        return jsonRes(result);
      }

      if (url.pathname === "/api/v1/dast" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const report = await runDastScan(null, env, body, { authCtx: actor, traceId });
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/sast" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const report = await runSastScan(null, env, body, { authCtx: actor, traceId });
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/recon" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        let engagementContext = null;
        const reconTarget = body?.domain || body?.url || "";
        if (body?.engagement_id && reconTarget) {
          engagementContext = await assertEngagementAllowsTarget(env, String(body.engagement_id).trim(), {
            kind: "domain",
            target: reconTarget,
          });
        } else if (reconTarget) {
          await assertNoActiveKillSwitchForTarget(env, { kind: "domain", target: reconTarget });
        }
        const report = await runExternalRecon(env, body, { authCtx: actor });
        if (engagementContext) report.engagement_context = engagementContext;
        await saveScanHistory(env, report);
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/jwt-audit" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const report = runJwtAudit(body, { authCtx: actor });
        await saveScanHistory(env, report);
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/ai-audit/config" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const report = runAiConfigAudit(body, { authCtx: actor });
        await saveScanHistory(env, report);
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/ai-audit/endpoint" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const report = await runAiEndpointAudit(env, body, { authCtx: actor });
        await saveScanHistory(env, report);
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/ai-audit/redteam" && request.method === "POST") {
        requireStepUpIfConfigured("executar avaliação de guardrails de IA");
        const body = parseJsonStrict(await request.text());
        const report = await runAiGuardrailEval(env, body, { authCtx: actor });
        await saveScanHistory(env, report);
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/internal/agent" && request.method === "GET") {
        const os = url.searchParams.get("os") || "linux";
        const target = url.searchParams.get("target") || "192.168.15.0/24";
        const script = buildInternalAgentScript(os, url.origin, target);
        return jsonRes({ os, target, script });
      }

      if (url.pathname === "/api/v1/probes" && request.method === "GET") {
        return jsonRes(await listProbes(env));
      }

      if (url.pathname === "/api/v1/probes/control" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        if (body?.enabled !== false) {
          requireStepUpIfConfigured("ativar Red Probe remoto");
        }
        const control = await setProbeControlState(env, body?.enabled !== false, actor);
        return jsonRes({ ok: true, control });
      }

      if (url.pathname === "/api/v1/probes/jobs" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const job = await enqueueProbeJob(env, body, actor);
        return jsonRes(job, 201);
      }

      const jobGetM = /^\/api\/v1\/probes\/jobs\/([a-zA-Z0-9_-]+)$/.exec(url.pathname);
      if (jobGetM && request.method === "GET") {
        const job = await getProbeJob(env, jobGetM[1]);
        if (!job) return jsonRes({ error: { code: "NOT_FOUND", message: "Job não encontrado" } }, 404);
        const report = job.scan_id ? await getPentestReport(env, job.scan_id) : null;
        return jsonRes({ job, report });
      }

      if (url.pathname === "/api/v1/history" && request.method === "GET") {
        const history = await listPentestHistory(env);
        return jsonRes(history);
      }

      const histMatch = /^\/api\/v1\/history\/([a-zA-Z0-9_-]+)$/.exec(url.pathname);
      if (histMatch && request.method === "GET") {
        const report = await getPentestReport(env, histMatch[1]);
        if (!report) {
          return jsonRes({ error: { code: "NOT_FOUND", message: "Laudo completo não encontrado (scan legado sem snapshot completo no KV)." } }, 404);
        }
        return jsonRes(report);
      }

      const retestMatch = /^\/api\/v1\/history\/([a-zA-Z0-9_-]+)\/retest$/.exec(url.pathname);
      if (retestMatch && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        const reqStatus = String(body?.status || "").trim().toLowerCase();
        if (["mitigated", "open", "not_fixed"].includes(reqStatus)) {
          requireStepUpIfConfigured("registrar reteste e sincronizar risco GRC");
        }
        const updated = await recordFindingRetest(env, retestMatch[1], body, actor);
        const fKey = String(body?.finding_uid || body?.finding_id || "").trim();
        const updatedFinding = (updated?.findings || []).find(
          (f) => f.finding_uid === fKey || f.id === fKey
        );
        let grcSync = null;
        if (updatedFinding && ["mitigated", "open", "not_fixed"].includes(updatedFinding.retest_status)) {
          grcSync = await pushRetestSyncToSoc(env, updated, updatedFinding, actor);
        }
        scheduleSummarySync();
        return jsonRes({ ok: true, report: updated, grc_sync: grcSync });
      }

      const tlpMatch = /^\/api\/v1\/history\/([a-zA-Z0-9_-]+)\/tlp$/.exec(url.pathname);
      if (tlpMatch && (request.method === "PATCH" || request.method === "POST")) {
        const body = parseJsonStrict(await request.text());
        const updated = await updateReportTlp(env, tlpMatch[1], body?.tlp, actor);
        return jsonRes({ ok: true, scan_id: updated.scan_id, tlp: updated.tlp });
      }

      if (url.pathname === "/api/v1/purple/matrix" && request.method === "GET") {
        // NOTE: Do NOT call scheduleSummarySync() on GET (prevents KV + WORM write amplification on every UI refresh!)
        return jsonRes(await buildPurpleMatrixResponse(env, actor));
      }

      if (url.pathname === "/api/v1/asm/status" && request.method === "GET") {
        return jsonRes(await getAsmStatus(env));
      }

      if (url.pathname === "/api/v1/asm/run" && request.method === "POST") {
        const body = parseJsonStrict(await request.text());
        if (body?.domain) {
          await assertNoActiveKillSwitchForTarget(env, { kind: "domain", target: String(body.domain) });
          if (body?.engagement_id) {
            await assertEngagementAllowsTarget(env, body.engagement_id, { kind: "domain", target: String(body.domain) });
          }
        }
        const summary = await runContinuousAsm(env, {
          actor,
          domainOverride: body?.domain || "",
          promoteToSocFn: promoteFindingToSocGrc,
        });
        return jsonRes({ ok: true, summary });
      }

      if (url.pathname === "/api/v1/promote-grc" && request.method === "POST") {
        requireStepUpIfConfigured("promover risco ofensivo para o GRC do SOC");
        const body = parseJsonStrict(await request.text());
        const promoted = await promoteFindingToSocGrc(env, body, actor);
        return jsonRes(promoted.body, promoted.status);
      }

      return jsonRes({ error: { code: "NOT_FOUND", message: "Route not found", trace_id: traceId } }, 404);
    } catch (err) {
      if (err instanceof AppError) {
        return jsonRes({ error: { code: err.code, message: err.message, trace_id: traceId } }, err.status);
      }
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "error",
          service: "crusader-offence",
          trace_id: traceId,
          method: request.method,
          path: url.pathname,
          message: err?.message || String(err),
        })
      );
      return jsonRes({ error: { code: "INTERNAL_ERROR", message: "Erro interno inesperado", trace_id: traceId } }, 500);
    }
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(
      runContinuousAsm(env, {
        actor: "cron-weekly-asm",
        promoteToSocFn: promoteFindingToSocGrc,
      }).catch(() => {})
    );
  },
};
