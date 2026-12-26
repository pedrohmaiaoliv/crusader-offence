import {
  checkNativeOrEdgeRateLimit,
  checkRateLimit,
  clearOperatorSessionCookie,
  createOperatorSessionCookie,
  resolveActor,
  signPurpleBridgeHeaders,
  timingSafeEqualStr,
  verifyAgentImportToken,
  verifyProbeRequest,
} from "./auth.mjs";
import { runAiConfigAudit, runAiEndpointAudit } from "./ai-audit.mjs";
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
import { runExternalRecon, runJwtAudit } from "./recon.mjs";
import { verifyTotpCode } from "./totp.mjs";

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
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

function isValidOptScore(v) {
  return v !== null && v !== undefined && v !== "" && typeof v !== "boolean" && Number.isFinite(Number(v));
}

async function pushOffenceSummaryToSoc(env, actorObj) {
  if (!env?.SOC_SVC || typeof env.SOC_SVC.fetch !== "function") return;
  if (!env?.INTERNAL_BRIDGE_SECRET || env.INTERNAL_BRIDGE_SECRET.length < 16) return;
  try {
    const hist = await listPentestHistory(env);
    const list = Array.isArray(hist?.scans) ? hist.scans : [];
    if (!list.length) return;
    // Deduplicate by latest scan per (scan_type, target) so SOC Board does NOT double/triple penalize historical rescans
    const latestPerTarget = new Map();
    for (const s of list) {
      const dedupKey = `${String(s?.scan_type || "scan").toLowerCase()}|${String(s?.target || "").toLowerCase()}`;
      if (!latestPerTarget.has(dedupKey)) {
        latestPerTarget.set(dedupKey, s);
      }
    }
    const dedupScans = Array.from(latestPerTarget.values());
    const validScores = dedupScans.filter((s) => isValidOptScore(s?.score)).map((s) => Number(s.score));
    const avgScore = validScores.length
      ? Math.round(validScores.reduce((a, b) => a + b, 0) / validScores.length)
      : null;
    const latest = list[0];
    const payloadText = JSON.stringify({
      scans_count: list.length,
      unique_targets_count: dedupScans.length,
      avg_score: avgScore,
      latest_score: isValidOptScore(latest?.score) ? Number(latest.score) : null,
      latest_grade: latest?.grade || null,
      latest_target: latest?.target || null,
      open_critical_findings: dedupScans.reduce((a, s) => a + Number(s?.critical_count || 0), 0),
      open_high_findings: dedupScans.reduce((a, s) => a + Number(s?.high_count || 0), 0),
    });
    const fwdHeaders = await signPurpleBridgeHeaders(
      actorObj || { subject_id: "offence-sync", role: "grc_officer" },
      payloadText,
      env.INTERNAL_BRIDGE_SECRET,
      {
        method: "POST",
        pathname: "/api/v2/purple/sync-summary",
      }
    );
    await env.SOC_SVC.fetch(
      new Request("https://crusader-soc.crusader-ciber.workers.dev/api/v2/purple/sync-summary", {
        method: "POST",
        headers: fwdHeaders,
        body: payloadText,
      })
    );
  } catch {
    // Best-effort telemetry sync to SOC Board
  }
}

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
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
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
          const totpCheck = await verifyTotpCode(env.TOTP_MFA_SECRET, totpCode, {
            replayNamespace: "offence-totp:shared-v1",
            kv: env?.TI_KV,
            db: env?.OFFENCE_DB,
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
        const totpCheck = await verifyTotpCode(env.TOTP_MFA_SECRET, totpCode, {
          replayNamespace: "offence-totp:shared-v1",
          kv: env?.TI_KV,
          db: env?.OFFENCE_DB,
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
        return jsonRes(await deleteEngagement(env, engDelM[1]));
      }

      if (url.pathname === "/api/v1/targets/ownership-challenge" && request.method === "GET") {
        const targetParam = url.searchParams.get("url") || url.searchParams.get("domain") || "";
        return jsonRes(await getDomainOwnershipStatus(env, targetParam));
      }

      if (url.pathname === "/api/v1/targets/verify-ownership" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const target = body?.url || body?.domain || body?.hostname || "";
        const result = await verifyDomainOwnershipDnsTxt(env, target, { actorId: actor.subject_id });
        return jsonRes(result);
      }

      if (url.pathname === "/api/v1/dast" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const report = await runDastScan(null, env, body, { authCtx: actor, traceId });
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/sast" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const report = await runSastScan(null, env, body, { authCtx: actor, traceId });
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/recon" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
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
        const body = await request.json().catch(() => ({}));
        const report = runJwtAudit(body, { authCtx: actor });
        await saveScanHistory(env, report);
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/ai-audit/config" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const report = runAiConfigAudit(body, { authCtx: actor });
        await saveScanHistory(env, report);
        scheduleSummarySync();
        return jsonRes(report);
      }

      if (url.pathname === "/api/v1/ai-audit/endpoint" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
        const report = await runAiEndpointAudit(env, body, { authCtx: actor });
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
        const body = await request.json().catch(() => ({}));
        if (body?.enabled !== false) {
          requireStepUpIfConfigured("ativar Red Probe remoto");
        }
        const control = await setProbeControlState(env, body?.enabled !== false, actor);
        return jsonRes({ ok: true, control });
      }

      if (url.pathname === "/api/v1/probes/jobs" && request.method === "POST") {
        const body = await request.json().catch(() => ({}));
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
        const body = await request.json().catch(() => ({}));
        const updated = await recordFindingRetest(env, retestMatch[1], body, actor);
        scheduleSummarySync();
        return jsonRes({ ok: true, report: updated });
      }

      const tlpMatch = /^\/api\/v1\/history\/([a-zA-Z0-9_-]+)\/tlp$/.exec(url.pathname);
      if (tlpMatch && (request.method === "PATCH" || request.method === "POST")) {
        const body = await request.json().catch(() => ({}));
        const updated = await updateReportTlp(env, tlpMatch[1], body?.tlp, actor);
        return jsonRes({ ok: true, scan_id: updated.scan_id, tlp: updated.tlp });
      }

      if (url.pathname === "/api/v1/purple/matrix" && request.method === "GET") {
        const hist = await listPentestHistory(env);
        const scans = Array.isArray(hist?.scans) ? hist.scans : [];
        const redSummary = {
          scans_total: scans.length,
          total_findings: scans.reduce((s, r) => s + Number(r.findings_count || 0), 0),
          critical_findings: scans.reduce((s, r) => s + Number(r.critical_count || 0), 0),
          high_findings: scans.reduce((s, r) => s + Number(r.high_count || 0), 0),
          retested_findings: scans.reduce((s, r) => s + Number(r.retested_count || 0), 0),
          mitigated_findings: scans.reduce((s, r) => s + Number(r.mitigated_count || 0), 0),
          by_type: scans.reduce((acc, r) => {
            const k = r.scan_type || "other";
            acc[k] = (acc[k] || 0) + 1;
            return acc;
          }, {}),
        };

        // Extract MITRE ATT&CK & ATLAS technique exposures from recent Offence reports for true Red x Blue correlation
        const TECH_RE = /\b(?:AML\.T\d{4}(?:\.\d{3})?|T\d{4}(?:\.\d{3})?)\b/gi;
        const redTechStats = new Map();
        const addRedTech = (techRaw, isOpen, scanId) => {
          const tech = String(techRaw || "").toUpperCase();
          if (!tech) return;
          const cur = redTechStats.get(tech) || { technique_id: tech, total: 0, open: 0, mitigated: 0, scan_ids: new Set() };
          cur.total += 1;
          if (isOpen) cur.open += 1;
          else cur.mitigated += 1;
          if (scanId) cur.scan_ids.add(scanId);
          redTechStats.set(tech, cur);
        };

        const recentScanIds = scans.slice(0, 10).map((s) => s.scan_id).filter(Boolean);
        const recentReports = await Promise.all(recentScanIds.map((id) => getPentestReport(env, id).catch(() => null)));
        for (const rep of recentReports) {
          if (!rep) continue;
          const findingTechStatus = new Map(); // tech -> { open: number, mitigated: number }
          for (const f of rep.findings || []) {
            const isOpen = (f?.retest_status || "open") !== "mitigated";
            const blob = `${f?.owasp || ""} ${f?.title || ""} ${f?.id || ""}`;
            const hits = blob.match(TECH_RE) || [];
            // Also infer standard mappings for findings without explicit MITRE IDs
            if (!hits.length) {
              if (/CVE-|OSV|DAST-SQLI|DAST-RCE|SAST-SQLI|SAST-CMDI/i.test(blob)) hits.push("T1190");
              else if (/JWT-|AUTH|CRED|SECRET/i.test(blob)) hits.push("T1078");
              else if (/NET-PORT-/i.test(blob)) hits.push("T1046");
            }
            for (const t of new Set(hits.map((x) => x.toUpperCase()))) {
              addRedTech(t, isOpen, rep.scan_id);
              const ft = findingTechStatus.get(t) || { open: 0, mitigated: 0 };
              if (isOpen) ft.open += 1;
              else ft.mitigated += 1;
              findingTechStatus.set(t, ft);
            }
          }
          const hasOpenFinding = (rep.findings || []).some((f) => (f?.retest_status || "open") !== "mitigated");
          for (const ch of rep.attack_chains || []) {
            const hits = String(ch?.mitre || "").match(TECH_RE) || [];
            const uniqHits = [...new Set(hits.map((x) => x.toUpperCase()))];
            // Determine per-chain open status from its own findings if mapped; avoid re-opening already mitigated findings!
            const mappedStatuses = uniqHits.map((t) => findingTechStatus.get(t)).filter(Boolean);
            const chainIsOpen = mappedStatuses.length > 0
              ? mappedStatuses.some((s) => s.open > 0)
              : hasOpenFinding;
            for (const t of uniqHits) {
              if (findingTechStatus.has(t)) continue; // already accounted for by its finding(s)
              addRedTech(t, chainIsOpen, rep.scan_id);
            }
          }
        }

        // Canonical matching:
        // - MITRE ATLAS ("AML.T0051") matches exact ID or parent/child ("AML.T0051" <-> "AML.T0051.001"), NEVER cross-technique.
        // - MITRE ATT&CK matches exact ID or parent<->child ("T1078" <-> "T1078.004"), NEVER sibling<->sibling ("T1078.001" !== "T1078.004")!
        const isAtlasTech = (id) => /^AML\.T\d{4}/i.test(id);
        const isSubtechnique = (id) =>
          isAtlasTech(id) ? /^AML\.T\d{4}\.\d{3}$/i.test(id) : /^T\d{4}\.\d{3}$/i.test(id);
        const matchedRedTechniques = new Set();

        const matchRedStatsForTechnique = (blueTechId, extraTechs = []) => {
          const blueList = [blueTechId, ...(Array.isArray(extraTechs) ? extraTechs : [])]
            .filter(Boolean)
            .map((t) => String(t).toUpperCase());
          let total = 0;
          let open = 0;
          let mitigated = 0;
          const seenRt = new Set();
          for (const bt of blueList) {
            const btAtlas = isAtlasTech(bt);
            const btIsSub = isSubtechnique(bt);
            for (const [rt, st] of redTechStats.entries()) {
              if (seenRt.has(rt)) continue;
              const rtAtlas = isAtlasTech(rt);
              if (btAtlas !== rtAtlas) continue;
              const rtIsSub = isSubtechnique(rt);
              // Prevent generic honeytoken parent T1078 (SIGMA-03) from absorbing unrelated T1078.xxx subtechniques
              const allowParentAbsorb = bt !== "T1078" && rt !== "T1078";
              const isMatch =
                rt === bt ||
                (allowParentAbsorb && !btIsSub && rt.startsWith(`${bt}.`)) ||
                (allowParentAbsorb && !rtIsSub && bt.startsWith(`${rt}.`));
              if (isMatch) {
                seenRt.add(rt);
                matchedRedTechniques.add(rt);
                total += st.total;
                open += st.open;
                mitigated += st.mitigated;
              }
            }
          }
          return { total, open, mitigated };
        };

        let socMatrix = null;
        let bridgeStatus = "unavailable";
        if (env?.SOC_SVC && typeof env.SOC_SVC.fetch === "function") {
          let fwdHeaders = null;
          if (env?.INTERNAL_BRIDGE_SECRET && env.INTERNAL_BRIDGE_SECRET.length >= 16) {
            fwdHeaders = await signPurpleBridgeHeaders(actor, "", env.INTERNAL_BRIDGE_SECRET, {
              method: "GET",
              pathname: "/api/v2/purple/matrix",
            });
          } else if (env?.ENV_MODE === "local-demo") {
            fwdHeaders = { "X-Crusader-Demo-Actor": `grc_officer:${actor.subject_id || "offence-local"}` };
          }
          if (fwdHeaders) {
            try {
              const socRes = await env.SOC_SVC.fetch(
                new Request("https://crusader-soc.crusader-ciber.workers.dev/api/v2/purple/matrix", {
                  method: "GET",
                  headers: fwdHeaders,
                })
              );
              if (socRes.ok) {
                socMatrix = await socRes.json();
                bridgeStatus = "connected";
              } else {
                bridgeStatus = `soc_http_${socRes.status}`;
              }
            } catch {
              bridgeStatus = "bridge_error";
            }
          }
        }

        const exposedAndBlind = [];
        if (socMatrix && Array.isArray(socMatrix.matrix)) {
          socMatrix.matrix = socMatrix.matrix.map((row) => {
            const redMatch = matchRedStatsForTechnique(row.technique_id, row.extra_techniques);
            const blueDetectedLive = Number(row.live_detections || 0) > 0;
            let purpleQuadrant = "UNVALIDATED_GAP";
            if (redMatch.open > 0 && !blueDetectedLive) {
              purpleQuadrant = "EXPOSED_AND_BLIND";
              exposedAndBlind.push({
                rule_id: row.rule_id,
                technique_id: row.technique_id,
                framework: row.framework,
                name: row.name,
                red_open_exposures: redMatch.open,
                blue_live_detections: 0,
              });
            } else if (redMatch.open > 0 && blueDetectedLive) {
              purpleQuadrant = "EXPOSED_AND_DETECTED";
            } else if (blueDetectedLive) {
              purpleQuadrant = "VALIDATED_NO_OPEN_EXPOSURE";
            }
            return {
              ...row,
              red_exposed_count: redMatch.total,
              red_open_count: redMatch.open,
              red_mitigated_count: redMatch.mitigated,
              purple_quadrant: purpleQuadrant,
            };
          });
        }

        // Surface open Red techniques that have NO Blue Sigma rule ONLY when SOC bridge returned a real matrix
        if (socMatrix && Array.isArray(socMatrix.matrix)) {
          for (const [rt, st] of redTechStats.entries()) {
            if (st.open > 0 && !matchedRedTechniques.has(rt)) {
              exposedAndBlind.push({
                rule_id: null,
                technique_id: rt,
                framework: isAtlasTech(rt) ? "MITRE ATLAS" : "MITRE ATT&CK",
                name: `Exposição Red sem regra Sigma mapeada (${rt})`,
                status: "UNCOVERED_BY_SIGMA",
                red_open_exposures: st.open,
                blue_live_detections: 0,
              });
            }
          }
        }

        // NOTE: Do NOT call scheduleSummarySync() on GET (prevents KV + WORM write amplification on every UI refresh!)

        return jsonRes({
          ok: true,
          generated_at: new Date().toISOString(),
          bridge_status: bridgeStatus,
          red_summary: redSummary,
          red_techniques: Array.from(redTechStats.values()).map((v) => ({
            technique_id: v.technique_id,
            total: v.total,
            open: v.open,
            mitigated: v.mitigated,
            scans_count: v.scan_ids.size,
          })),
          exposed_and_blind: exposedAndBlind,
          blue_matrix: socMatrix,
        });
      }

      if (url.pathname === "/api/v1/promote-grc" && request.method === "POST") {
        requireStepUpIfConfigured("promover risco ofensivo para o GRC do SOC");
        const body = await request.json().catch(() => ({}));
        if (!body?.title && !body?.id) {
          throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Payload inválido: informe 'title' ou 'id' do achado");
        }
        if (!env?.SOC_SVC || typeof env.SOC_SVC.fetch !== "function") {
          throw new AppError(ERROR_CODES.UPSTREAM_UNAVAILABLE, "SOC_SVC Service Binding indisponível");
        }
        const techBlob = `${body.owasp || ""} ${body.title || ""} ${body.evidence || ""}`;
        const inferredAtlas = /\b(AML\.T\d{4}(?:\.\d{3})?)\b/i.exec(techBlob)?.[1]?.toUpperCase() || null;
        // Strip ATLAS tokens BEFORE extracting ATT&CK IDs so "AML.T0048" NEVER pollutes linked_mitre_id with "T0048"!
        const attackOnlyBlob = techBlob.replace(/\bAML\.T\d{4}(?:\.\d{3})?\b/gi, " ");
        const inferredMitre = /\b(T\d{4}(?:\.\d{3})?)\b/i.exec(attackOnlyBlob)?.[1]?.toUpperCase() || null;
        const enrichedBody = {
          ...body,
          linked_atlas_id: body.linked_atlas_id || inferredAtlas,
          linked_mitre_id: body.linked_mitre_id || inferredMitre,
          category: body.category || (inferredAtlas || /^AI-/i.test(String(body.id || "")) ? "ai" : "cyber"),
        };
        const bodyText = JSON.stringify(enrichedBody);
        let fwdHeaders;
        if (env?.INTERNAL_BRIDGE_SECRET && env.INTERNAL_BRIDGE_SECRET.length >= 16) {
          fwdHeaders = await signPurpleBridgeHeaders(actor, bodyText, env.INTERNAL_BRIDGE_SECRET, {
            method: "POST",
            pathname: "/api/v2/pentest/promote-risk",
          });
        } else if (env?.ENV_MODE === "local-demo") {
          fwdHeaders = {
            "Content-Type": "application/json",
            "X-Crusader-Demo-Actor": `soc_lead:${actor.subject_id || "offence-local"}`,
            "X-Crusader-Demo-MFA": "true",
            "X-Crusader-Demo-Auth-Time": String(Math.floor(Date.now() / 1000)),
          };
        } else {
          throw new AppError(ERROR_CODES.UPSTREAM_UNAVAILABLE, "INTERNAL_BRIDGE_SECRET não configurada para ponte Purple Team");
        }
        const socRes = await env.SOC_SVC.fetch(
          new Request("https://crusader-soc.crusader-ciber.workers.dev/api/v2/pentest/promote-risk", {
            method: "POST",
            headers: fwdHeaders,
            body: bodyText,
          })
        );
        const socJson = await socRes.json().catch(() => ({}));
        return jsonRes({ bridged_via: "SOC_SVC", ...socJson }, socRes.status);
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
};
