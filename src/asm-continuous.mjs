import { appendOffenceAudit } from "./db.mjs";
import { assertNoActiveKillSwitchForTarget, listEngagements } from "./engagements.mjs";
import { randomId } from "./lib.mjs";
import { runExternalRecon } from "./recon.mjs";

const ASM_HISTORY_KEY = "offence:asm:history:v1";
const ASM_BASELINE_PREFIX = "offence:asm:baseline:";

function findingKey(f) {
  return `${String(f?.id || "F")}::${String(f?.title || "").slice(0, 80)}`;
}

export function computeAsmDiff(previousSnapshot, currentReport) {
  const prevSubs = new Set((previousSnapshot?.subdomains || []).map((s) => String(s).toLowerCase()));
  const currSubs = new Set((currentReport?.subdomains_discovered || []).map((s) => String(s).toLowerCase()));

  const newSubdomains = Array.from(currSubs).filter((s) => !prevSubs.has(s));
  const removedSubdomains = Array.from(prevSubs).filter((s) => !currSubs.has(s));

  const prevFindingsMap = new Map((previousSnapshot?.findings || []).map((f) => [findingKey(f), f]));
  const currFindingsMap = new Map((currentReport?.findings || []).map((f) => [findingKey(f), f]));

  const newFindings = [];
  for (const [k, f] of currFindingsMap.entries()) {
    if (!prevFindingsMap.has(k)) newFindings.push(f);
  }
  const resolvedFindings = [];
  for (const [k, f] of prevFindingsMap.entries()) {
    if (!currFindingsMap.has(k)) resolvedFindings.push(f);
  }

  const newHighCritical = newFindings.filter((f) => ["critical", "high"].includes(String(f?.severity || "").toLowerCase()));
  const isBaseline = !previousSnapshot;
  const hasRegression = !isBaseline && (newSubdomains.length > 0 || newHighCritical.length > 0);

  return {
    is_baseline: isBaseline,
    new_subdomains: newSubdomains,
    removed_subdomains: removedSubdomains,
    new_findings: newFindings.map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
    new_high_critical: newHighCritical.map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
    resolved_findings: resolvedFindings.map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
    has_regression: hasRegression,
  };
}

export async function collectActiveAsmDomains(env) {
  const { engagements = [] } = await listEngagements(env);
  const domains = new Map();
  for (const eng of engagements) {
    if (eng.effective_status !== "active") continue;
    const list = Array.isArray(eng.allowed_domains)
      ? eng.allowed_domains
      : Array.isArray(eng.scope_domains)
        ? eng.scope_domains
        : [];
    for (const raw of list) {
      const clean = String(raw || "")
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, "")
        .replace(/\/.*$/, "")
        .replace(/^\*\./, "");
      if (clean && clean.includes(".") && !domains.has(clean)) {
        domains.set(clean, { domain: clean, engagement_id: eng.engagement_id, engagement_name: eng.name });
      }
    }
  }
  return Array.from(domains.values());
}

export async function getAsmStatus(env) {
  const activeDomains = await collectActiveAsmDomains(env);
  let history = [];
  if (env?.TI_KV) {
    const raw = await env.TI_KV.get(ASM_HISTORY_KEY, "json").catch(() => null);
    if (Array.isArray(raw)) history = raw;
  }
  return {
    schedule: "0 7 * * 1 (Segundas 07:00 UTC)",
    active_monitored_domains: activeDomains,
    history,
  };
}

export async function runContinuousAsm(
  env,
  { actor = { subject_id: "cron-weekly-asm", role: "red_team" }, maxDomains = 5, domainOverride = "", promoteToSocFn = null } = {}
) {
  const actorObj =
    typeof actor === "string"
      ? { subject_id: actor, email: `${actor}@crusader-offence.local`, role: "red_team" }
      : actor || { subject_id: "cron-weekly-asm", role: "red_team" };
  const actorId = actorObj.subject_id || "cron-weekly-asm";

  let targets = await collectActiveAsmDomains(env);
  if (domainOverride) {
    const clean = String(domainOverride)
      .trim()
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, "")
      .replace(/:\d+$/, "")
      .replace(/^\*\./, "");
    if (clean && clean.includes(".")) {
      targets = [{ domain: clean, engagement_id: "on-demand", engagement_name: "Execução Sob Demanda" }];
    }
  }

  const selected = targets.slice(0, Math.max(1, Math.min(10, maxDomains)));
  const runId = randomId("asm");
  const executedAt = new Date().toISOString();
  const domainResults = [];
  let regressionsCount = 0;

  for (const item of selected) {
    try {
      // P0-1 Fix: Enforce cross-engagement Kill Switch before EVERY ASM scan (cron or on-demand)
      await assertNoActiveKillSwitchForTarget(env, { kind: "domain", target: item.domain });
      const report = await runExternalRecon(
        env,
        { domain: item.domain, authorized_scope: true, probe_graphql: false },
        { authCtx: actorObj }
      );
      const baselineKey = `${ASM_BASELINE_PREFIX}${item.domain}`;
      const prev = env?.TI_KV ? await env.TI_KV.get(baselineKey, "json").catch(() => null) : null;
      const diff = computeAsmDiff(prev, report);

      const snapshot = {
        domain: item.domain,
        score: report.score,
        grade: report.grade,
        subdomains: report.subdomains_discovered || [],
        findings: (report.findings || []).map((f) => ({ id: f.id, severity: f.severity, title: f.title })),
        captured_at: executedAt,
      };
      if (env?.TI_KV) {
        await env.TI_KV.put(baselineKey, JSON.stringify(snapshot)).catch(() => {});
      }

      let socAlerted = false;
      if (diff.has_regression) {
        regressionsCount += 1;
        if (typeof promoteToSocFn === "function") {
          const socRes = await promoteToSocFn(
            env,
            {
              target: item.domain,
              title: `[ASM Contínuo] Regressão em ${item.domain}: +${diff.new_subdomains.length} subdomínio(s), +${diff.new_high_critical.length} achado(s) High/Crit`,
              severity: diff.new_high_critical.some((f) => f.severity === "critical") ? "critical" : "high",
              category: "cyber",
              evidence: JSON.stringify(diff).slice(0, 600),
            },
            actorObj
          ).catch(() => null);
          socAlerted = Boolean(socRes && socRes.status >= 200 && socRes.status < 300);
        }
      }

      domainResults.push({
        domain: item.domain,
        engagement_id: item.engagement_id,
        score: report.score,
        grade: report.grade,
        subdomains_total: (report.subdomains_discovered || []).length,
        findings_total: (report.findings || []).length,
        diff,
        soc_alerted: socAlerted,
      });
    } catch (err) {
      domainResults.push({
        domain: item.domain,
        engagement_id: item.engagement_id,
        error: String(err?.message || "asm_scan_failed").slice(0, 120),
      });
    }
  }

  const summary = {
    run_id: runId,
    executed_by: actorId,
    executed_at: executedAt,
    domains_scanned: domainResults.length,
    regressions_detected: regressionsCount,
    results: domainResults,
  };

  if (env?.TI_KV) {
    const prevHist = (await env.TI_KV.get(ASM_HISTORY_KEY, "json").catch(() => null)) || [];
    const updatedHist = [summary, ...(Array.isArray(prevHist) ? prevHist : [])].slice(0, 20);
    await env.TI_KV.put(ASM_HISTORY_KEY, JSON.stringify(updatedHist)).catch(() => {});
  }

  await appendOffenceAudit(env, {
    event_type: "asm_continuous_run",
    actor_id: actorId,
    payload: {
      run_id: runId,
      targets: selected.map((s) => s.domain),
      domains_scanned: domainResults.length,
      regressions_detected: regressionsCount,
    },
  }).catch(() => {});

  return summary;
}
