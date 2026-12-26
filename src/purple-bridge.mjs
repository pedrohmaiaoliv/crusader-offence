import { signPurpleBridgeHeaders } from "./auth.mjs";
import { appendOffenceAudit } from "./db.mjs";
import { AppError, ERROR_CODES } from "./lib.mjs";
import { getPentestReport, listPentestHistory } from "./pentest.mjs";

function isValidOptScore(v) {
  return v !== null && v !== undefined && v !== "" && typeof v !== "boolean" && Number.isFinite(Number(v));
}

export async function pushOffenceSummaryToSoc(env, actorObj) {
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
      { method: "POST", pathname: "/api/v2/purple/sync-summary" }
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

export async function buildPurpleMatrixResponse(env, actor) {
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
    const findingTechStatus = new Map();
    for (const f of rep.findings || []) {
      const isOpen = (f?.retest_status || "open") !== "mitigated";
      const blob = `${f?.owasp || ""} ${f?.title || ""} ${f?.id || ""}`;
      const hits = blob.match(TECH_RE) || [];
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
      const mappedStatuses = uniqHits.map((t) => findingTechStatus.get(t)).filter(Boolean);
      const chainIsOpen = mappedStatuses.length > 0 ? mappedStatuses.some((s) => s.open > 0) : hasOpenFinding;
      for (const t of uniqHits) {
        if (findingTechStatus.has(t)) continue;
        addRedTech(t, chainIsOpen, rep.scan_id);
      }
    }
  }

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

  return {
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
  };
}

export async function promoteFindingToSocGrc(env, body, actor) {
  if (!body?.title && !body?.id) {
    throw new AppError(ERROR_CODES.VALIDATION_ERROR, "Payload inválido: informe 'title' ou 'id' do achado");
  }
  if (!env?.SOC_SVC || typeof env.SOC_SVC.fetch !== "function") {
    throw new AppError(ERROR_CODES.UPSTREAM_UNAVAILABLE, "SOC_SVC Service Binding indisponível");
  }
  const techBlob = `${body.owasp || ""} ${body.title || ""} ${body.evidence || ""}`;
  const inferredAtlas = /\b(AML\.T\d{4}(?:\.\d{3})?)\b/i.exec(techBlob)?.[1]?.toUpperCase() || null;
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
  await appendOffenceAudit(env, {
    event_type: "grc_risk_promoted",
    actor_id: actor?.email || actor?.subject_id || "red_team",
    payload: { title: body.title || body.id, status: socRes.status, category: enrichedBody.category },
  });
  return { status: socRes.status, body: { bridged_via: "SOC_SVC", ...socJson } };
}

export async function pushRetestSyncToSoc(env, report, finding, actor) {
  if (!finding || !env?.SOC_SVC || typeof env.SOC_SVC.fetch !== "function") {
    return { synced: false, reason: "soc_svc_unavailable" };
  }
  if (!env?.INTERNAL_BRIDGE_SECRET || env.INTERNAL_BRIDGE_SECRET.length < 16) {
    return { synced: false, reason: "bridge_secret_missing" };
  }
  const payloadText = JSON.stringify({
    finding_id: finding.finding_uid || finding.id || null,
    title: finding.title || finding.id || "Achado de Segurança",
    cve_id: finding.cve_id || null,
    retest_status: finding.retest_status || "open",
    evidence: finding.retest_evidence || "",
    scan_id: report?.scan_id || null,
  });
  try {
    const fwdHeaders = await signPurpleBridgeHeaders(
      actor || { subject_id: "offence-retest", role: "grc_officer" },
      payloadText,
      env.INTERNAL_BRIDGE_SECRET,
      { method: "POST", pathname: "/api/v2/pentest/retest-sync" }
    );
    const res = await env.SOC_SVC.fetch(
      new Request("https://crusader-soc.crusader-ciber.workers.dev/api/v2/pentest/retest-sync", {
        method: "POST",
        headers: fwdHeaders,
        body: payloadText,
      })
    );
    const data = await res.json().catch(() => ({}));
    return { synced: res.ok, http_status: res.status, ...data };
  } catch {
    return { synced: false, reason: "bridge_fetch_error" };
  }
}
