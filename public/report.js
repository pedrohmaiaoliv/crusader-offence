(() => {
  function escHtml(s) {
    return String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function downloadJson(filename, obj) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  const TLP_COLORS = {
    "TLP:CLEAR": { bg: "#e2e8f0", fg: "#0f172a" },
    "TLP:GREEN": { bg: "#dcfce7", fg: "#166534" },
    "TLP:AMBER": { bg: "#fef3c7", fg: "#92400e" },
    "TLP:RED": { bg: "#fee2e2", fg: "#991b1b" },
  };

  async function computeSha256Hex(text) {
    try {
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text || "")));
      return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    } catch {
      return null;
    }
  }

  function openPrintableReport(title, subtitle, kpis, sectionsHtml, footerHash, tlp = "TLP:AMBER") {
    const tlpStyle = TLP_COLORS[tlp] || TLP_COLORS["TLP:AMBER"];
    const html = `<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8" />
<title>${escHtml(title)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
  .tlp-bar { background:${tlpStyle.bg}; color:${tlpStyle.fg}; font-weight:800; font-size:12px; letter-spacing:0.08em; padding:6px 12px; border-radius:6px; margin-bottom:14px; display:flex; justify-content:space-between; }
  .head { border-bottom: 3px solid #0284c7; padding-bottom: 12px; margin-bottom: 18px; display:flex; justify-content:space-between; align-items:flex-end; }
  h1 { margin: 0; font-size: 22px; color: #0f172a; }
  .sub { color: #475569; font-size: 13px; margin-top: 4px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; background: #f8fafc; }
  .kpi .l { font-size: 11px; text-transform: uppercase; color: #64748b; }
  .kpi .v { font-size: 20px; font-weight: 800; color: #0284c7; margin-top: 3px; }
  table { width: 100%; border-collapse: collapse; margin: 10px 0 18px 0; font-size: 12.5px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; vertical-align: top; }
  th { background: #e2e8f0; }
  .sev { display:inline-block; padding:2px 7px; border-radius:999px; font-weight:700; font-size:11px; text-transform:uppercase; }
  .sev-critical { background:#fee2e2; color:#991b1b; }
  .sev-high { background:#ffedd5; color:#9a3412; }
  .sev-medium { background:#fef9c3; color:#854d0e; }
  .sev-low { background:#dcfce7; color:#166534; }
  pre { background:#f1f5f9; border:1px solid #cbd5e1; border-radius:6px; padding:10px; white-space:pre-wrap; font-size:11.5px; }
  .foot { margin-top: 22px; padding-top: 10px; border-top: 1px dashed #94a3b8; font-size: 11px; color: #475569; font-family: monospace; }
  @media print { .no-print { display:none; } }
</style>
</head>
<body>
  <div class="tlp-bar">
    <span>CLASSIFICAÇÃO: ${escHtml(tlp)}</span>
    <span>CRUSADER OFFENCE · PENTEST REPORT</span>
  </div>
  <div class="head">
    <div>
      <h1>${escHtml(title)}</h1>
      <div class="sub">${escHtml(subtitle)}</div>
    </div>
    <span class="no-print" style="font-size:12px;color:#475569;">Pressione <strong>Ctrl+P</strong> para salvar em PDF</span>
  </div>
  <div class="kpis">
    ${kpis.map((k) => `<div class="kpi"><div class="l">${escHtml(k.label)}</div><div class="v">${escHtml(k.value)}</div></div>`).join("")}
  </div>
  ${sectionsHtml}
  <div class="foot">
    Gerado por Crusader Offence · Suíte Crusader (OWASP · MITRE ATT&amp;CK/ATLAS · ISO/IEC 27001/42001 · LGPD) · UTC: ${escHtml(new Date().toISOString())}${footerHash ? ` · SHA-256: ${escHtml(footerHash)}` : ""}
  </div>
</body>
</html>`;
    const blob = new Blob([html], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    window.open(url, "_blank", "noopener");
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  async function exportPentestPdf(report) {
    if (!report) return;
    const chainRows = (report.attack_chains || [])
      .map(
        (c) =>
          `<tr><td><span class="sev sev-${escHtml(c.severity)}">${escHtml(c.severity)}</span></td>` +
          `<td><strong>${escHtml(c.chain_id)}</strong><br/>${escHtml(c.mitre)}</td>` +
          `<td><strong>${escHtml(c.title)}</strong><br/>${(c.steps || []).map(escHtml).join("<br/>")}</td></tr>`
      )
      .join("");
    const covRows = (report.coverage_matrix || [])
      .map(
        (m) =>
          `<tr><td><code>${escHtml(m.code)}</code></td><td>${escHtml(m.category)}</td><td><strong>${escHtml(m.status)}</strong></td></tr>`
      )
      .join("");
    const RETEST_LABELS = { open: "ABERTO", mitigated: "MITIGADO", not_fixed: "NÃO CORRIGIDO", not_reproducible: "NÃO REPRODUZÍVEL" };
    const rows = (report.findings || [])
      .map(
        (f) => {
          const rtSt = RETEST_LABELS[f.retest_status || "open"] || "ABERTO";
          const rtMeta = f.retested_by || f.retested_at
            ? `<br/><small>Por: ${escHtml(f.retested_by || "-")} · ${escHtml(String(f.retested_at || "").slice(0, 19))}Z</small>`
            : "";
          const rtNote = f.retest_evidence ? `<br/><small>Evidência Reteste: ${escHtml(f.retest_evidence)}</small>` : "";
          return `<tr><td><span class="sev sev-${escHtml(f.severity)}">${escHtml(f.severity)}</span><br/><small>${escHtml(f.verification_status || "LIKELY")} (${escHtml(f.evidence_score ?? 75)}%)</small><br/><strong>${escHtml(rtSt)}</strong>${rtMeta}</td>` +
          `<td><strong>${escHtml(f.id)}</strong><br/>${escHtml(f.owasp)}</td>` +
          `<td><strong>${escHtml(f.title)}</strong><br/><code>${escHtml(f.evidence)}</code>${rtNote}</td>` +
          `<td>${escHtml(f.remediation)}</td></tr>`;
        }
      )
      .join("");
    const jsEndpoints = report.js_analysis?.discovered_endpoints || [];
    const hostPortRows = (report.hosts || [])
      .flatMap((h) =>
        (h.open_ports || []).length
          ? h.open_ports.map(
              (p) =>
                `<tr><td><code>${escHtml(h.ip)}</code>${h.hostname ? `<br/><small>${escHtml(h.hostname)}</small>` : ""}</td>` +
                `<td><strong>${escHtml(p.port)}/${escHtml(p.proto || "tcp")}</strong></td>` +
                `<td>${escHtml(p.service || "-")}</td>` +
                `<td><code>${escHtml([p.banner, p.http_title ? `Title: ${p.http_title}` : ""].filter(Boolean).join(" · ") || "Aberta")}</code></td>` +
                `<td><span class="sev sev-${escHtml(p.risk_level || "low")}">${escHtml(p.risk_level || "info")}</span></td></tr>`
            )
          : [`<tr><td><code>${escHtml(h.ip)}</code></td><td colspan="4">Nenhuma porta aberta detectada no perfil</td></tr>`]
      )
      .join("");
    const sections =
      (hostPortRows
        ? `<h2>Descoberta de Hosts &amp; Portas Abertas (${escHtml(report.hosts?.length || 0)} host(s) · ${escHtml(report.total_open_ports || 0)} porta(s))</h2><table><thead><tr><th>Host / IP</th><th>Porta</th><th>Serviço</th><th>Banner / Evidência</th><th>Risco</th></tr></thead><tbody>${hostPortRows}</tbody></table>`
        : "") +
      (chainRows
        ? `<h2>Cadeias de Ataque Correlacionadas (Attack Chains)</h2><table><thead><tr><th>Sev</th><th>Chain / MITRE</th><th>Caminho de Exploração</th></tr></thead><tbody>${chainRows}</tbody></table>`
        : "") +
      `<h2>Achados de Segurança (OWASP Top 10 · Evidence-First)</h2>` +
      (rows
        ? `<table><thead><tr><th>Sev / Verificação</th><th>ID / OWASP</th><th>Achado &amp; Evidência</th><th>Remediação</th></tr></thead><tbody>${rows}</tbody></table>`
        : `<p>Nenhuma vulnerabilidade detectada pelas regras executadas.</p>`) +
      (covRows
        ? `<h2>Matriz de Cobertura Honesta (OWASP WSTG / Coverage Gate)</h2><table><thead><tr><th>Código</th><th>Categoria</th><th>Status</th></tr></thead><tbody>${covRows}</tbody></table>`
        : "") +
      (jsEndpoints.length
        ? `<h2>Superfície JS Descoberta (js-analysis)</h2><p><code>${jsEndpoints.map(escHtml).join(" · ")}</code></p>`
        : "") +
      (report.independent_review
        ? `<h2>Parecer do Revisor Independente Anti-FP (DeepSeek)</h2><pre>${escHtml(report.independent_review)}</pre>`
        : "") +
      (report.ai_remediation
        ? `<h2>Patch &amp; Remediação Sugerida (DeepSeek AppSec N2)</h2><pre>${escHtml(report.ai_remediation)}</pre>`
        : "");

    const rtSum = report.retest_summary || {};
    const mitigatedTxt = rtSum.retested_count ? ` · ${rtSum.mitigated || 0} mitigado(s)` : "";
    const engTxt = report.engagement_context?.name
      ? ` · RoE: ${report.engagement_context.name} (${report.engagement_context.authorized_by || "autorizado"})`
      : "";
    const digest = await computeSha256Hex(
      JSON.stringify({
        scan_id: report.scan_id,
        target: report.target,
        score: report.score,
        tlp: report.tlp || "TLP:AMBER",
        executed_at: report.executed_at,
        findings: (report.findings || []).map((f) => ({
          uid: f.finding_uid || f.id,
          sev: f.severity,
          retest: f.retest_status || "open",
        })),
      })
    );
    openPrintableReport(
      `Laudo Executivo de Pentest (${String(report.scan_type || "DAST").toUpperCase()})`,
      `Alvo autorizado: ${report.target} · Scan ID: ${report.scan_id}${engTxt}${mitigatedTxt}`,
      [
        { label: "Nota (Grade)", value: report.grade },
        { label: "Score", value: `${report.score}/100` },
        { label: "Achados / Mitigados", value: `${report.findings?.length || 0} / ${rtSum.mitigated || 0}` },
        { label: "Críticos / Altos", value: (report.findings || []).filter((f) => f.severity === "critical" || f.severity === "high").length },
      ],
      sections,
      digest || report.scan_id,
      report.tlp || "TLP:AMBER"
    );
  }

  function exportPcapPdf(report) {
    if (!report) return;
    const fRows = (report.findings || [])
      .map(
        (f) =>
          `<tr><td><span class="sev sev-${escHtml(f.severity)}">${escHtml(f.severity)}</span></td>` +
          `<td><strong>${escHtml(f.id)}</strong> (${escHtml(f.mitre || "-")})</td>` +
          `<td><strong>${escHtml(f.title)}</strong><br/><code>${escHtml(f.evidence)}</code></td></tr>`
      )
      .join("");
    const pRows = (report.packets || [])
      .slice(0, 40)
      .map(
        (p) =>
          `<tr><td>${escHtml(p.no)}</td><td>${escHtml(p.time)}</td><td>${escHtml(p.src)}</td><td>${escHtml(p.dst)}</td><td>${escHtml(p.proto)}</td><td>${escHtml(p.length)}</td><td>${escHtml(p.info)}</td></tr>`
      )
      .join("");
    const sections =
      `<h2>Achados Forenses DFIR (N2 / N3)</h2>` +
      (fRows
        ? `<table><thead><tr><th>Sev</th><th>Regra / MITRE</th><th>Descrição &amp; Evidência</th></tr></thead><tbody>${fRows}</tbody></table>`
        : `<p>Nenhuma anomalia forense crítica detectada.</p>`) +
      `<h2>Amostra de Pacotes Decodificados (Wireshark View)</h2>` +
      `<table><thead><tr><th>#</th><th>Tempo (s)</th><th>Origem</th><th>Destino</th><th>Proto</th><th>Bytes</th><th>Info (DPI)</th></tr></thead><tbody>${pRows}</tbody></table>`;

    openPrintableReport(
      `Dossiê Forense de Rede (Wireshark PCAP · DFIR)`,
      `Arquivo: ${report.filename} · Formato: ${String(report.format || "pcap").toUpperCase()} · Análise: ${report.analysis_id}`,
      [
        { label: "Pacotes", value: report.total_packets || 0 },
        { label: "Fluxos 5-Tupla", value: report.flows?.length || 0 },
        { label: "DNS / TLS SNI", value: `${report.dns_queries?.length || 0} / ${report.tls_snis?.length || 0}` },
        { label: "Alertas DFIR", value: report.findings?.length || 0 },
      ],
      sections,
      report.artifact_sha256 || report.analysis_id
    );
  }

  function buildCollectorSnippet(osType, originUrl) {
    const base = String(originUrl || window.location.origin).replace(/\/$/, "");
    if (osType === "windows") {
      return (
        `# Crusader SOC Collector (Windows PowerShell — Wazuh / Sysmon -> OCSF HMAC-SHA256)\n` +
        `$Secret = "<SEU_INGEST_HMAC_SECRET>"\n` +
        `$Url = "${base}/api/v1/ingest/ocsf"\n` +
        `$Body = '{"timestamp":"' + (Get-Date).ToUniversalTime().ToString("o") + '","rule":{"id":"9001","level":10,"description":"PowerShell EncodedCommand","mitre":{"id":["T1059"]}},"agent":{"name":"' + $env:COMPUTERNAME + '","ip":"192.168.15.10"}}'\n` +
        `$Ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()\n` +
        `$Hmac = New-Object System.Security.Cryptography.HMACSHA256([Text.Encoding]::UTF8.GetBytes($Secret))\n` +
        `$Sig = ([BitConverter]::ToString($Hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes("$Ts.$Body")))).Replace("-","").ToLower()\n` +
        `Invoke-RestMethod -Method Post -Uri $Url -Headers @{"X-Crusader-Source"="wazuh";"X-Crusader-Timestamp"="$Ts";"X-Crusader-Signature"="sha256=$Sig"} -ContentType "application/json" -Body $Body`
      );
    }
    return (
      `# Crusader SOC Collector (Linux Bash — Wazuh / Suricata -> OCSF HMAC-SHA256)\n` +
      `SECRET="<SEU_INGEST_HMAC_SECRET>"\n` +
      `URL="${base}/api/v1/ingest/ocsf"\n` +
      `BODY='{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","rule":{"id":"5710","level":12,"description":"SSH Brute Force / T1110","mitre":{"id":["T1110"]}},"agent":{"name":"'"$(hostname)"'","ip":"10.0.0.15"}}'\n` +
      `TS=$(date +%s)\n` +
      `SIG=$(printf '%s.%s' "$TS" "$BODY" | openssl dgst -sha256 -hmac "$SECRET" | awk '{print $2}')\n` +
      `curl -sS -X POST "$URL" -H "Content-Type: application/json" -H "X-Crusader-Source: wazuh" -H "X-Crusader-Timestamp: $TS" -H "X-Crusader-Signature: sha256=$SIG" -d "$BODY"`
    );
  }

  window.CrusaderProductSuite = {
    downloadJson,
    exportPentestPdf,
    exportPcapPdf,
    buildCollectorSnippet,
  };
})();
