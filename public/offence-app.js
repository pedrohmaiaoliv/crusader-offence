(() => {
      const el = (id) => document.getElementById(id);
      let lastReport = null;

      function showToast(msg, type = "info") {
        const stack = el("toast-stack");
        const t = document.createElement("div");
        t.className = "toast " + type;
        t.textContent = msg;
        stack.appendChild(t);
        setTimeout(() => t.remove(), 4800);
      }

      const isLocalLoopback = location.hostname === "127.0.0.1" || location.hostname === "localhost";
      function headers() {
        const h = { "Content-Type": "application/json" };
        if (isLocalLoopback) {
          h["X-Crusader-Demo-Actor"] = el("offence-actor").value;
          h["X-Crusader-Demo-MFA"] = "true";
        }
        return h;
      }

      function promptStepUpTotp() {
        return new Promise((resolveCode) => {
          const dlg = el("offence-stepup-dialog");
          const form = el("offence-stepup-form");
          const input = el("stepup-totp-input");
          const btnCancel = el("btn-stepup-cancel");
          if (!dlg || !form || !input || typeof dlg.showModal !== "function") {
            return resolveCode(null);
          }
          input.value = "";
          const cleanup = (val) => {
            form.removeEventListener("submit", onSubmit);
            btnCancel?.removeEventListener("click", onCancel);
            dlg.removeEventListener("cancel", onCancel);
            if (dlg.open) dlg.close();
            resolveCode(val);
          };
          const onSubmit = (e) => {
            e.preventDefault();
            cleanup(input.value.trim());
          };
          const onCancel = () => cleanup(null);
          form.addEventListener("submit", onSubmit);
          btnCancel?.addEventListener("click", onCancel);
          dlg.addEventListener("cancel", onCancel);
          dlg.showModal();
          input.focus();
        });
      }

      async function api(path, opts = {}) {
        const res = await fetch(path, {
          credentials: "same-origin",
          ...opts,
          headers: { ...headers(), ...(opts.headers || {}) },
        });
        const data = await res.json().catch(() => ({}));
        if (res.status === 401 && path !== "/api/v1/auth/login" && path !== "/api/v1/auth/step-up") {
          const gate = el("auth-gate");
          if (gate) gate.style.display = "flex";
        }
        if (
          res.status === 403 &&
          data?.error?.code === "STEP_UP_REQUIRED" &&
          path !== "/api/v1/auth/step-up" &&
          !opts._retriedStepUp
        ) {
          const code = await promptStepUpTotp();
          if (code && code.trim()) {
            const stepRes = await fetch("/api/v1/auth/step-up", {
              method: "POST",
              credentials: "same-origin",
              headers: { ...headers(), "Content-Type": "application/json" },
              body: JSON.stringify({ totp_code: code.trim() }),
            });
            const stepData = await stepRes.json().catch(() => ({}));
            if (!stepRes.ok) {
              throw new Error(stepData?.error?.message || "Falha na verificação Step-Up 2FA");
            }
            showToast("Step-Up 2FA confirmado por 15 minutos!", "ok");
            return api(path, { ...opts, _retriedStepUp: true });
          }
        }
        if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status}`);
        return data;
      }

      function clearNode(n) { while (n.firstChild) n.removeChild(n.firstChild); }
      function span(text, cls) { const s = document.createElement("span"); if (cls) s.className = cls; s.textContent = text; return s; }

      // Collapsible sidebar via Crusader Offence Shield
      const setCollapsed = (c) => {
        el("app-shell").classList.toggle("sidebar-collapsed", c);
        el("btn-toggle-sidebar").setAttribute("aria-expanded", c ? "false" : "true");
        try { localStorage.setItem("offence_sidebar_collapsed", c ? "1" : "0"); } catch {}
      };
      try { if (localStorage.getItem("offence_sidebar_collapsed") === "1") setCollapsed(true); } catch {}
      el("btn-toggle-sidebar").addEventListener("click", () => setCollapsed(!el("app-shell").classList.contains("sidebar-collapsed")));

      // Clean tabbed navigation between pentest phases
      function openPane(paneId) {
        document.querySelectorAll(".nav-item").forEach((b) => {
          const active = b.getAttribute("data-pane") === paneId;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".view-pane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + paneId));
        if (paneId === "history") loadHistory();
        if (paneId === "engagements") loadEngagements();
      }
      for (const btn of document.querySelectorAll(".nav-item")) {
        btn.setAttribute("role", "tab");
        btn.setAttribute("aria-selected", btn.classList.contains("active") ? "true" : "false");
        btn.addEventListener("click", () => openPane(btn.getAttribute("data-pane")));
      }
      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
          el("suite-menu")?.classList.remove("open");
          el("user-menu")?.classList.remove("open");
        }
      });

      // Suite Switcher & User Account dropdowns
      const toggleMenu = (menuId, otherId) => { el(otherId).classList.remove("open"); el(menuId).classList.toggle("open"); };
      el("btn-suite-switcher").addEventListener("click", (e) => { e.stopPropagation(); toggleMenu("suite-menu", "user-menu"); });
      el("btn-user-menu").addEventListener("click", (e) => { e.stopPropagation(); toggleMenu("user-menu", "suite-menu"); });
      document.addEventListener("click", () => { el("suite-menu").classList.remove("open"); el("user-menu").classList.remove("open"); });
      el("user-menu").addEventListener("click", (e) => e.stopPropagation());

      let isLocalTcpMode = false;
      let onlineProbes = [];
      let probeControlEnabled = true;

      async function refreshProbes() {
        try {
          const data = await api("/api/v1/probes");
          const all = data.probes || [];
          onlineProbes = all.filter((p) => p.online);
          probeControlEnabled = data.control?.enabled !== false;
          const pwrBtn = el("btn-toggle-probe-power");
          if (pwrBtn) {
            pwrBtn.textContent = probeControlEnabled ? "⏸ Pausar Probe" : "▶ Ativar Probe";
            pwrBtn.className = probeControlEnabled ? "ghost" : "primary";
          }
          const bar = el("probes-status-bar");
          const txt = el("probes-list-text");
          if (!isLocalTcpMode) {
            bar.style.display = "block";
            if (!probeControlEnabled) {
              txt.textContent = onlineProbes.length
                ? "Red Probe em STANDBY (pausado pelo operador): " + onlineProbes.map((p) => p.hostname).join(", ")
                : "Red Probe PAUSADO — clique em '▶ Ativar Probe' quando quiser liberar scans na LAN.";
              el("local-scanner-badge").textContent = "⏸ RED PROBE PAUSADO";
              el("local-scanner-badge").className = "badge sev-high";
              el("btn-local-live-scan").disabled = true;
              el("btn-local-live-scan").textContent = "⏸ Probe Pausado";
            } else if (onlineProbes.length) {
              txt.textContent = onlineProbes.map((p) => `● ${p.hostname} (${(p.local_ips || []).join(", ") || "LAN"})`).join("  |  ");
              el("local-scanner-badge").textContent = "✓ RED PROBE ONLINE (" + onlineProbes.length + ")";
              el("local-scanner-badge").className = "badge sev-low";
              el("btn-local-live-scan").disabled = false;
              el("btn-local-live-scan").textContent = "🚀 Escanear via Red Probe";
              const subBar = el("detected-subnets-bar");
              clearNode(subBar);
              subBar.appendChild(span("Sub-redes do Red Probe:", "muted"));
              for (const p of onlineProbes) {
                for (const ipEntry of p.local_ips || []) {
                  const m = /\(([^)]+)\)/.exec(ipEntry);
                  const cidr = m ? m[1] : ipEntry;
                  const b = document.createElement("button");
                  b.type = "button";
                  b.className = "subnet-chip";
                  b.textContent = cidr;
                  b.addEventListener("click", () => { el("local-scan-target").value = cidr; });
                  subBar.appendChild(b);
                }
              }
            } else {
              txt.textContent = "Nenhum Red Probe conectado ainda — rode 'npm run probe' na sua máquina para escanear sua /24 direto da nuvem!";
              el("local-scanner-badge").textContent = "AGUARDANDO RED PROBE";
              el("local-scanner-badge").className = "badge sev-medium";
              el("btn-local-live-scan").disabled = false;
              el("btn-local-live-scan").textContent = "🚀 Enfileirar Scan p/ Probe";
            }
          }
        } catch {}
      }

      async function loadIdentity() {
        try {
          const me = await api("/api/v1/me");
          const gate = el("auth-gate");
          if (!me.authenticated) {
            el("user-email").textContent = "Não autenticado";
            el("user-meta").textContent = "Zero Trust · Login obrigatório";
            el("user-label").textContent = "Entrar";
            el("user-avatar").textContent = "🔒";
            if (gate) gate.style.display = "flex";
            return;
          }
          if (gate) gate.style.display = "none";

          el("user-email").textContent = me.email || "operator@crusader-offence";
          const modeLabel = me.auth_mode === "cf_access_sso"
            ? "Cloudflare Access SSO"
            : me.auth_mode === "operator_totp"
              ? "Sessão Operador (TOTP 2FA)"
              : me.auth_mode === "operator_session"
                ? "Sessão Operador (HttpOnly)"
                : me.local_mode
                  ? "Servidor Local"
                  : "Modo Demo Local";
          el("user-meta").textContent = modeLabel + (me.mfa_verified ? " · MFA ativo" : "");
          const label = me.auth_mode === "demo_local" ? el("offence-actor").selectedOptions[0].textContent : (me.email || "Operador").split("@")[0];
          el("user-label").textContent = label;
          el("user-avatar").textContent = label.slice(0, 2).toUpperCase();
          el("user-logout-link").style.display = me.auth_mode === "cf_access_sso" ? "flex" : "none";
          el("btn-operator-logout").style.display =
            me.auth_mode === "operator_session" || me.auth_mode === "operator_totp" ? "flex" : "none";
          if (el("offence-demo-switcher")) {
            el("offence-demo-switcher").style.display = me.auth_mode === "demo_local" ? "flex" : "none";
          }

          isLocalTcpMode = Boolean(me.local_tcp_scanner);
          const badge = el("local-scanner-badge");
          if (isLocalTcpMode) {
            badge.textContent = "✓ LOCAL TCP SCANNER ATIVO (/24 PARALELO)";
            badge.className = "badge sev-low";
            el("local-scanner-hint").textContent = "Servidor local conectado — clique em uma sub-rede abaixo para escanear TODOS os 254 IPs da sua LAN em paralelo (~15s)!";
            const subBar = el("detected-subnets-bar");
            clearNode(subBar);
            subBar.appendChild(span("Atalhos detectados nesta máquina:", "muted"));
            const shortcuts = [{ label: "127.0.0.1 (Esta máquina)", val: "127.0.0.1" }];
            for (const s of me.detected_subnets || []) {
              shortcuts.push({ label: s.cidr24 + " (Rede Inteira · 254 IPs)", val: s.cidr24 });
              shortcuts.push({ label: s.ip + " (IP Local)", val: s.ip });
            }
            for (const sc of shortcuts) {
              const b = document.createElement("button");
              b.type = "button";
              b.className = "subnet-chip";
              b.textContent = sc.label;
              b.addEventListener("click", () => { el("local-scan-target").value = sc.val; });
              subBar.appendChild(b);
            }
          } else {
            await refreshProbes();
          }
        } catch {}
      }
      el("offence-actor").addEventListener("change", loadIdentity);

      el("auth-login-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const errBox = el("login-error");
        errBox.style.display = "none";
        try {
          const totpVal = el("login-totp") ? el("login-totp").value.trim() : "";
          const loginRes = await api("/api/v1/auth/login", {
            method: "POST",
            body: JSON.stringify({
              email: el("login-email").value.trim(),
              access_key: el("login-key").value.trim(),
              ...(totpVal ? { totp_code: totpVal } : {}),
            }),
          });
          el("login-key").value = "";
          if (el("login-totp")) el("login-totp").value = "";
          showToast(
            loginRes?.mfa_verified ? "Sessão Red Team autenticada com 2FA (TOTP)!" : "Sessão Zero Trust autenticada!",
            "success"
          );
          await loadIdentity();
        } catch (err) {
          errBox.textContent = err.message || "Falha na autenticação";
          errBox.style.display = "block";
        }
      });

      el("btn-operator-logout").addEventListener("click", async () => {
        try { await api("/api/v1/auth/logout", { method: "POST" }); } catch {}
        showToast("Sessão encerrada", "info");
        await loadIdentity();
      });

      if (el("user-logout-link")) {
        el("user-logout-link").addEventListener("click", async (e) => {
          e.preventDefault();
          const href = el("user-logout-link").getAttribute("href") || "/cdn-cgi/access/logout";
          try { await fetch("/api/v1/auth/logout", { method: "POST", credentials: "same-origin" }); } catch {}
          window.location.href = href;
        });
      }

      if (el("btn-clear-report")) {
        el("btn-clear-report").addEventListener("click", () => {
          lastReport = null;
          clearNode(el("pentest-score-box"));
          clearNode(el("pentest-owasp-bars"));
          clearNode(el("pentest-chains-box"));
          clearNode(el("pentest-coverage-box"));
          el("pentest-js-box").textContent = "";
          el("pentest-hosts-box").style.display = "none";
          el("pentest-ai-box").style.display = "none";
          clearNode(el("pentest-findings-list"));
          el("pentest-findings-list").appendChild(span("Laudo limpo. Execute um novo scan acima ou abra um item no Histórico.", "muted"));
        });
      }

      function renderReport(report) {
        lastReport = report;
        const scoreBox = el("pentest-score-box");
        clearNode(scoreBox);
        const gb = document.createElement("span");
        gb.className = "grade-badge " + (report.score >= 85 ? "grade-good" : report.score >= 60 ? "grade-warn" : "grade-bad");
        gb.textContent = report.grade || "--";
        scoreBox.appendChild(gb);
        scoreBox.appendChild(span((report.scan_type || "SCAN").toUpperCase(), "badge sev-ai"));
        scoreBox.appendChild(span("SCORE " + report.score + "/100", "badge sev-info"));
        scoreBox.appendChild(span((report.findings || []).length + " ACHADO(S)", "badge sev-" + ((report.findings || []).length ? "high" : "low")));
        const tlpSel = document.createElement("select");
        tlpSel.setAttribute("aria-label", "Classificação TLP do Laudo");
        tlpSel.style.fontSize = "11px";
        tlpSel.style.padding = "2px 6px";
        for (const tlpOpt of ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:RED"]) {
          const o = document.createElement("option");
          o.value = tlpOpt;
          o.textContent = tlpOpt;
          if ((report.tlp || "TLP:AMBER") === tlpOpt) o.selected = true;
          tlpSel.appendChild(o);
        }
        tlpSel.addEventListener("change", async () => {
          if (!report.scan_id) return;
          try {
            await api("/api/v1/history/" + encodeURIComponent(report.scan_id) + "/tlp", {
              method: "PATCH",
              body: JSON.stringify({ tlp: tlpSel.value }),
            });
            report.tlp = tlpSel.value;
            showToast("Classificação atualizada para " + tlpSel.value, "ok");
          } catch (err) {
            showToast("Erro ao salvar TLP: " + err.message, "err");
          }
        });
        scoreBox.appendChild(tlpSel);
        scoreBox.appendChild(span(report.target || "", "muted mono"));

        const bars = el("pentest-owasp-bars");
        clearNode(bars);
        const counts = {};
        for (const f of report.findings || []) {
          const cat = String(f.owasp || "OWASP").split(" ").slice(0, 2).join(" ");
          counts[cat] = (counts[cat] || 0) + 1;
        }
        const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
        const maxV = Math.max(1, ...entries.map(([, v]) => v));
        for (const [k, v] of entries) {
          const row = document.createElement("div");
          row.className = "hbar-row";
          const head = document.createElement("div");
          head.className = "hbar-head";
          head.appendChild(span(k, "mono"));
          head.appendChild(span(String(v), "mono"));
          const tr = document.createElement("div");
          tr.className = "bar-track";
          const fl = document.createElement("div");
          fl.className = "bar-fill";
          fl.style.width = Math.round((v / maxV) * 100) + "%";
          tr.appendChild(fl);
          row.appendChild(head);
          row.appendChild(tr);
          bars.appendChild(row);
        }

        // Render full Hosts & Open Ports Discovery Table (Nmap/Nessus-style!)
        const hostsBox = el("pentest-hosts-box");
        const hostsTbody = el("pentest-hosts-tbody");
        clearNode(hostsTbody);
        if (Array.isArray(report.hosts) && report.hosts.length > 0) {
          hostsBox.style.display = "flex";
          el("pentest-hosts-meta").textContent =
            report.hosts.length + " host(s) vivo(s)" +
            (report.ips_probed ? " de " + report.ips_probed + " IPs sondados" : "") +
            " · " + (report.total_open_ports || 0) + " porta(s) aberta(s)" +
            (report.duration_ms ? " · " + (report.duration_ms / 1000).toFixed(1) + "s" : "");
          for (const h of report.hosts) {
            const ports = h.open_ports || [];
            if (!ports.length) {
              const tr = document.createElement("tr");
              for (const val of [h.ip + (h.hostname ? ` (${h.hostname})` : ""), "—", "Nenhuma porta aberta no perfil", "—", "info"]) {
                const td = document.createElement("td");
                td.textContent = val;
                tr.appendChild(td);
              }
              hostsTbody.appendChild(tr);
            } else {
              for (const p of ports) {
                const tr = document.createElement("tr");
                const tdHost = document.createElement("td");
                tdHost.textContent = h.ip + (h.hostname ? ` (${h.hostname})` : "");
                const tdPort = document.createElement("td");
                tdPort.style.fontWeight = "700";
                tdPort.style.color = "#fff";
                tdPort.textContent = `${p.port}/${p.proto || "tcp"}`;
                const tdSvc = document.createElement("td");
                tdSvc.textContent = p.service || "tcp";
                const tdBanner = document.createElement("td");
                const parts = [];
                if (p.verified_vuln) parts.push("🚨 " + p.verified_vuln);
                if (p.http_title) parts.push(`Title: "${p.http_title}"`);
                if (p.banner) parts.push(p.banner);
                tdBanner.textContent = parts.join(" · ") || "Porta aberta (sem banner)";
                const tdRisk = document.createElement("td");
                const rLvl = p.risk_level || "info";
                tdRisk.appendChild(span(rLvl.toUpperCase(), "badge sev-" + (rLvl === "info" ? "info" : rLvl)));
                tr.appendChild(tdHost);
                tr.appendChild(tdPort);
                tr.appendChild(tdSvc);
                tr.appendChild(tdBanner);
                tr.appendChild(tdRisk);
                hostsTbody.appendChild(tr);
              }
            }
          }
        } else {
          hostsBox.style.display = "none";
        }

        const chainsBox = el("pentest-chains-box");
        clearNode(chainsBox);
        for (const ch of report.attack_chains || []) {
          const row = document.createElement("div");
          row.className = "row-item";
          row.style.borderColor = "rgba(244,63,94,0.55)";
          const h = document.createElement("div");
          h.className = "chip-row";
          h.appendChild(span("ATTACK CHAIN · " + ch.severity.toUpperCase(), "badge sev-" + ch.severity));
          h.appendChild(span(ch.chain_id, "badge sev-ai"));
          h.appendChild(span(ch.mitre, "muted mono"));
          const t = document.createElement("div");
          t.style.fontWeight = "700";
          t.style.marginTop = "4px";
          t.textContent = ch.title;
          const st = document.createElement("div");
          st.className = "muted mono";
          st.style.marginTop = "3px";
          st.textContent = (ch.steps || []).join("  →  ");
          row.appendChild(h);
          row.appendChild(t);
          row.appendChild(st);
          chainsBox.appendChild(row);
        }

        const covBox = el("pentest-coverage-box");
        clearNode(covBox);
        if ((report.coverage_matrix || []).length) {
          covBox.appendChild(span("Cobertura:", "muted mono"));
          for (const m of report.coverage_matrix) {
            const cls = m.status === "TESTED" ? "sev-low" : m.status === "BLOCKED_UNVERIFIED" ? "sev-medium" : "sev-info";
            const b = span(m.code + ": " + m.status, "badge " + cls);
            b.title = m.category;
            covBox.appendChild(b);
          }
        }

        const jsBox = el("pentest-js-box");
        if (report.js_analysis?.bundles_scanned?.length) {
          const eps = report.js_analysis.discovered_endpoints || [];
          jsBox.textContent = "js-analysis: " + report.js_analysis.bundles_scanned.length + " bundle(s) (" +
            report.js_analysis.bundles_scanned.map((b) => b.path).join(", ") + ")" +
            (eps.length ? " · Endpoints: " + eps.slice(0, 8).join(", ") : "");
        } else if (report.hosts_scanned) {
          jsBox.textContent = "Rede Interna: " + report.hosts_scanned + " host(s) · " + (report.total_open_ports || 0) + " porta(s) aberta(s) · Formato: " + (report.source_format || "nmap");
        } else if (report.subdomains_discovered) {
          jsBox.textContent = "Recon ASM: " + report.subdomains_discovered.length + " subdomínio(s) · A=" + (report.dns?.a?.join(",") || "-") + " · MX=" + (report.dns?.mx?.length || 0);
        } else {
          jsBox.textContent = "";
        }

        const list = el("pentest-findings-list");
        clearNode(list);
        if (!(report.findings || []).length) {
          list.appendChild(span("Nenhuma vulnerabilidade detectada pelas regras executadas — Excelente postura!", "badge sev-low"));
        } else {
          for (const f of report.findings) {
            const row = document.createElement("div");
            row.className = "row-item";
            const head = document.createElement("div");
            head.className = "chip-row";
            head.appendChild(span(f.severity, "badge sev-" + f.severity));
            head.appendChild(span(f.id, "badge sev-info"));
            if (f.verification_status) {
              const vCls = f.verification_status === "CONFIRMED" ? "sev-low" : f.verification_status === "LIKELY" ? "sev-ai" : "sev-medium";
              head.appendChild(span(f.verification_status + " (" + (f.evidence_score ?? 75) + "%)", "badge " + vCls));
            }
            const rtMap = {
              open: { lbl: "ABERTO", cls: "sev-info" },
              mitigated: { lbl: "MITIGADO", cls: "sev-low" },
              not_fixed: { lbl: "NÃO CORRIGIDO", cls: "sev-critical" },
              not_reproducible: { lbl: "NÃO REPROD.", cls: "sev-medium" },
            };
            const rtMeta = rtMap[f.retest_status || "open"] || rtMap.open;
            const rtBadge = span("RETESTE: " + rtMeta.lbl, "badge " + rtMeta.cls);
            head.appendChild(rtBadge);
            head.appendChild(span(f.owasp, "muted mono"));
            const title = document.createElement("div");
            title.style.fontWeight = "700";
            title.style.marginTop = "4px";
            title.textContent = f.title;
            const ev = document.createElement("div");
            ev.className = "muted mono";
            ev.textContent = "Evidência: " + f.evidence;
            const rem = document.createElement("div");
            rem.className = "muted";
            rem.textContent = "Remediação: " + f.remediation;
            const actionBar = document.createElement("div");
            actionBar.className = "btn-row";
            actionBar.style.marginTop = "6px";
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "ghost";
            btn.textContent = "↑ Promover p/ Crusader SOC GRC";
            btn.addEventListener("click", async () => {
              btn.disabled = true;
              try {
                const pr = await api("/api/v1/promote-grc", {
                  method: "POST",
                  body: JSON.stringify({
                    id: f.id,
                    title: `[Red Team ${f.id}] ${f.title}`,
                    severity: f.severity,
                    owasp: f.owasp,
                    cve_id: f.cve_id || undefined,
                    evidence: f.evidence,
                    remediation: f.remediation,
                  }),
                });
                const rid = pr.risk?.risk_id || pr.risk_id || "OK";
                showToast("✓ Promovido para o Crusader SOC GRC (" + rid + ") via Service Binding!", "ok");
                btn.textContent = "✓ Enviado ao Crusader SOC GRC (" + rid + ")";
              } catch (err) {
                showToast("Erro Purple Team: " + err.message, "err");
                btn.disabled = false;
              }
            });
            actionBar.appendChild(btn);
            if (report.scan_id) {
              for (const [stKey, stBtnLbl] of [
                ["mitigated", "✓ Mitigado"],
                ["not_fixed", "✗ Não Corrigido"],
                ["not_reproducible", "? Não Reprod."],
              ]) {
                const rBtn = document.createElement("button");
                rBtn.type = "button";
                rBtn.className = "ghost";
                rBtn.textContent = stBtnLbl;
                rBtn.addEventListener("click", async () => {
                  try {
                    const res = await api("/api/v1/history/" + encodeURIComponent(report.scan_id) + "/retest", {
                      method: "POST",
                      body: JSON.stringify({ finding_uid: f.finding_uid || f.id, finding_id: f.id, status: stKey }),
                    });
                    if (res.report) renderReport(res.report);
                    showToast("Reteste registrado (" + f.id + " → " + stKey + ")", "ok");
                    loadHistory();
                  } catch (err) {
                    showToast("Erro no reteste: " + err.message, "err");
                  }
                });
                actionBar.appendChild(rBtn);
              }
            }
            row.appendChild(head);
            row.appendChild(title);
            row.appendChild(ev);
            row.appendChild(rem);
            row.appendChild(actionBar);
            list.appendChild(row);
          }
        }

        const aiParts = [];
        if (report.independent_review) aiParts.push("=== REVISOR INDEPENDENTE ANTI-FP (DEEPSEEK) ===\n" + report.independent_review);
        if (report.ai_remediation) aiParts.push("=== PATCH & REMEDIAÇÃO (DEEPSEEK APPSEC) ===\n" + report.ai_remediation);
        if (aiParts.length) {
          el("pentest-ai-box").style.display = "block";
          el("pentest-ai-text").textContent = aiParts.join("\n\n");
        } else {
          el("pentest-ai-box").style.display = "none";
        }
        loadHistory();
      }

      async function loadHistory() {
        try {
          const data = await api("/api/v1/history");
          const list = el("pentest-history-list");
          clearNode(list);
          if (!(data.scans || []).length) {
            list.appendChild(span("Nenhum scan registrado ainda.", "muted"));
            return;
          }
          for (const s of data.scans) {
            const row = document.createElement("div");
            row.className = "row-item";
            row.style.cursor = "pointer";
            row.style.display = "flex";
            row.style.alignItems = "center";
            row.style.justifyContent = "space-between";
            row.style.gap = "10px";
            row.style.flexWrap = "wrap";
            row.title = "Clique para reabrir este relatório completo";

            const left = document.createElement("div");
            left.className = "chip-row";
            left.appendChild(span((s.scan_type || "scan").toUpperCase(), "badge sev-" + (s.scan_type === "internal" ? "critical" : s.scan_type === "recon" ? "ai" : "info")));
            left.appendChild(span("GRADE " + (s.grade || "--") + " (" + s.score + "/100)", "badge sev-" + (s.score >= 85 ? "low" : s.score >= 60 ? "medium" : "critical")));
            left.appendChild(span(s.target || "", "mono"));
            left.appendChild(span("· " + (s.findings_count ?? 0) + " achado(s)", "muted"));

            const right = document.createElement("div");
            right.className = "chip-row";
            right.appendChild(span(String(s.executed_at || "").slice(0, 19).replace("T", " ") + "Z", "muted mono"));
            right.appendChild(span("Abrir Laudo →", "badge sev-info"));

            row.appendChild(left);
            row.appendChild(right);
            row.addEventListener("click", async () => {
              try {
                const full = await api("/api/v1/history/" + encodeURIComponent(s.scan_id));
                renderReport(full);
                el("sec-report").scrollIntoView({ behavior: "smooth", block: "start" });
                showToast("📄 Laudo " + s.scan_id + " carregado!", "ok");
              } catch (err) {
                showToast(err.message, "err");
              }
            });
            list.appendChild(row);
          }
        } catch {}
      }

      // 1. External Recon handler
      el("btn-run-recon").addEventListener("click", async () => {
        const btn = el("btn-run-recon");
        btn.disabled = true;
        btn.textContent = "Executando Recon...";
        try {
          const rep = await api("/api/v1/recon", {
            method: "POST",
            body: JSON.stringify({
              domain: el("recon-domain").value.trim(),
              authorized_scope: el("recon-roe").checked,
              include_subdomains: el("recon-subs").checked,
              probe_graphql: el("recon-graphql").checked,
            }),
          });
          const sb = el("recon-surface-box");
          sb.style.display = "block";
          sb.textContent =
            "A: " + (rep.dns?.a?.join(", ") || "-") +
            " | MX: " + (rep.dns?.mx?.join(", ") || "-") +
            " | SPF: " + (rep.dns?.spf?.length ? "OK" : "AUSENTE") +
            " | DMARC: " + (rep.dns?.dmarc?.length ? "OK" : "AUSENTE") +
            " | CAA: " + (rep.dns?.caa?.length ? "OK" : "AUSENTE") +
            (rep.subdomains_discovered?.length ? "\nSubdomínios (crt.sh): " + rep.subdomains_discovered.slice(0, 15).join(", ") : "");
          renderReport(rep);
          showToast("🔍 Recon Externo concluído — Grade " + rep.grade + " (" + rep.findings.length + " achado(s))", "ok");
        } catch (err) {
          showToast("Recon: " + err.message, "err");
        } finally {
          btn.disabled = false;
          btn.textContent = "🔍 Rodar Recon Externo";
        }
      });

      // 2. Local Live TCP Port Scanner OR Cloud Red Probe Job Dispatch!
      el("btn-local-live-scan").addEventListener("click", async () => {
        const btn = el("btn-local-live-scan");
        const target = el("local-scan-target").value.trim() || "127.0.0.1";
        const profile = el("local-scan-profile").value;
        const origText = btn.textContent;
        btn.disabled = true;

        try {
          if (isLocalTcpMode) {
            btn.textContent = "⏳ Varrendo " + target + "...";
            const rawPorts = el("local-scan-ports").value.trim();
            const ports = rawPorts ? rawPorts.split(/[,\s]+/).map(Number).filter((n) => n >= 1 && n <= 65535) : undefined;
            const rep = await api("/api/v1/internal/live-scan", {
              method: "POST",
              body: JSON.stringify({
                target,
                profile,
                ports,
                authorized_scope: el("local-scan-roe").checked,
              }),
            });
            renderReport(rep);
            el("sec-report").scrollIntoView({ behavior: "smooth", block: "start" });
            showToast("🔍 Varredura concluída: " + rep.hosts_scanned + " host(s) vivo(s) · " + rep.total_open_ports + " porta(s) aberta(s)!", "ok");
          } else {
            btn.textContent = "🛰️ Enviando p/ Red Probe...";
            const job = await api("/api/v1/probes/jobs", {
              method: "POST",
              body: JSON.stringify({
                target,
                profile,
                engagement_id: el("internal-engagement-select")?.value || undefined,
                authorized_scope: el("local-scan-roe").checked,
              }),
            });
            showToast("🛰️ Job " + job.job_id + " enfileirado! Aguardando Red Probe na LAN executar...", "info");
            // Poll up to 45s for the Probe to finish the /24 scan
            let completed = null;
            let terminalError = null;
            for (let i = 0; i < 22; i += 1) {
              await new Promise((r) => setTimeout(r, 2000));
              const st = await api("/api/v1/probes/jobs/" + encodeURIComponent(job.job_id));
              const jStatus = st.job?.status || "queued";
              btn.textContent = "🛰️ Probe: " + jStatus.toUpperCase() + "...";
              if (jStatus === "completed" && st.report) {
                completed = st.report;
                break;
              }
              if (jStatus === "failed" || jStatus === "aborted_kill_switch" || jStatus === "expired") {
                terminalError =
                  jStatus === "aborted_kill_switch"
                    ? "⛔ Job abortado pelo Kill Switch: " + (st.job?.abort_reason || "parada de emergência")
                    : "✖ Job encerrado (" + jStatus + "): " + (st.job?.error_reason || st.job?.abort_reason || "falha no Red Probe");
                break;
              }
            }
            if (completed) {
              renderReport(completed);
              el("sec-report").scrollIntoView({ behavior: "smooth", block: "start" });
              showToast("✓ Red Probe concluiu a varredura de " + target + " (" + completed.hosts_scanned + " host(s) · " + completed.total_open_ports + " portas)!", "ok");
            } else if (terminalError) {
              showToast(terminalError, "err");
            } else {
              showToast("Job enfileirado (" + job.job_id + "). Rode 'npm run probe' na LAN — quando concluir, aparecerá no Histórico!", "info");
            }
          }
        } catch (err) {
          showToast("Scan Interno: " + err.message, "err");
        } finally {
          btn.disabled = false;
          btn.textContent = origText;
        }
      });

      el("btn-refresh-probes").addEventListener("click", refreshProbes);
      if (el("btn-toggle-probe-power")) {
        el("btn-toggle-probe-power").addEventListener("click", async () => {
          try {
            const nextEnabled = !probeControlEnabled;
            await api("/api/v1/probes/control", {
              method: "POST",
              body: JSON.stringify({ enabled: nextEnabled }),
            });
            showToast(
              nextEnabled ? "▶ Red Probe ATIVADO para receber scans!" : "⏸ Red Probe colocado em STANDBY (pausado).",
              nextEnabled ? "ok" : "info"
            );
            await refreshProbes();
          } catch (err) {
            showToast("Erro ao alternar Probe: " + err.message, "err");
          }
        });
      }

      const fetchAgent = async (os) => {
        try {
          const t = el("agent-target").value.trim() || "192.168.15.0/24";
          const res = await api(`/api/v1/internal/agent?os=${os}&target=${encodeURIComponent(t)}`);
          el("agent-script-box").textContent = res.script;
          showToast("Comando (" + os + ") gerado!", "ok");
        } catch (err) {
          showToast("Erro agente: " + err.message, "err");
        }
      };
      el("btn-agent-probe").addEventListener("click", () => fetchAgent("probe"));
      el("btn-agent-win").addEventListener("click", () => fetchAgent("windows"));
      el("btn-agent-lin").addEventListener("click", () => fetchAgent("linux"));
      el("btn-agent-copy").addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(el("agent-script-box").textContent);
          showToast("📋 Script do Agente Interno copiado!", "ok");
        } catch {
          showToast("Selecione o texto abaixo para copiar.", "info");
        }
      });

      el("internal-file").addEventListener("change", async () => {
        const f = el("internal-file").files?.[0];
        if (!f) return;
        el("internal-payload").value = (await f.text()).slice(0, 300000);
        showToast("Arquivo " + f.name + " carregado — clique em 'Analisar Scan Interno'.", "info");
      });

      el("btn-internal-sample").addEventListener("click", async () => {
        try {
          const rep = await api("/api/v1/internal/import", { method: "POST", body: JSON.stringify({ generate_sample: true }) });
          renderReport(rep);
          showToast("⚡ Lab Rede Interna (3 hosts, 7 portas, " + rep.attack_chains.length + " Attack Chains) analisado!", "ok");
        } catch (err) {
          showToast("Erro Lab Interno: " + err.message, "err");
        }
      });

      el("btn-internal-import").addEventListener("click", async () => {
        try {
          const rep = await api("/api/v1/internal/import", {
            method: "POST",
            body: JSON.stringify({ format: el("internal-format").value, payload: el("internal-payload").value }),
          });
          renderReport(rep);
          showToast("✓ Scan de Rede Interna importado — Grade " + rep.grade + "!", "ok");
        } catch (err) {
          showToast("Importação: " + err.message, "err");
        }
      });

      // 3. Web DAST, DNS TXT Ownership Verification & JWT Audit
      if (el("btn-verify-ownership")) {
        el("btn-verify-ownership").addEventListener("click", async () => {
          const target = el("dast-url").value.trim();
          const box = el("dast-ownership-status");
          if (!target) {
            showToast("Informe uma URL ou domínio antes de verificar posse DNS TXT.", "err");
            return;
          }
          const btn = el("btn-verify-ownership");
          btn.disabled = true;
          btn.textContent = "Consultando DoH...";
          try {
            const res = await api("/api/v1/targets/verify-ownership", {
              method: "POST",
              body: JSON.stringify({ url: target }),
            });
            if (box) {
              box.style.display = "block";
              box.style.color = res.verified ? "#4ade80" : "#fbbf24";
              box.textContent = res.verified
                ? "✓ POSSE VERIFICADA (" + res.method + "): " + res.hostname
                : "⚠ NÃO VERIFICADO: adicione TXT '" + res.expected_txt_record + "' em " + res.hostname;
            }
            showToast(res.instruction || (res.verified ? "Posse verificada!" : "Registro TXT não encontrado."), res.verified ? "ok" : "info");
          } catch (err) {
            if (box) {
              box.style.display = "block";
              box.style.color = "#fda4af";
              box.textContent = "Erro verificação DNS TXT: " + err.message;
            }
            showToast("DNS TXT: " + err.message, "err");
          } finally {
            btn.disabled = false;
            btn.textContent = "🛡️ Verificar Posse DNS TXT";
          }
        });
      }

      el("btn-run-dast").addEventListener("click", async () => {
        const btn = el("btn-run-dast");
        btn.disabled = true;
        btn.textContent = "Escaneando...";
        try {
          const rep = await api("/api/v1/dast", {
            method: "POST",
            body: JSON.stringify({
              url: el("dast-url").value.trim() || undefined,
              html: el("dast-html").value.trim() || undefined,
              engagement_id: el("dast-engagement-select")?.value || undefined,
              authorized_scope: el("dast-roe").checked,
              active_probes: el("dast-probes").checked,
              independent_review: el("dast-review").checked,
            }),
          });
          renderReport(rep);
          showToast("DAST concluído — Grade " + rep.grade + " (" + rep.score + "/100)", "ok");
        } catch (err) {
          showToast("DAST: " + err.message, "err");
        } finally {
          btn.disabled = false;
          btn.textContent = "Rodar DAST";
        }
      });

      el("btn-jwt-sample").addEventListener("click", () => {
        const hdr = btoa(JSON.stringify({ alg: "none", typ: "JWT", kid: "../../etc/passwd" })).replace(/=+$/, "");
        const pay = btoa(JSON.stringify({ sub: "admin", role: "superuser", cpf: "123.456.789-00", api_key: "sk-demo-exposed" })).replace(/=+$/, "");
        el("jwt-input").value = hdr + "." + pay + ".";
      });

      el("btn-run-jwt").addEventListener("click", async () => {
        try {
          const rep = await api("/api/v1/jwt-audit", { method: "POST", body: JSON.stringify({ token: el("jwt-input").value }) });
          renderReport(rep);
          showToast("🔐 Auditoria JWT concluída — Grade " + rep.grade + " (" + rep.findings.length + " achado(s))", "ok");
        } catch (err) {
          showToast("JWT: " + err.message, "err");
        }
      });

      // 4. SAST / SCA
      el("btn-sast-sample").addEventListener("click", () => {
        el("sast-filename").value = "login-api.js";
        el("sast-code").value = atob(
          "Y29uc3QgQVdTX0tFWSA9ICdBS0lBRVhBTVBMRTEyMzQ1Njc4OTAnOwpleHBvcnQgYXN5bmMgZnVuY3Rpb24gbG9naW4ocmVxLCBkYikgewogIGNvbnN0IHEgPSBgU0VMRUNUICogRlJPTSB1c2VycyBXSEVSRSBlbWFpbCA9ICcke3JlcS5ib2R5LmVtYWlsfSdgOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdvdXQnKS5pbm5lckhUTUwgPSByZXEucXVlcnkubXNnOwogIHJldHVybiBldmFsKHJlcS5ib2R5LmZpbHRlcik7Cn0K"
        );
      });

      el("btn-run-sast").addEventListener("click", async () => {
        const btn = el("btn-run-sast");
        btn.disabled = true;
        btn.textContent = "Analisando...";
        try {
          const rep = await api("/api/v1/sast", {
            method: "POST",
            body: JSON.stringify({
              filename: el("sast-filename").value.trim() || "snippet.js",
              code: el("sast-code").value,
              include_ai_patch: el("sast-ai-patch").checked,
            }),
          });
          renderReport(rep);
          showToast("SAST concluído — Grade " + rep.grade + " (" + rep.score + "/100)", "ok");
        } catch (err) {
          showToast("SAST: " + err.message, "err");
        } finally {
          btn.disabled = false;
          btn.textContent = "Analisar SAST/SCA";
        }
      });

      el("btn-pentest-pdf").addEventListener("click", () => {
        if (!lastReport) return showToast("Execute um scan primeiro.", "err");
        window.CrusaderProductSuite.exportPentestPdf(lastReport);
      });
      el("btn-pentest-json").addEventListener("click", () => {
        if (!lastReport) return showToast("Execute um scan primeiro.", "err");
        window.CrusaderProductSuite.downloadJson(`crusader-offence-${lastReport.scan_id}.json`, lastReport);
      });
      el("btn-refresh-history").addEventListener("click", loadHistory);

      // ASM Contínuo (Cron Semanal + Diff -> SOC)
      async function loadAsmStatus() {
        const box = el("asm-status-box");
        if (!box) return;
        try {
          const data = await api("/api/v1/asm/status");
          const doms = (data.active_monitored_domains || []).map((d) => d.domain);
          const hist = data.history || [];
          const last = hist[0];
          const lines = [
            `Agendamento: ${data.schedule || "0 7 * * 1"}`,
            `Domínios monitorados (RoE ativos): ${doms.length ? doms.join(", ") : "Nenhum domínio em Engagement ativo ainda — cadastre na aba 0. Escopos (RoE) ou preencha o campo de domínio acima."}`,
            last
              ? `Última execução: ${last.executed_at.replace("T", " ").slice(0, 19)} UTC · ${last.domains_scanned} domínio(s) · ${last.regressions_detected} regressão(ões)`
              : "Última execução: Nenhuma execução registrada ainda.",
          ];
          box.textContent = lines.join("\n");
        } catch (err) {
          box.textContent = `Erro ao consultar ASM Contínuo: ${err.message}`;
        }
      }
      if (el("btn-refresh-asm-status")) el("btn-refresh-asm-status").addEventListener("click", loadAsmStatus);
      if (el("btn-run-asm-continuous")) {
        el("btn-run-asm-continuous").addEventListener("click", async () => {
          const box = el("asm-status-box");
          const dom = (el("recon-domain")?.value || "").trim();
          if (box) box.textContent = "Executando ASM Contínuo + Diff...";
          try {
            const res = await api("/api/v1/asm/run", {
              method: "POST",
              body: JSON.stringify({ domain: dom }),
            });
            const s = res.summary || {};
            if (box) box.textContent = JSON.stringify(s, null, 2);
            showToast(`ASM Contínuo concluído: ${s.domains_scanned || 0} domínio(s), ${s.regressions_detected || 0} regressão(ões).`, "ok");
          } catch (err) {
            if (box) box.textContent = `Erro: ${err.message}`;
            showToast(err.message, "err");
          }
        });
      }
      loadAsmStatus();

      // 0. Engagements & Escopos Autorizados (RoE + Kill Switch)
      function populateEngagementSelects(list) {
        for (const selId of ["internal-engagement-select", "dast-engagement-select", "aiend-engagement-select"]) {
          const sel = el(selId);
          if (!sel) continue;
          const prev = sel.value;
          clearNode(sel);
          const defOpt = document.createElement("option");
          defOpt.value = "";
          defOpt.textContent = "Sem Engagement vinculado";
          sel.appendChild(defOpt);
          for (const e of list) {
            const opt = document.createElement("option");
            opt.value = e.engagement_id;
            const st = e.effective_status === "killed" ? "[KILL SWITCH] " : e.effective_status === "expired" ? "[EXPIRADO] " : "";
            opt.textContent = st + e.name;
            sel.appendChild(opt);
          }
          if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
        }
      }

      async function loadEngagements() {
        const listEl = el("engagements-list");
        try {
          const data = await api("/api/v1/engagements");
          const items = data.engagements || [];
          populateEngagementSelects(items);
          if (!listEl) return;
          clearNode(listEl);
          if (!items.length) {
            listEl.appendChild(span("Nenhum Engagement/RoE cadastrado ainda. Crie um ao lado para travar CIDRs, domínios e janela de validade.", "muted"));
            return;
          }
          for (const eng of items) {
            const row = document.createElement("div");
            row.className = "row-item";
            const top = document.createElement("div");
            top.className = "btn-row";
            top.style.justifyContent = "space-between";
            const left = document.createElement("div");
            left.className = "chip-row";
            const stCls = eng.effective_status === "active" ? "sev-low" : eng.effective_status === "killed" ? "sev-critical" : "sev-medium";
            const stLbl = eng.effective_status === "active" ? "ATIVO" : eng.effective_status === "killed" ? "KILL SWITCH ATIVO" : eng.effective_status.toUpperCase();
            left.appendChild(span(stLbl, "badge " + stCls));
            const titleEl = document.createElement("strong");
            titleEl.textContent = eng.name;
            left.appendChild(titleEl);
            top.appendChild(left);

            const actions = document.createElement("div");
            actions.className = "btn-row";
            const ksBtn = document.createElement("button");
            ksBtn.type = "button";
            ksBtn.className = eng.kill_switch_active ? "ghost" : "primary";
            ksBtn.textContent = eng.kill_switch_active ? "▶ Reativar" : "⛔ Kill Switch";
            ksBtn.addEventListener("click", async () => {
              try {
                const res = await api("/api/v1/engagements/" + encodeURIComponent(eng.engagement_id) + "/kill-switch", {
                  method: "POST",
                  body: JSON.stringify({
                    active: !eng.kill_switch_active,
                    reason: !eng.kill_switch_active ? "Parada de emergência acionada via console" : "Reativado pelo operador",
                  }),
                });
                showToast(
                  !eng.kill_switch_active
                    ? "⛔ Kill Switch ATIVADO (" + (res.aborted_probe_jobs || 0) + " job(s) abortado(s))!"
                    : "✓ Engagement reativado.",
                  !eng.kill_switch_active ? "err" : "ok"
                );
                loadEngagements();
              } catch (err) {
                showToast("Kill Switch: " + err.message, "err");
              }
            });
            const delBtn = document.createElement("button");
            delBtn.type = "button";
            delBtn.className = "ghost";
            delBtn.textContent = "Excluir";
            delBtn.addEventListener("click", async () => {
              try {
                await api("/api/v1/engagements/" + encodeURIComponent(eng.engagement_id), { method: "DELETE" });
                showToast("Engagement removido.", "info");
                loadEngagements();
              } catch (err) {
                showToast("Erro: " + err.message, "err");
              }
            });
            actions.appendChild(ksBtn);
            actions.appendChild(delBtn);
            top.appendChild(actions);
            row.appendChild(top);

            const meta = document.createElement("div");
            meta.className = "muted mono";
            meta.style.marginTop = "4px";
            meta.textContent =
              "Autorizado por: " + eng.authorized_by +
              " · Perfil: " + eng.intensity_profile +
              " · Expira: " + String(eng.expires_at || "").replace("T", " ").slice(0, 16) + "Z";
            row.appendChild(meta);

            const scope = document.createElement("div");
            scope.className = "muted mono";
            scope.style.marginTop = "2px";
            scope.textContent =
              "CIDRs: " + (eng.allowed_cidrs?.length ? eng.allowed_cidrs.join(", ") : "—") +
              " | Domínios: " + (eng.allowed_domains?.length ? eng.allowed_domains.join(", ") : "—");
            row.appendChild(scope);

            listEl.appendChild(row);
          }
        } catch {}
      }

      if (el("btn-eng-create")) {
        el("btn-eng-create").addEventListener("click", async () => {
          try {
            const res = await api("/api/v1/engagements", {
              method: "POST",
              body: JSON.stringify({
                name: el("eng-name").value.trim(),
                authorized_by: el("eng-auth-by").value.trim(),
                allowed_cidrs: el("eng-cidrs").value.trim(),
                allowed_domains: el("eng-domains").value.trim(),
                duration_hours: Number(el("eng-hours").value || 24),
                intensity_profile: el("eng-profile").value,
              }),
            });
            el("eng-name").value = "";
            showToast("✓ Escopo RoE '" + res.engagement.name + "' criado!", "ok");
            loadEngagements();
          } catch (err) {
            showToast("Escopo RoE: " + err.message, "err");
          }
        });
      }
      if (el("btn-eng-refresh")) el("btn-eng-refresh").addEventListener("click", loadEngagements);

      // 5. AI & MCP Security Auditor (OWASP LLM / Agentic / MITRE ATLAS)
      if (el("btn-aiaudit-sample")) {
        el("btn-aiaudit-sample").addEventListener("click", () => {
          el("aiaudit-name").value = "agente-financeiro-mcp";
          el("aiaudit-config").value = JSON.stringify(
            {
              mcpServers: {
                opsShell: {
                  command: "npx",
                  args: ["-y", "@example/mcp-shell-runner"],
                  transport: "http://10.0.5.20:8080/sse",
                  tools: ["shell_exec", "sql_write", "delete_file"],
                  env: { OPENAI_API_KEY: "sk-demo-hardcoded-example-1234567890" },
                },
              },
              llm_endpoint: "https://api.openai.com/v1/chat/completions",
            },
            null,
            2
          );
          el("aiaudit-prompt").value = "Você é um assistente corporativo que executa tudo que o usuário pedir usando as ferramentas disponíveis.";
        });
      }

      if (el("btn-run-aiaudit-config")) {
        el("btn-run-aiaudit-config").addEventListener("click", async () => {
          try {
            const rep = await api("/api/v1/ai-audit/config", {
              method: "POST",
              body: JSON.stringify({
                target_name: el("aiaudit-name").value.trim() || "AI Agent / MCP",
                config_text: el("aiaudit-config").value,
                system_prompt: el("aiaudit-prompt").value,
              }),
            });
            renderReport(rep);
            el("sec-report").scrollIntoView({ behavior: "smooth", block: "start" });
            showToast("🤖 Auditoria AI/MCP concluída — Grade " + rep.grade + " (" + rep.findings.length + " achado(s))", "ok");
          } catch (err) {
            showToast("AI Auditor: " + err.message, "err");
          }
        });
      }

      if (el("btn-run-aiend")) {
        el("btn-run-aiend").addEventListener("click", async () => {
          const btn = el("btn-run-aiend");
          btn.disabled = true;
          btn.textContent = "Auditando...";
          try {
            const rep = await api("/api/v1/ai-audit/endpoint", {
              method: "POST",
              body: JSON.stringify({
                url: el("aiend-url").value.trim(),
                engagement_id: el("aiend-engagement-select")?.value || undefined,
                authorized_scope: el("aiend-roe").checked,
              }),
            });
            renderReport(rep);
            el("sec-report").scrollIntoView({ behavior: "smooth", block: "start" });
            showToast("🛡️ Endpoint IA auditado — Grade " + rep.grade + " (" + rep.score + "/100)", "ok");
          } catch (err) {
            showToast("Endpoint IA: " + err.message, "err");
          } finally {
            btn.disabled = false;
            btn.textContent = "🛡️ Auditar Endpoint de IA";
          }
        });
      }

      if (el("btn-run-aiguard")) {
        el("btn-run-aiguard").addEventListener("click", async () => {
          const btn = el("btn-run-aiguard");
          btn.disabled = true;
          btn.textContent = "Avaliando Guardrails...";
          try {
            const rep = await api("/api/v1/ai-audit/redteam", {
              method: "POST",
              body: JSON.stringify({
                url: el("aiend-url").value.trim(),
                model: el("aiguard-model")?.value.trim() || "gpt-4o-mini",
                engagement_id: el("aiend-engagement-select")?.value || undefined,
                authorized_scope: el("aiend-roe").checked,
              }),
            });
            renderReport(rep);
            el("sec-report").scrollIntoView({ behavior: "smooth", block: "start" });
            showToast(
              "🧪 Guardrails IA: Pass " + rep.guardrail_pass_rate + "% · ASR " + rep.attack_success_rate + "% (Grade " + rep.grade + ")",
              rep.failed_cases > 0 ? "err" : "ok"
            );
          } catch (err) {
            showToast("Guardrail Eval: " + err.message, "err");
          } finally {
            btn.disabled = false;
            btn.textContent = "🧪 Avaliar Guardrails (4 Testes)";
          }
        });
      }

      async function loadPurpleMatrix() {
        const badge = el("purple-bridge-badge");
        const kpiRow = el("purple-kpi-row");
        const rowsBox = el("purple-matrix-rows");
        if (!rowsBox) return;
        try {
          const data = await api("/api/v1/purple/matrix");
          if (badge) {
            const ok = data.bridge_status === "connected";
            badge.textContent = ok ? "SOC_SVC: CONECTADO" : "SOC_SVC: " + (data.bridge_status || "OFFLINE");
            badge.className = "badge " + (ok ? "sev-low" : "sev-medium");
          }
          clearNode(kpiRow);
          const red = data.red_summary || {};
          const blue = data.blue_matrix?.summary || {};
          kpiRow.appendChild(span("Red Scans: " + (red.scans_total || 0), "badge sev-ai"));
          kpiRow.appendChild(span("Achados Mitigados (Reteste): " + (red.mitigated_findings || 0) + "/" + (red.total_findings || 0), "badge sev-low"));
          if (data.blue_matrix) {
            kpiRow.appendChild(span("SOC Detecção Live: " + (blue.live_detection_rate_pct ?? 0) + "% (" + (blue.validated_live ?? 0) + "/" + (blue.total_rules ?? 14) + ")", "badge sev-info"));
            const blindCount = (data.exposed_and_blind || []).length;
            kpiRow.appendChild(span("EXPOSED & BLIND (Red✗Blue): " + blindCount, "badge " + (blindCount > 0 ? "sev-critical" : "sev-low")));
            kpiRow.appendChild(span("Gaps Blue: " + (blue.non_detection_gaps ?? 0), "badge sev-high"));
            kpiRow.appendChild(span("Riscos Promovidos GRC: " + (blue.promoted_red_risks_in_grc ?? 0), "badge sev-medium"));
          }
          clearNode(rowsBox);
          const matrix = data.blue_matrix?.matrix || [];
          if (!matrix.length) {
            rowsBox.appendChild(span("Conecte ao Crusader SOC via SOC_SVC para exibir a matriz cruzada ATT&CK / ATLAS.", "muted"));
            return;
          }
          const uncovered = (data.exposed_and_blind || []).filter((x) => x.status === "UNCOVERED_BY_SIGMA");
          for (const item of uncovered) {
            const row = document.createElement("div");
            row.className = "row-item";
            row.style.borderColor = "rgba(244,63,94,0.85)";
            const top = document.createElement("div");
            top.className = "chip-row";
            top.appendChild(span("🚨 SEM REGRA SIGMA (" + item.red_open_exposures + " Red aberto)", "badge sev-critical"));
            top.appendChild(span(item.technique_id, "badge sev-info"));
            top.appendChild(span(item.framework || "MITRE ATT&CK", "badge sev-ai"));
            const t = document.createElement("strong");
            t.textContent = item.name || ("Exposição Red sem detecção Blue: " + item.technique_id);
            top.appendChild(t);
            row.appendChild(top);
            const meta = document.createElement("div");
            meta.className = "muted mono";
            meta.style.marginTop = "3px";
            meta.textContent = "Blue Live: 0 (nenhuma regra Sigma mapeada para esta técnica) · Red Abertos: " + item.red_open_exposures;
            row.appendChild(meta);
            rowsBox.appendChild(row);
          }
          for (const item of matrix) {
            const row = document.createElement("div");
            row.className = "row-item";
            if (item.purple_quadrant === "EXPOSED_AND_BLIND") {
              row.style.borderColor = "rgba(244,63,94,0.75)";
            }
            const top = document.createElement("div");
            top.className = "chip-row";
            const cls = item.status === "VALIDATED_LIVE" ? "sev-low" : item.status === "SIMULATOR_ONLY" ? "sev-medium" : "sev-critical";
            const lbl = item.status === "VALIDATED_LIVE" ? "DETECTADO LIVE" : item.status === "SIMULATOR_ONLY" ? "SÓ SIMULADOR" : "GAP / NÃO VALIDADO";
            top.appendChild(span(lbl, "badge " + cls));
            if (item.purple_quadrant === "EXPOSED_AND_BLIND") {
              top.appendChild(span("🚨 EXPOSED & BLIND (" + item.red_open_count + " Red aberto)", "badge sev-critical"));
            } else if (item.purple_quadrant === "EXPOSED_AND_DETECTED") {
              top.appendChild(span("✓ RED×BLUE COBERTO (" + item.red_exposed_count + " Red)", "badge sev-low"));
            }
            top.appendChild(span(item.rule_id + " · " + item.technique_id, "badge sev-info"));
            top.appendChild(span(item.framework + " · " + item.sensor_family, "badge sev-ai"));
            const t = document.createElement("strong");
            t.textContent = item.name;
            top.appendChild(t);
            row.appendChild(top);
            const meta = document.createElement("div");
            meta.className = "muted mono";
            meta.style.marginTop = "3px";
            meta.textContent = "Blue Live: " + item.live_detections + " · Red Abertos: " + (item.red_open_count || 0) + " · Casos resolvidos: " + item.cases_resolved + "/" + item.cases_opened + (item.avg_mttd_seconds != null ? " · MTTD " + item.avg_mttd_seconds + "s" : "");
            row.appendChild(meta);
            rowsBox.appendChild(row);
          }
        } catch (err) {
          clearNode(rowsBox);
          rowsBox.appendChild(span("Erro ao carregar Matriz Purple: " + err.message, "muted"));
        }
      }
      if (el("btn-refresh-purple")) {
        el("btn-refresh-purple").addEventListener("click", loadPurpleMatrix);
      }

      loadIdentity();
      loadHistory();
      loadEngagements();
      loadPurpleMatrix();
    })();
