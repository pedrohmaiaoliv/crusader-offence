(() => {
  const STEPS = [
    {
      selector: "[data-pane='engagements']",
      navClick: "[data-pane='engagements']",
      title: "1. Escopos Autorizados (RoE) & Kill Switch Atômico",
      speech:
        "Começamos pela governança ofensiva. Aqui você cadastra engagements com escopo estrito de domínios e faixas IPv4 e IPv6, janela de horários e Kill Switch de emergência em banco D1 atômico protegido por segundo fator TOTP.",
    },
    {
      selector: "[data-pane='recon']",
      navClick: "[data-pane='recon']",
      title: "2. Reconhecimento Externo & Posse DNS TXT",
      speech:
        "Na fase um, o Reconhecimento Externo mapeia subdomínios, registros DNS, SPF, DMARC e superfície de ataque pública, com verificação opcional de posse de domínio via registro DNS TXT.",
    },
    {
      selector: "[data-pane='internal']",
      navClick: "[data-pane='internal']",
      title: "3. Rede Interna /24 & Sensor Red Probe (HMAC v2)",
      speech:
        "Na fase dois, você pode importar resultados do Nmap e Nuclei ou conectar o sensor Red Probe assinado com HMAC versão dois para escanear redes internas autorizadas direto da nuvem.",
    },
    {
      selector: "[data-pane='web']",
      navClick: "[data-pane='web']",
      title: "4. Web DAST, Reflexão de CORS & Auditoria JWT",
      speech:
        "Na fase três, o scanner DAST verifica cabeçalhos de segurança, cookies, proteção anti-SSRF e reflexão crítica de CORS com credenciais, junto ao auditor completo de tokens JWT.",
    },
    {
      selector: "[data-pane='sast']",
      navClick: "[data-pane='sast']",
      title: "5. SAST & SCA Multi-Ecossistema (OSV + KEV + EPSS)",
      speech:
        "Na fase quatro, o SAST analisa código-fonte e segredos expostos, enquanto o SCA audita dependências de package ponto json, package lock, requirements de Python e go ponto mod, cruzando OSV, CISA KEV e EPSS.",
    },
    {
      selector: "[data-pane='aiaudit']",
      navClick: "[data-pane='aiaudit']",
      title: "6. Segurança de IA, MCP Poisoning & Guardrail Eval",
      speech:
        "Na fase cinco, você audita manifestos de agentes e servidores MCP contra excesso de agência, credenciais hardcoded e envenenamento oculto em descrições de ferramentas, além de rodar a bateria de quatro testes controlados de guardrails de IA.",
    },
    {
      selector: "[data-pane='purple']",
      navClick: "[data-pane='purple']",
      title: "7. Matriz Purple Team & Fechamento Bidirecional com o SOC",
      speech:
        "Por fim, a Matriz Purple Team cruza seus achados ofensivos com as detecções reais do Crusader SOC via ponte assinada. Ao marcar um reteste como mitigado com segundo fator, o risco é fechado automaticamente no GRC do SOC!",
    },
  ];

  let idx = 0;
  let active = false;
  let audioEnabled = true;
  let autoAdvance = true;
  let highlightedEl = null;
  let backdropEl = null;
  let cardEl = null;

  function pickBestPtBrVoice() {
    if (!("speechSynthesis" in window)) return null;
    const voices = window.speechSynthesis.getVoices() || [];
    const pt = voices.filter((v) => /^pt[-_]?br/i.test(v.lang || ""));
    if (!pt.length) return voices.find((v) => /^pt/i.test(v.lang || "")) || null;
    return (
      pt.find((v) => /antonio.*online|antonio.*natural/i.test(v.name)) ||
      pt.find((v) => /francisca.*online|francisca.*natural/i.test(v.name)) ||
      pt.find((v) => /natural|online|neural|google/i.test(v.name)) ||
      pt.find((v) => !/maria\s+desktop/i.test(v.name)) ||
      pt[0]
    );
  }

  function stopSpeech() {
    if ("speechSynthesis" in window) {
      try {
        window.speechSynthesis.cancel();
      } catch {}
    }
  }

  function speakText(text, onDone) {
    stopSpeech();
    if (!audioEnabled || !("speechSynthesis" in window)) return;
    const u = new SpeechSynthesisUtterance(text);
    u.lang = "pt-BR";
    u.rate = 1.04;
    u.pitch = 1.0;
    const v = pickBestPtBrVoice();
    if (v) u.voice = v;
    u.onend = () => {
      if (active && autoAdvance && typeof onDone === "function") onDone();
    };
    window.speechSynthesis.speak(u);
  }

  function clearHighlight() {
    if (highlightedEl) {
      highlightedEl.classList.remove("crusader-tour-highlight");
      highlightedEl = null;
    }
  }

  function ensureOverlay() {
    if (!backdropEl) {
      backdropEl = document.createElement("div");
      backdropEl.className = "crusader-tour-backdrop";
      backdropEl.addEventListener("click", closeTour);
      document.body.appendChild(backdropEl);
    }
    if (!cardEl) {
      cardEl = document.createElement("aside");
      cardEl.className = "crusader-tour-card";
      cardEl.setAttribute("role", "dialog");
      cardEl.setAttribute("aria-label", "Tour Guiado Crusader Offence");
      cardEl.innerHTML = `
        <div class="tour-head">
          <span class="tour-badge">🎧 TOUR GUIADO · CRUSADER OFFENCE</span>
          <span class="tour-counter" id="tour-counter">1 / ${STEPS.length}</span>
        </div>
        <h3 class="tour-title" id="tour-title"></h3>
        <p class="tour-text" id="tour-text"></p>
        <div class="tour-actions">
          <button type="button" class="ghost" id="tour-mute" title="Ativar ou silenciar narração">🔊 Voz ON</button>
          <div class="tour-nav">
            <button type="button" class="ghost" id="tour-prev">← Anterior</button>
            <button type="button" class="primary" id="tour-next">Próximo →</button>
            <button type="button" class="ghost" id="tour-close" aria-label="Fechar tour">✕</button>
          </div>
        </div>
      `;
      document.body.appendChild(cardEl);
      cardEl.querySelector("#tour-prev").addEventListener("click", () => goStep(idx - 1));
      cardEl.querySelector("#tour-next").addEventListener("click", () => {
        if (idx >= STEPS.length - 1) closeTour();
        else goStep(idx + 1);
      });
      cardEl.querySelector("#tour-close").addEventListener("click", closeTour);
      cardEl.querySelector("#tour-mute").addEventListener("click", () => {
        audioEnabled = !audioEnabled;
        cardEl.querySelector("#tour-mute").textContent = audioEnabled ? "🔊 Voz ON" : "🔇 Mudo";
        if (!audioEnabled) stopSpeech();
        else speakText(STEPS[idx].speech);
      });
    }
  }

  function goStep(nextIdx) {
    if (nextIdx < 0 || nextIdx >= STEPS.length) return;
    idx = nextIdx;
    const step = STEPS[idx];
    clearHighlight();

    if (step.navClick) {
      const navBtn = document.querySelector(step.navClick);
      if (navBtn && typeof navBtn.click === "function") navBtn.click();
    }

    setTimeout(() => {
      const target = document.querySelector(step.selector);
      if (target) {
        highlightedEl = target;
        target.classList.add("crusader-tour-highlight");
        try {
          target.scrollIntoView({ behavior: "smooth", block: "center" });
        } catch {}
      }
      cardEl.querySelector("#tour-counter").textContent = `${idx + 1} / ${STEPS.length}`;
      cardEl.querySelector("#tour-title").textContent = step.title;
      cardEl.querySelector("#tour-text").textContent = step.speech;
      cardEl.querySelector("#tour-prev").disabled = idx === 0;
      cardEl.querySelector("#tour-next").textContent = idx === STEPS.length - 1 ? "Concluir ✓" : "Próximo →";

      speakText(step.speech, () => {
        if (idx < STEPS.length - 1) {
          setTimeout(() => {
            if (active) goStep(idx + 1);
          }, 900);
        }
      });
    }, 120);
  }

  function openTour() {
    ensureOverlay();
    active = true;
    backdropEl.classList.add("is-open");
    cardEl.classList.add("is-open");
    goStep(0);
  }

  function closeTour() {
    active = false;
    stopSpeech();
    clearHighlight();
    if (backdropEl) backdropEl.classList.remove("is-open");
    if (cardEl) cardEl.classList.remove("is-open");
  }

  document.addEventListener("keydown", (e) => {
    if (!active) return;
    if (e.key === "Escape") closeTour();
    else if (e.key === "ArrowRight") goStep(idx + 1);
    else if (e.key === "ArrowLeft") goStep(idx - 1);
  });

  if ("speechSynthesis" in window) {
    window.speechSynthesis.getVoices();
    window.speechSynthesis.onvoiceschanged = () => window.speechSynthesis.getVoices();
  }

  document.addEventListener("DOMContentLoaded", () => {
    const btn = document.getElementById("btn-guided-tour");
    if (btn) btn.addEventListener("click", openTour);
  });
})();
