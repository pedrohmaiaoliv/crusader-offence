(() => {
  const KEY = "crusader_theme";

  function applyTheme(mode) {
    const clean = mode === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", clean);
    try {
      localStorage.setItem(KEY, clean);
    } catch {}
    const btn = document.getElementById("btn-theme-toggle");
    if (btn) btn.textContent = clean === "light" ? "🌙 Escuro" : "☀️ Claro";
  }

  let initial = null;
  try {
    initial = localStorage.getItem(KEY);
  } catch {}
  if (!initial && window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
    initial = "light";
  }
  applyTheme(initial || "dark");

  document.addEventListener("DOMContentLoaded", () => {
    const current = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(current);
    const btn = document.getElementById("btn-theme-toggle");
    if (btn) {
      btn.addEventListener("click", () => {
        const now = document.documentElement.getAttribute("data-theme") || "dark";
        applyTheme(now === "dark" ? "light" : "dark");
      });
    }
  });
})();
