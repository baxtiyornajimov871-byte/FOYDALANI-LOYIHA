(() => {
  "use strict";
  const KEY_THEME = "integrix-dd-theme";
  const KEY_ACCENT = "integrix-dd-accent";
  const applyTheme = (mode) => {
    const resolved = mode === "system"
      ? (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
      : mode;
    document.body.dataset.theme = resolved;
    const picker = document.getElementById("themeMode");
    if (picker) picker.value = mode;
    try { localStorage.setItem(KEY_THEME, mode); } catch (_) {}
  };
  const applyAccent = (color) => {
    if (!/^#[0-9a-f]{6}$/i.test(color)) return;
    document.documentElement.style.setProperty("--blue", color);
    document.documentElement.style.setProperty("--accent", color);
    document.querySelectorAll(".accent-swatch").forEach((button) => {
      const active = button.dataset.accent.toLowerCase() === color.toLowerCase();
      button.classList.toggle("active", active);
      button.setAttribute("aria-pressed", active ? "true" : "false");
    });
    const custom = document.getElementById("customAccent");
    if (custom) custom.value = color;
    try { localStorage.setItem(KEY_ACCENT, color); } catch (_) {}
  };
  document.addEventListener("DOMContentLoaded", () => {
    const theme = document.getElementById("themeMode");
    const custom = document.getElementById("customAccent");
    let savedTheme = "dark", savedAccent = "#6D9CFF";
    try {
      savedTheme = localStorage.getItem(KEY_THEME) || "dark";
      savedAccent = localStorage.getItem(KEY_ACCENT) || "#6D9CFF";
    } catch (_) {}
    if (theme) {
      applyTheme(savedTheme);
      theme.addEventListener("change", () => applyTheme(theme.value));
    }
    applyAccent(savedAccent);
    document.querySelectorAll(".accent-swatch").forEach((button) => {
      button.addEventListener("click", () => applyAccent(button.dataset.accent));
    });
    if (custom) custom.addEventListener("input", () => applyAccent(custom.value));
    if (window.matchMedia) {
      const media = window.matchMedia("(prefers-color-scheme: light)");
      media.addEventListener?.("change", () => {
        if (theme && theme.value === "system") applyTheme("system");
      });
    }
  });
})();