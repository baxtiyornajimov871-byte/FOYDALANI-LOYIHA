(() => {
  "use strict";
  const nav = Array.from(document.querySelectorAll("[data-screen]"));
  const screens = Array.from(document.querySelectorAll(".screen"));
  const crumb = document.getElementById("breadcrumb");
  const toast = document.getElementById("toast");
  let toastTimer = null;

  function showToast(message) {
    if (!toast) return;
    toast.textContent = message;
    toast.classList.add("show");
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => toast.classList.remove("show"), 3200);
  }

  function showScreen(key, updateHash = true) {
    const target = screens.find((item) => item.id === "screen-" + key);
    if (!target) return;
    screens.forEach((item) => {
      const active = item === target;
      item.classList.toggle("active", active);
      item.setAttribute("aria-hidden", String(!active));
    });
    nav.forEach((button) => {
      const active = button.dataset.screen === key;
      if (active) button.setAttribute("aria-current", "page");
      else button.setAttribute("aria-current", "false");
    });
    if (crumb) crumb.textContent = target.dataset.title || "INTEGRIX";
    if (updateHash && history.replaceState) history.replaceState(null, "", "#" + key);
    document.getElementById("mainContent")?.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  nav.forEach((button) => button.addEventListener("click", () => showScreen(button.dataset.screen)));
  document.addEventListener("click", (event) => {
    const action = event.target.closest("[data-preview-action]");
    if (action) {
      showToast("“" + action.dataset.previewAction + "” amali haqiqiy fayllar bilan faqat Windows ilovasida bajariladi.");
      return;
    }
    const info = event.target.closest("[data-info]");
    if (info) showToast(info.dataset.info);
  });

  const requested = (window.location.hash || "").slice(1);
  if (requested && screens.some((item) => item.id === "screen-" + requested)) showScreen(requested, false);
})();