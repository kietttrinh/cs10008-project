/* OGK Parent Dashboard — 3-way Light / Dark / System theme controller (zero flash, zero CDN).
 * Runs synchronously in <head> to set data-theme before first paint, then binds [data-theme-menu].
 * Owner: SV-UI · Task: T-073
 */
(() => {
  "use strict";

  const STORAGE_KEY = "ogk_theme";
  const MODES = new Set(["light", "dark", "system"]);
  const media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;

  function readMode() {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      return saved && MODES.has(saved) ? saved : "system";
    } catch (_err) {
      return "system";
    }
  }

  function saveMode(mode) {
    try {
      window.localStorage.setItem(STORAGE_KEY, mode);
    } catch (_err) {
      /* ignore private-mode storage errors */
    }
  }

  function resolveDark(mode) {
    if (mode === "dark") return true;
    if (mode === "light") return false;
    return Boolean(media && media.matches);
  }

  function applyTheme(mode, notify) {
    const dark = resolveDark(mode);
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    document.documentElement.setAttribute("data-theme-mode", mode);
    syncMenu(mode);
    if (notify) {
      window.dispatchEvent(new CustomEvent("ogk:theme-changed", { detail: { mode, dark } }));
    }
  }

  function syncMenu(mode) {
    const menu = document.querySelector("[data-theme-menu]");
    if (!menu) return;
    menu.querySelectorAll("[data-theme-icon]").forEach((el) => {
      const show = el.getAttribute("data-theme-icon") === mode;
      if (show) el.removeAttribute("hidden");
      else el.setAttribute("hidden", "");
    });
    menu.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      const active = btn.getAttribute("data-theme-choice") === mode;
      btn.setAttribute("aria-checked", active ? "true" : "false");
    });
  }

  // Apply immediately before first paint to prevent light/dark flicker.
  const initialMode = readMode();
  applyTheme(initialMode, false);

  if (media && typeof media.addEventListener === "function") {
    media.addEventListener("change", () => {
      if (readMode() === "system") applyTheme("system", true);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    const menu = document.querySelector("[data-theme-menu]");
    if (!menu) return;
    syncMenu(readMode());
    menu.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.getAttribute("data-theme-choice");
        if (!mode || !MODES.has(mode)) return;
        saveMode(mode);
        applyTheme(mode, true);
        if (menu instanceof HTMLDetailsElement) menu.open = false;
      });
    });
    document.addEventListener("click", (ev) => {
      if (menu instanceof HTMLDetailsElement && menu.open && ev.target instanceof Node && !menu.contains(ev.target)) {
        menu.open = false;
      }
    });
  });
})();
