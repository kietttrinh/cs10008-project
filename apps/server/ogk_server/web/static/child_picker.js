/* OGK Dashboard child picker: keeps the "requests waiting" badges fresh while a page stays open (NT3).
 * Asks for the rendered picker every 30 s while the page is visible, and at once after requests_panel.js
 * reports a change. All text comes from the server. Self-hosted, zero CDN. Owner: SV-UI · Task: T-127
 */
(() => {
  "use strict";

  const REFRESH_MS = 30000;
  const TIMEOUT_MS = 5000;
  let timer = 0;
  let loading = false;
  let again = false; // a change was reported while a refresh was under way
  let stopped = false; // the session ended or the child is gone: no more polls from this page
  let last = Date.now();
  let retryAt = 0; // the last answer was a 429: when to ask again

  const picker = () => document.querySelector("[data-child-picker][data-picker-url]");

  function schedule() {
    window.clearTimeout(timer);
    if (stopped || document.visibilityState !== "visible" || loading || !picker()) return;
    const due = retryAt || last + REFRESH_MS;
    timer = window.setTimeout(refresh, Math.max(0, due - Date.now()));
  }

  function swap(html) {
    const incoming = new DOMParser().parseFromString(html, "text/html").querySelector("[data-child-picker]");
    const current = picker();
    // An open menu stays as it is: links must not move under a finger. The next round updates it.
    if (!incoming || !current || current.querySelector("details[open]")) return;
    const hadFocus = current.contains(document.activeElement);
    current.replaceWith(incoming);
    if (hadFocus) incoming.querySelector("summary").focus();
  }

  async function refresh() {
    if (stopped || !picker()) return;
    if (loading) {
      again = true;
      return;
    }
    loading = true;
    retryAt = 0;
    window.clearTimeout(timer);
    try {
      const resp = await fetch(picker().dataset.pickerUrl, {
        redirect: "manual",
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
      if (resp.status === 429) retryAt = Date.now() + 1000 * (Number(resp.headers.get("Retry-After")) || 30);
      // A redirect means the session ended. Following it would load /login each round, and every load replaces
      // the pre-session nonce: a login form open in another window would be refused.
      if (resp.type === "opaqueredirect" || resp.status === 404) stopped = true;
      if (resp.ok) swap(await resp.text());
    } catch {
      /* offline for a moment: the next round tries again */
    } finally {
      loading = false;
      last = Date.now();
    }
    if (again) {
      again = false;
      refresh();
      return;
    }
    schedule();
  }

  if (!picker()) return;
  document.addEventListener("ogk:requests-changed", refresh);
  document.addEventListener("visibilitychange", schedule);
  schedule();
})();
