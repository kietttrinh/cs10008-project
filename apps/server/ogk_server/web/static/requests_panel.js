/* OGK Dashboard child requests on the real Today page (NT3): decide, and show new ones without a reload.
 * Polls the light JSON list every 3 s while the page is visible (spec T-048 D7, T-104 §3.8). All text and
 * formatting come from the server: a changed list only triggers a fetch of the rendered panel.
 * Owner: SV-UI · Task: T-104, T-127
 */
(() => {
  const POLL_MS = 3000;
  const TIMEOUT_MS = 5000; // a stalled read (Wi-Fi to 4G) must not stop the loop
  const WRITE_TIMEOUT_MS = 10000;
  let etag = "";
  let etagIds = ""; // the request ids that `etag` describes
  let notBefore = 0; // Retry-After of the last 429
  let timer = 0;
  let deciding = false;
  let polling = false;

  const panel = () => document.querySelector('#requests-panel[data-api-mode="1"]');
  const childPath = () => encodeURIComponent(panel().dataset.childId || "");

  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function say(message, level) {
    const box = document.querySelector("[data-requests-message]");
    if (!box) return;
    box.className = `toast toast-${level}`;
    box.textContent = message;
    box.hidden = !message;
  }

  async function refreshPanel() {
    const resp = await fetch(`/children/${childPath()}/requests-panel`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (resp.redirected || !resp.ok) {
      if (resp.redirected) window.location.reload(); // the session ended: the page leads to the login form
      return;
    }
    const doc = new DOMParser().parseFromString(await resp.text(), "text/html");
    const incoming = doc.getElementById("requests-panel");
    if (!incoming || !panel()) return;
    const hadFocus = panel().contains(document.activeElement);
    panel().replaceWith(incoming);
    document.dispatchEvent(new CustomEvent("ogk:requests-changed")); // child_picker.js updates its badges
    if (hadFocus) incoming.querySelector("h2").focus();
  }

  function showPending() {
    const jump = document.querySelector("[data-requests-jump]");
    const text = (panel() && panel().dataset.pendingText) || "";
    if (!jump || jump.textContent.trim() === text) return;
    jump.textContent = text;
    jump.hidden = !text;
  }

  function schedule(delayMs) {
    window.clearTimeout(timer);
    // One loop only: a round in flight schedules the next one itself.
    if (document.visibilityState === "visible" && !polling) timer = window.setTimeout(poll, delayMs);
  }

  async function poll() {
    let next = POLL_MS;
    polling = true;
    try {
      // A 304 may only answer for the list on screen: after a failed panel load, or a day swap that brought
      // an older panel, the ids differ and the full list is asked for again.
      const known = etag && etagIds === panel().dataset.requestIds;
      const headers = known ? { "If-None-Match": etag } : {};
      const resp = await fetch(`/api/v1/children/${childPath()}/requests`, { headers, signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (resp.status === 401) {
        window.location.reload();
        return;
      }
      if (resp.status === 429) next = 1000 * Math.max(3, Number(resp.headers.get("Retry-After")) || 3);
      notBefore = resp.status === 429 ? Date.now() + next : 0;
      if (resp.status === 200 && !deciding) {
        const ids = (await resp.json()).items.map((item) => item.id).join(",");
        if (!deciding && ids !== panel().dataset.requestIds) await refreshPanel();
        etag = resp.headers.get("ETag") || "";
        etagIds = ids;
      }
    } catch {
      /* offline for a moment: the next round tries again */
    } finally {
      polling = false;
      showPending();
    }
    schedule(next);
  }

  function errorText(status, code) {
    const ds = panel().dataset;
    const byCode = { request_closed: ds.errClosed, device_unavailable: ds.errDevice, rule_limit_reached: ds.errLimit };
    return byCode[code] || (status === 403 ? ds.errCsrf : ds.errNetwork) || "";
  }

  async function decide(button) {
    const decision = button.dataset.decision;
    const id = encodeURIComponent(button.dataset.requestId || "");
    deciding = true;
    panel().querySelectorAll("[data-decision]").forEach((el) => { el.disabled = true; });
    let message = "";
    let level = "error";
    const hadFocus = document.activeElement === button || document.activeElement === document.body;
    try {
      const resp = await fetch(`/api/v1/children/${childPath()}/requests/${id}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
        body: JSON.stringify({ decision }),
        signal: AbortSignal.timeout(WRITE_TIMEOUT_MS),
      });
      if (resp.status === 401) {
        window.location.reload();
        return;
      }
      if (resp.ok) {
        message = (decision === "approved" ? panel().dataset.msgApproved : panel().dataset.msgRejected) || "";
        level = decision === "approved" ? "success" : "error";
      } else {
        message = errorText(resp.status, (await resp.json().catch(() => ({}))).code);
      }
      await refreshPanel();
      showPending();
    } catch {
      message = message || panel().dataset.errNetwork || "";
    } finally {
      deciding = false;
      if (panel()) panel().querySelectorAll("[data-decision]").forEach((el) => { el.disabled = false; });
    }
    say(message, level);
    if (hadFocus && panel()) panel().querySelector("h2").focus();
  }

  if (!panel()) return;
  document.addEventListener("click", (ev) => {
    const button = ev.target instanceof Element ? ev.target.closest("[data-decision]") : null;
    if (button && !deciding) decide(button);
  });
  document.addEventListener("visibilitychange", () => schedule(Math.max(0, notBefore - Date.now())));
  schedule(POLL_MS);
})();
