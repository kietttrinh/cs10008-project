/* OGK Dashboard child requests on the real Today page (NT3): decide, and show new ones without a reload.
 * Polls the light JSON list every 3 s while the page is visible (spec T-048 D7, T-104 §3.8). All text and
 * formatting come from the server: a changed list only triggers a fetch of the rendered panel.
 * Owner: SV-UI · Task: T-104
 */
(() => {
  const POLL_MS = 3000;
  let etag = "";
  let timer = 0;
  let deciding = false;

  const panel = () => document.querySelector('#requests-panel[data-api-mode="1"]');
  const childPath = () => encodeURIComponent(panel().dataset.childId || "");

  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function say(message, level) {
    const box = panel() && panel().querySelector("[data-requests-message]");
    if (!box) return;
    box.className = `toast toast-${level}`;
    box.textContent = message;
    box.hidden = !message;
  }

  async function refreshPanel() {
    const resp = await fetch(`/children/${childPath()}/requests-panel`);
    if (resp.redirected || !resp.ok) {
      if (resp.redirected) window.location.reload(); // the session ended: the page leads to the login form
      return;
    }
    const doc = new DOMParser().parseFromString(await resp.text(), "text/html");
    const incoming = doc.getElementById("requests-panel");
    if (incoming && panel()) panel().replaceWith(incoming);
  }

  function schedule(delayMs) {
    window.clearTimeout(timer);
    if (document.visibilityState === "visible") timer = window.setTimeout(poll, delayMs);
  }

  async function poll() {
    let next = POLL_MS;
    try {
      const headers = etag ? { "If-None-Match": etag } : {};
      const resp = await fetch(`/api/v1/children/${childPath()}/requests`, { headers });
      if (resp.status === 401) {
        window.location.reload();
        return;
      }
      if (resp.status === 429) next = 1000 * Math.max(3, Number(resp.headers.get("Retry-After")) || 3);
      if (resp.status === 200 && !deciding) {
        const ids = (await resp.json()).items.map((item) => item.id).join(",");
        if (!deciding && ids !== panel().dataset.requestIds) await refreshPanel();
        etag = resp.headers.get("ETag") || "";
      }
    } catch {
      /* offline for a moment: the next round tries again */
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
    try {
      const resp = await fetch(`/api/v1/children/${childPath()}/requests/${id}/decision`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
        body: JSON.stringify({ decision }),
      });
      if (resp.status === 401) {
        window.location.reload();
        return;
      }
      if (resp.ok) {
        message = (decision === "approved" ? panel().dataset.msgApproved : panel().dataset.msgRejected) || "";
        level = "success";
      } else {
        message = errorText(resp.status, (await resp.json().catch(() => ({}))).code);
      }
      await refreshPanel();
    } catch {
      message = message || panel().dataset.errNetwork || "";
    } finally {
      deciding = false;
      if (panel()) panel().querySelectorAll("[data-decision]").forEach((el) => { el.disabled = false; });
    }
    say(message, level);
  }

  if (!panel()) return;
  document.addEventListener("click", (ev) => {
    const button = ev.target instanceof Element ? ev.target.closest("[data-decision]") : null;
    if (button && !deciding) decide(button);
  });
  document.addEventListener("visibilitychange", () => schedule(0));
  schedule(POLL_MS);
})();
