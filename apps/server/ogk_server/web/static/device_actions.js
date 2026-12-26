/* OGK Dashboard "Lock now" / "Unlock" / "+15 minutes" of one PC (F4.2, spec T-104 §3.9).
 * Says "received" only after the PC's signed-command acknowledgement, never on the 202 alone.
 * Owner: SV-UI · Task: T-104
 */
(() => {
  const POLL_MS = 2000;
  const MAX_POLLS = 5;
  const wait = (ms) => new Promise((resolve) => { window.setTimeout(resolve, ms); });

  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  async function outcome(url, sent, ds) {
    for (let i = 0; i < MAX_POLLS; i += 1) {
      await wait(POLL_MS);
      const resp = await fetch(`${url}/${encodeURIComponent(sent.cmd_id)}`);
      if (!resp.ok) break;
      const state = await resp.json();
      if (state.status === "acked") return state.result === "done" ? ds.msgDone : ds.msgRejected;
    }
    return sent.pushed ? ds.msgNoAnswer : ds.msgOffline;
  }

  async function send(row, button) {
    const ds = row.dataset;
    const url = `/api/v1/devices/${encodeURIComponent(ds.deviceId)}/commands`;
    const body = { child_id: ds.childId, kind: button.dataset.command };
    if (button.dataset.minutes) body.minutes = Number(button.dataset.minutes);
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body),
    });
    if (resp.status === 401) {
      window.location.reload();
      return "";
    }
    if (resp.status === 429) return (ds.errTooMany || "").replace("{seconds}", resp.headers.get("Retry-After") || "30");
    if (resp.status === 403) return ds.errCsrf;
    if (resp.status === 404) return ds.errDevice;
    if (!resp.ok) return ds.errNetwork;
    return outcome(url, await resp.json(), ds);
  }

  document.addEventListener("click", async (ev) => {
    const button = ev.target instanceof Element ? ev.target.closest("[data-command]") : null;
    const row = button ? button.closest("[data-device-actions]") : null;
    if (!row || !window.confirm(button.dataset.confirm || "")) return;
    const status = row.querySelector("[data-command-status]");
    const buttons = row.querySelectorAll("[data-command]");
    buttons.forEach((el) => { el.disabled = true; });
    status.textContent = row.dataset.msgSending || "";
    try {
      status.textContent = (await send(row, button)) || "";
    } catch {
      status.textContent = row.dataset.errNetwork || "";
    } finally {
      buttons.forEach((el) => { el.disabled = false; });
    }
  });
})();
