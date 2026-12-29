/* OGK Dashboard "Lock now" / "Unlock" / "+15 minutes" of one PC (F4.2, spec T-104 §3.9).
 * Says "received" only after the PC's signed-command acknowledgement, never on the 202 alone.
 * Owner: SV-UI · Task: T-104, T-127
 */
(() => {
  const POLL_MS = 2000;
  const MAX_POLLS = 5;
  const TIMEOUT_MS = 5000;
  const WRITE_TIMEOUT_MS = 10000;
  const wait = (ms) => new Promise((resolve) => { window.setTimeout(resolve, ms); });

  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  async function outcome(url, sent, ds) {
    for (let i = 0; i < MAX_POLLS; i += 1) {
      await wait(POLL_MS);
      try {
        const resp = await fetch(`${url}/${encodeURIComponent(sent.cmd_id)}`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
        if (resp.status === 401) {
          window.location.reload();
          return "";
        }
        if (!resp.ok) continue; // 429 or a server error: the next round asks again
        const state = await resp.json();
        if (state.status === "acked") return state.result === "done" ? ds.msgDone : ds.msgRejected;
      } catch {
        /* The command was accepted: "not sent" would invite a second +15 minutes. Ask again. */
      }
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
      signal: AbortSignal.timeout(WRITE_TIMEOUT_MS),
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
    if (!row || !(await window.ogkConfirm(button.dataset.confirm || "", button.textContent.trim()))) return;
    const status = row.querySelector("[data-command-status]");
    const buttons = row.querySelectorAll("[data-command]");
    buttons.forEach((el) => { el.disabled = true; });
    status.textContent = row.dataset.msgSending || "";
    try {
      status.textContent = (await send(row, button)) || "";
    } catch (err) {
      // After a timeout nobody knows whether the server took the command, so do not say "try again".
      const unknown = err instanceof DOMException && err.name === "TimeoutError";
      status.textContent = (unknown ? row.dataset.msgUnknown : row.dataset.errNetwork) || "";
    } finally {
      buttons.forEach((el) => { el.disabled = false; });
      if (document.activeElement === document.body) button.focus(); // disabling it dropped the focus
    }
  });
})();
