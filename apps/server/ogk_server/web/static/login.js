/* OGK Parent Login controller (vanilla ES6, self-hosted, zero CDN).
 * Submits JSON {"email", "password"} to POST /api/v1/auth/login with X-CSRF-Token.
 * Owner: SV-UI · Task: T-025, T-085 (503 server_busy, review #145)
 */
(() => {
  "use strict";

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showError(form, message) {
    const box = form.parentElement.querySelector("[data-login-error]");
    if (!box) return;
    box.textContent = message;
    box.hidden = false;
  }

  function messageForResponse(form, status, code, retryAfterSec) {
    const ds = form.dataset;
    if (code === "account_locked" || status === 423) {
      const mins = Math.max(1, Math.ceil((retryAfterSec || 60) / 60));
      return (ds.errAccountLocked || "").replace("{minutes}", String(mins));
    }
    if (code === "rate_limited" || status === 429) {
      const secs = Math.max(1, retryAfterSec || 60);
      return (ds.errRateLimited || "").replace("{seconds}", String(secs));
    }
    if (code === "csrf_failed" || status === 403) {
      return ds.errCsrfFailed || "";
    }
    if (code === "server_busy" || status === 503) {
      return ds.errServerBusy || "";
    }
    return ds.errInvalidCredentials || "";
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.querySelector('form[data-api-login="1"]');
    if (!form) return;

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const email = (form.elements.email ? form.elements.email.value : "").trim();
      const password = form.elements.password ? form.elements.password.value : "";
      const action = form.getAttribute("action") || "/api/v1/auth/login";
      try {
        const resp = await fetch(action, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken(),
          },
          body: JSON.stringify({ email, password }),
        });
        if (resp.ok) {
          window.location.assign(form.dataset.nextUrl || "/web/demo/schedule");
          return;
        }
        let code = "";
        try {
          const data = await resp.json();
          if (data && typeof data.code === "string") code = data.code;
        } catch (_err) {
          code = "";
        }
        const retryHeader = Number.parseInt(resp.headers.get("Retry-After") || "0", 10);
        const retryAfter = Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 0;
        showError(form, messageForResponse(form, resp.status, code, retryAfter));
      } catch (_err) {
        showError(form, form.dataset.errNetwork || "");
      }
    });
  });
})();
