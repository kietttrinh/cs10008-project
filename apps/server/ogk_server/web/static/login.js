/* OGK Parent Login controller (vanilla ES6, self-hosted, zero CDN).
 * Step 1: POST /api/v1/auth/login {"email", "password"} -> 200 {} or 200 {"mfa_required": true}.
 * Step 2: POST /api/v1/auth/login/code {"code"} -> 200 {} + session cookie.
 * Owner: SV-UI · Task: T-025, T-085, T-099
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

  function clearError(form) {
    const box = form.parentElement.querySelector("[data-login-error]");
    if (box) box.hidden = true;
  }

  function messageForResponse(form, step, status, code, retryAfterSec) {
    const ds = form.dataset;
    if (code === "mfa_session_expired") return ds.errMfaSessionExpired || "";
    if (code === "mfa_code_invalid") return ds.errMfaCodeInvalid || "";
    if (code === "account_locked" || status === 423) {
      const mins = Math.max(1, Math.ceil((retryAfterSec || 60) / 60));
      return (ds.errAccountLocked || "").replace("{minutes}", String(mins));
    }
    if (code === "rate_limited" || status === 429) {
      const secs = Math.max(1, retryAfterSec || 60);
      return (ds.errRateLimited || "").replace("{seconds}", String(secs));
    }
    if (code === "csrf_failed" || status === 403) return ds.errCsrfFailed || "";
    if (code === "server_busy" || status === 503) return ds.errServerBusy || "";
    if (step === "code" && status === 422) return ds.errMfaCodeInvalid || "";
    return ds.errInvalidCredentials || "";
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.querySelector('form[data-api-login="1"]');
    if (!form) return;

    const step = form.dataset.loginStep === "code" ? "code" : "password";

    if (step === "password" && window.location.hash === "#mfa_expired") {
      showError(form, form.dataset.errMfaSessionExpired || "");
      if (window.history && typeof window.history.replaceState === "function") {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      }
    }

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      clearError(form);
      const submitBtn = form.querySelector('button[type="submit"]');
      if (submitBtn) submitBtn.disabled = true;
      const action = form.getAttribute("action") || (step === "code" ? "/api/v1/auth/login/code" : "/api/v1/auth/login");
      const payload =
        step === "code"
          ? { code: (form.elements.code ? form.elements.code.value : "").trim() }
          : {
              email: (form.elements.email ? form.elements.email.value : "").trim(),
              password: form.elements.password ? form.elements.password.value : "",
            };

      try {
        const resp = await fetch(action, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken(),
          },
          body: JSON.stringify(payload),
        });
        let data = null;
        try {
          data = await resp.json();
        } catch (_err) {
          data = null;
        }
        if (resp.ok) {
          if (step === "password" && data && data.mfa_required) {
            const next = new URL(window.location.href);
            next.searchParams.delete("restart");
            window.location.assign(next.pathname + next.search);
            return;
          }
          window.location.assign(form.dataset.nextUrl || "/");
          return;
        }
        const code = data && typeof data.code === "string" ? data.code : "";
        if (step === "code" && code === "mfa_session_expired") {
          const next = new URL(window.location.href);
          next.searchParams.set("restart", "1");
          window.location.assign(`${next.pathname}${next.search}#mfa_expired`);
          return;
        }
        const retryHeader = Number.parseInt(resp.headers.get("Retry-After") || "0", 10);
        const retryAfter = Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 0;
        showError(form, messageForResponse(form, step, resp.status, code, retryAfter));
        if (step === "code" && (code === "mfa_code_invalid" || resp.status === 422) && form.elements.code) {
          form.elements.code.value = "";
          form.elements.code.focus();
        }
      } catch (_err) {
        showError(form, form.dataset.errNetwork || "");
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
  });
})();
