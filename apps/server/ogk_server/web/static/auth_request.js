/* OGK anonymous email-request form controller (/register and /forgot-password).
 * Self-hosted vanilla ES6, zero CDN. Submits JSON with X-CSRF-Token and shows neutral 202 notice.
 * Owner: SV-UI · Task: T-096, T-123
 */
(() => {
  "use strict";

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function showBox(box, text) {
    if (!box) return;
    if (typeof text === "string") box.textContent = text;
    box.hidden = false;
  }

  function errorMessage(form, status, code, retryAfter) {
    const ds = form.dataset;
    if (code === "rate_limited" || status === 429) {
      const secs = Math.max(1, retryAfter || 60);
      return (ds.errRateLimited || "").replace("{seconds}", String(secs));
    }
    if (code === "csrf_failed" || status === 403) {
      return ds.errExpired || "";
    }
    if (code === "server_busy" || status === 503) {
      return ds.errServerBusy || "";
    }
    return ds.errEmailInvalid || "";
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.querySelector("form[data-auth-request]");
    if (!form) return;

    const errBox = form.parentElement.querySelector("[data-auth-error]");
    const sentBox = form.parentElement.querySelector("[data-auth-sent]");

    const consent = form.elements.consent;
    const consentSubmit = form.querySelector("[data-consent-submit]");
    if (consent && consentSubmit) {
      const syncSubmit = () => {
        consentSubmit.disabled = !consent.checked;
      };
      consent.addEventListener("change", syncSubmit);
      window.addEventListener("pageshow", syncSubmit); // the browser may restore the tick on Back or reload
      syncSubmit();
    }

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (errBox) errBox.hidden = true;
      if (consent && !consent.checked) {
        showBox(errBox, form.dataset.errConsentRequired || "");
        consent.focus();
        return;
      }
      const email = (form.elements.email ? form.elements.email.value : "").trim();
      const homepage = form.elements.homepage ? form.elements.homepage.value : "";
      const payload = { email, homepage };
      if (consent) payload.consent_accepted = true; // /register only: the box is ticked, checked above
      if (form.dataset.authRequest === "signup" && form.dataset.locale) {
        payload.locale = form.dataset.locale;
      }

      try {
        const resp = await fetch(form.getAttribute("action") || "", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken(),
          },
          body: JSON.stringify(payload),
        });
        if (resp.status === 202 || resp.ok) {
          form.hidden = true;
          showBox(sentBox);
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
        showBox(errBox, errorMessage(form, resp.status, code, retryAfter));
      } catch (_err) {
        showBox(errBox, form.dataset.errNetwork || "");
      }
    });
  });
})();
