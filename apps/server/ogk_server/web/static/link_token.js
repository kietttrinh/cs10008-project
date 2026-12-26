/* OGK shared link-token controller for /complete-signup and /reset-password (T-085 §3.15).
 * Reads #t=<token> once into closure memory, clears the URL fragment via history.replaceState,
 * compares repeated passwords client-side, and submits JSON + X-CSRF-Token.
 * Self-hosted vanilla ES6, zero CDN, zero DOM/storage token persistence.
 * Owner: SV-UI · Task: T-096
 */
(() => {
  "use strict";

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function extractAndClearFragmentToken() {
    const rawHash = window.location.hash || "";
    const params = new URLSearchParams(rawHash.startsWith("#") ? rawHash.slice(1) : rawHash);
    const token = (params.get("t") || "").trim();
    if (rawHash && window.history && typeof window.history.replaceState === "function") {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
    return token;
  }

  function showError(box, text) {
    if (!box) return;
    box.textContent = text;
    box.hidden = false;
  }

  function mapError(form, status, code, retryAfter) {
    const ds = form.dataset;
    if (code === "signup_link_invalid" || code === "reset_link_invalid" || status === 400) {
      return ds.errLinkInvalid || "";
    }
    if (code === "password_length") return ds.errPwLength || "";
    if (code === "password_same") return ds.errPwSame || "";
    if (code === "name_invalid") return ds.errNameInvalid || "";
    if (code === "name_reserved") return ds.errNameReserved || "";
    if (code === "csrf_failed" || status === 403) return ds.errExpired || "";
    if (code === "rate_limited" || status === 429) {
      const secs = Math.max(1, retryAfter || 60);
      return (ds.errRateLimited || "").replace("{seconds}", String(secs));
    }
    if (code === "server_busy" || status === 503) return ds.errServerBusy || "";
    return ds.errPwLength || ds.errLinkInvalid || "";
  }

  document.addEventListener("DOMContentLoaded", () => {
    const form = document.querySelector("form[data-link-form]");
    if (!form) return;

    const kind = form.dataset.linkForm;
    const errBox = form.parentElement.querySelector("[data-link-error]");
    const doneBox = form.parentElement.querySelector("[data-link-done]");
    const submitBtn = form.querySelector("[data-link-submit]");
    const token = extractAndClearFragmentToken();

    if (!token) {
      showError(errBox, form.dataset.errNoToken || "");
      if (submitBtn) submitBtn.disabled = true;
      return;
    }

    document.addEventListener("ogk:lang-changed", (ev) => {
      ev.preventDefault();
      const next = new URL(window.location.href);
      next.searchParams.delete("lang");
      window.history.replaceState(null, "", `${next.pathname}${next.search}#t=${encodeURIComponent(token)}`);
      window.location.reload(); // the new page reads the token and clears the fragment again
    });

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (errBox) errBox.hidden = true;
      const pwInput = kind === "signup" ? form.elements.password : form.elements.new_password;
      const repeatInput = form.elements.password_repeat;
      const pw = pwInput ? pwInput.value : "";
      const repeat = repeatInput ? repeatInput.value : "";
      if (pw !== repeat) {
        showError(errBox, form.dataset.errMismatch || "");
        if (repeatInput) repeatInput.focus();
        return;
      }

      const payload =
        kind === "signup"
          ? { token, password: pw, account_name: (form.elements.account_name ? form.elements.account_name.value : "").trim() }
          : { token, new_password: pw };

      try {
        const resp = await fetch(form.getAttribute("action") || "", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken(),
          },
          body: JSON.stringify(payload),
        });
        if (resp.ok) {
          if (kind === "signup") {
            window.location.assign(form.dataset.nextUrl || "/");
            return;
          }
          form.hidden = true;
          if (doneBox) doneBox.hidden = false;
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
        showError(errBox, mapError(form, resp.status, code, retryAfter));
      } catch (_err) {
        showError(errBox, form.dataset.errNetwork || "");
      }
    });
  });
})();
