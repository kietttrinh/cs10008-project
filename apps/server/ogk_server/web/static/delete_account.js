/* "Delete account" dialog of /security: asks for the password (and a code), then POST /auth/delete-account.
 * Self-hosted vanilla ES6, zero CDN. Owner: SV-UI · Task: T-126
 */
(() => {
  "use strict";

  const root = document.querySelector("[data-delete-root]");
  if (!root) return;
  const dialog = root.querySelector("[data-del-dialog]");
  const form = root.querySelector("[data-del-form]");
  const passwordEl = form.elements.password;
  const codeEl = form.elements.code;
  const codeField = root.querySelector("[data-del-code-field]");
  const errBox = root.querySelector("[data-del-error]");
  const buttons = form.querySelectorAll("button");
  let busy = false;
  let closed = false; // the account, not the dialog

  const showError = (text) => {
    errBox.textContent = text || "";
    errBox.hidden = false;
  };

  const reset = () => {
    form.reset();
    errBox.hidden = true;
  };

  const setBusy = (value) => {
    busy = value;
    buttons.forEach((button) => {
      button.disabled = value;
    });
  };

  const refocus = (input) => {
    input.value = "";
    input.focus();
  };

  const askForCode = () => {
    codeField.hidden = false; // two-step verification may have been turned on in another tab
    codeEl.required = true;
    showError(root.dataset.errMfaCodeInvalid);
    refocus(codeEl);
  };

  const showDone = () => {
    closed = true;
    form.reset();
    form.hidden = true;
    root.querySelector("[data-del-done]").hidden = false;
    root.querySelector("[data-del-done-text]").focus();
  };

  // The code first, then the status, as in security.js. Every refusal leaves the account untouched.
  const showRefusal = (status, code, retryAfter) => {
    const ds = root.dataset;
    if (code === "wrong_password") {
      showError(ds.errWrongPassword);
      refocus(passwordEl);
    } else if (code === "mfa_code_invalid" || (status === 422 && !codeField.hidden)) {
      askForCode();
    } else if (code === "csrf_failed") {
      showError(ds.errCsrfFailed);
    } else if (code === "account_locked") {
      showError((ds.errAccountLocked || "").replace("{minutes}", String(Math.ceil(retryAfter / 60))));
    } else if (code === "rate_limited") {
      showError((ds.errRateLimited || "").replace("{seconds}", String(retryAfter)));
    } else if (code === "server_busy") {
      showError(ds.errServerBusy);
    } else {
      showError(ds.errUnknown);
    }
  };

  const submit = async () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    const payload = { password: passwordEl.value };
    if (!codeField.hidden) payload.code = codeEl.value.trim();
    const resp = await fetch(root.dataset.urlDelete, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": meta ? meta.content : "" },
      body: JSON.stringify(payload),
    });
    if (resp.status === 401) {
      window.location.reload(); // signed out, or an earlier try did close the account: leads to /login
      return;
    }
    if (resp.ok) {
      showDone();
      return;
    }
    const problem = await resp.json().catch(() => null);
    const retryAfter = Number.parseInt(resp.headers.get("Retry-After") || "", 10) || 60;
    showRefusal(resp.status, problem && problem.code, retryAfter);
  };

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (busy) return;
    errBox.hidden = true;
    setBusy(true);
    try {
      await submit();
    } catch {
      showError(root.dataset.errUnknown); // the answer was lost: the account may be closed
    } finally {
      setBusy(false);
      if (!errBox.hidden) errBox.scrollIntoView({ block: "nearest" }); // the dialog scrolls on a phone
    }
  });

  root.querySelector("[data-del-open]").addEventListener("click", () => {
    reset();
    dialog.showModal();
    dialog.scrollTop = 0;
  });
  root.querySelector("[data-del-cancel]").addEventListener("click", () => dialog.close());
  dialog.addEventListener("cancel", (ev) => {
    if (busy) ev.preventDefault(); // Esc while the server decides
  });
  dialog.addEventListener("close", () => {
    if (busy) dialog.showModal(); // a browser lets a repeated Esc through: the parent must see the answer
    else if (closed) window.location.replace("/login");
    else reset();
  });
})();
