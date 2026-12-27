/* OGK Parent Two-Step Verification (/security) controller.
 * Self-hosted vanilla ES6, zero CDN, DOM-only text/attribute updates. Evaluates JSON error code before HTTP status.
 * Owner: SV-UI · Task: T-099
 */
(() => {
  "use strict";

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_err) {
        // Fallback below for non-HTTPS local dev
      }
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "absolute";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_err) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function groupSecret(secret) {
    return String(secret || "").replace(/(.{4})/g, "$1 ").trim();
  }

  function errorMessage(root, status, code, retryAfter) {
    const ds = root.dataset;
    if (code === "mfa_code_invalid") return ds.errMfaCodeInvalid || "";
    if (code === "wrong_password") return ds.errWrongPassword || "";
    if (code === "csrf_failed") return ds.errCsrfFailed || "";
    if (code === "totp_setup_expired") return ds.errTotpSetupExpired || "";
    if (code === "totp_already_enabled") return ds.errTotpAlreadyEnabled || "";
    if (code === "account_locked" || status === 423) {
      const mins = Math.max(1, Math.ceil((retryAfter || 60) / 60));
      return (ds.errAccountLocked || "").replace("{minutes}", String(mins));
    }
    if (code === "rate_limited" || status === 429) {
      const secs = Math.max(1, retryAfter || 60);
      return (ds.errRateLimited || "").replace("{seconds}", String(secs));
    }
    if (code === "server_busy" || status === 503) return ds.errServerBusy || "";
    if (status === 422) return ds.errMfaCodeInvalid || "";
    if (status === 403) return ds.errCsrfFailed || "";
    return ds.errNetwork || "";
  }

  function cpwErrorMessage(root, status, code, retryAfter) {
    const ds = root.dataset;
    if (code === "wrong_password") return ds.errWrongPassword || "";
    if (code === "csrf_failed") return ds.errCsrfFailed || "";
    if (code === "password_length") return ds.errPwLength || "";
    if (code === "password_same") return ds.errPwSame || "";
    if (code === "account_locked" || status === 423) {
      const mins = Math.max(1, Math.ceil((retryAfter || 60) / 60));
      return (ds.errAccountLocked || "").replace("{minutes}", String(mins));
    }
    if (code === "rate_limited" || status === 429) {
      const secs = Math.max(1, retryAfter || 60);
      return (ds.errRateLimited || "").replace("{seconds}", String(secs));
    }
    if (code === "server_busy" || status === 503) return ds.errServerBusy || "";
    if (status === 403) return ds.errCsrfFailed || "";
    return ds.errNetwork || "";
  }

  function initChangePassword() {
    const root = document.querySelector("[data-change-pw-root]");
    if (!root) return;
    const form = root.querySelector("[data-cpw-form]");
    const errBox = root.querySelector("[data-cpw-error]");
    const noticeBox = root.querySelector("[data-cpw-notice]");
    if (!form) return;

    function showErr(msg) {
      if (noticeBox) noticeBox.hidden = true;
      if (!errBox) return;
      errBox.textContent = msg;
      errBox.hidden = false;
    }

    function showOk(msg) {
      if (errBox) errBox.hidden = true;
      if (!noticeBox) return;
      noticeBox.textContent = msg;
      noticeBox.hidden = false;
    }

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (errBox) errBox.hidden = true;
      if (noticeBox) noticeBox.hidden = true;
      const curEl = form.elements.current_password;
      const newEl = form.elements.new_password;
      const repEl = form.elements.repeat_password;
      const currentPassword = curEl ? curEl.value : "";
      const newPassword = newEl ? newEl.value : "";
      const repeatPassword = repEl ? repEl.value : "";
      if (newPassword !== repeatPassword) {
        showErr(root.dataset.errPwMismatch || "");
        if (repEl) repEl.focus();
        return;
      }
      const btn = form.querySelector('button[type="submit"]');
      if (btn) btn.disabled = true;
      try {
        const resp = await fetch(root.dataset.urlChangePw || "/api/v1/auth/change-password", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
          body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
        });
        if (resp.status === 401) {
          window.location.reload();
          return;
        }
        if (resp.ok) {
          if (curEl) curEl.value = "";
          if (newEl) newEl.value = "";
          if (repEl) repEl.value = "";
          showOk(root.dataset.doneText || "");
          return;
        }
        let data = null;
        try {
          data = await resp.json();
        } catch (_err) {
          data = null;
        }
        const code = data && typeof data.code === "string" ? data.code : "";
        const retryHeader = Number.parseInt(resp.headers.get("Retry-After") || "0", 10);
        const retryAfter = Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 0;
        showErr(cpwErrorMessage(root, resp.status, code, retryAfter));
        if (code === "wrong_password" && curEl) {
          curEl.value = "";
          curEl.focus();
        }
      } catch (_err) {
        showErr(root.dataset.errNetwork || "");
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initChangePassword();
    const root = document.querySelector("[data-security-root]");
    if (!root) return;

    const errBox = root.querySelector("[data-sec-error]");
    const noticeBox = root.querySelector("[data-sec-notice]");
    const panels = {
      off: root.querySelector('[data-sec-panel="off"]'),
      qr: root.querySelector('[data-sec-panel="qr"]'),
      codes: root.querySelector('[data-sec-panel="codes"]'),
      on: root.querySelector('[data-sec-panel="on"]'),
    };
    const qrSvg = root.querySelector("[data-qr-svg]");
    const qrPath = root.querySelector("[data-qr-path]");
    const manualKeyEl = root.querySelector("[data-manual-key]");
    const openAppLink = root.querySelector("[data-open-app]");
    const recoveryList = root.querySelector("[data-recovery-list]");

    let rawSecret = "";
    let lastCodes = [];

    function showPanel(name) {
      Object.keys(panels).forEach((k) => {
        if (panels[k]) panels[k].hidden = k !== name;
      });
    }

    function showError(msg) {
      if (noticeBox) noticeBox.hidden = true;
      if (!errBox) return;
      errBox.textContent = msg;
      errBox.hidden = false;
    }

    function showNotice(msg) {
      if (errBox) errBox.hidden = true;
      if (!noticeBox) return;
      noticeBox.textContent = msg;
      noticeBox.hidden = false;
    }

    function clearMessages() {
      if (errBox) errBox.hidden = true;
      if (noticeBox) noticeBox.hidden = true;
    }

    function clearSetupDom() {
      rawSecret = "";
      if (manualKeyEl) manualKeyEl.textContent = "";
      if (qrPath) qrPath.setAttribute("d", "");
      if (openAppLink) {
        openAppLink.setAttribute("href", "#");
        openAppLink.hidden = true;
      }
    }

    function setSubmitting(form, busy) {
      const btn = form ? form.querySelector('button[type="submit"]') : null;
      if (btn) btn.disabled = busy;
    }

    function renderRecoveryCodes(codes) {
      lastCodes = Array.isArray(codes) ? codes.map(String) : [];
      if (!recoveryList) return;
      while (recoveryList.firstChild) recoveryList.removeChild(recoveryList.firstChild);
      lastCodes.forEach((c) => {
        const li = document.createElement("li");
        li.textContent = c;
        recoveryList.appendChild(li);
      });
      showPanel("codes");
    }

    async function postJson(url, payload) {
      const resp = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrfToken() },
        body: JSON.stringify(payload),
      });
      let data = null;
      if (resp.status !== 204) {
        try {
          data = await resp.json();
        } catch (_err) {
          data = null;
        }
      }
      const code = data && typeof data.code === "string" ? data.code : "";
      const retryHeader = Number.parseInt(resp.headers.get("Retry-After") || "0", 10);
      const retryAfter = Number.isFinite(retryHeader) && retryHeader > 0 ? retryHeader : 0;
      return { ok: resp.ok, status: resp.status, data, code, retryAfter };
    }

    function handleFailure(res, form) {
      if (res.status === 401 || res.code === "totp_already_enabled" || res.code === "totp_not_enabled") {
        window.location.reload();
        return;
      }
      if (res.code === "totp_setup_expired") {
        clearSetupDom();
        showPanel("off");
        showError(errorMessage(root, res.status, res.code, res.retryAfter));
        return;
      }
      showError(errorMessage(root, res.status, res.code, res.retryAfter));
      if (res.code === "wrong_password" && form && form.elements.password) {
        form.elements.password.value = "";
        form.elements.password.focus();
      }
    }

    const setupForm = root.querySelector('[data-sec-form="setup"]');
    if (setupForm) {
      setupForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearMessages();
        setSubmitting(setupForm, true);
        const password = setupForm.elements.password ? setupForm.elements.password.value : "";
        try {
          const res = await postJson(root.dataset.urlSetup || "/api/v1/auth/totp/setup", { password });
          if (!res.ok || !res.data) {
            handleFailure(res, setupForm);
            return;
          }
          if (setupForm.elements.password) setupForm.elements.password.value = "";
          rawSecret = String(res.data.secret || "");
          const size = Number.parseInt(res.data.qr_size, 10);
          if (qrSvg && Number.isFinite(size) && size > 0) {
            qrSvg.setAttribute("viewBox", `0 0 ${size} ${size}`);
          }
          if (qrPath && typeof res.data.qr_path === "string") {
            qrPath.setAttribute("d", res.data.qr_path);
          }
          if (manualKeyEl) manualKeyEl.textContent = groupSecret(rawSecret);
          if (openAppLink) {
            const uri = typeof res.data.otpauth_uri === "string" ? res.data.otpauth_uri : "";
            if (uri.startsWith("otpauth://totp/")) {
              openAppLink.setAttribute("href", uri);
              openAppLink.hidden = false;
            } else {
              openAppLink.hidden = true;
            }
          }
          showPanel("qr");
        } catch (_err) {
          showError(root.dataset.errNetwork || "");
        } finally {
          setSubmitting(setupForm, false);
        }
      });
    }

    const enableForm = root.querySelector('[data-sec-form="enable"]');
    if (enableForm) {
      enableForm.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearMessages();
        setSubmitting(enableForm, true);
        const code = (enableForm.elements.code ? enableForm.elements.code.value : "").trim();
        try {
          const res = await postJson(root.dataset.urlEnable || "/api/v1/auth/totp/enable", { code });
          if (!res.ok || !res.data) {
            handleFailure(res, enableForm);
            return;
          }
          clearSetupDom();
          if (enableForm.elements.code) enableForm.elements.code.value = "";
          renderRecoveryCodes(res.data.recovery_codes);
        } catch (_err) {
          showError(root.dataset.errNetwork || "");
        } finally {
          setSubmitting(enableForm, false);
        }
      });
    }

    const cancelSetupBtn = root.querySelector("[data-cancel-setup]");
    if (cancelSetupBtn) {
      cancelSetupBtn.addEventListener("click", () => {
        clearSetupDom();
        clearMessages();
        showPanel("off");
      });
    }

    const copyKeyBtn = root.querySelector("[data-copy-key]");
    if (copyKeyBtn) {
      copyKeyBtn.addEventListener("click", async () => {
        if (rawSecret && (await copyText(rawSecret))) {
          showNotice(root.dataset.copiedText || "");
        }
      });
    }

    const copyCodesBtn = root.querySelector("[data-copy-codes]");
    if (copyCodesBtn) {
      copyCodesBtn.addEventListener("click", async () => {
        if (lastCodes.length && (await copyText(lastCodes.join("\n")))) {
          showNotice(root.dataset.copiedText || "");
        }
      });
    }

    const savedBtn = root.querySelector("[data-codes-saved]");
    if (savedBtn) {
      savedBtn.addEventListener("click", () => {
        lastCodes = [];
        if (recoveryList) {
          while (recoveryList.firstChild) recoveryList.removeChild(recoveryList.firstChild);
        }
        window.location.reload();
      });
    }

    const subforms = {
      renew: root.querySelector('[data-sec-form="renew"]'),
      disable: root.querySelector('[data-sec-form="disable"]'),
    };
    root.querySelectorAll("[data-open-subform]").forEach((btn) => {
      btn.addEventListener("click", () => {
        clearMessages();
        const target = btn.getAttribute("data-open-subform");
        Object.keys(subforms).forEach((k) => {
          if (subforms[k]) subforms[k].hidden = k !== target;
        });
      });
    });
    root.querySelectorAll("[data-close-subform]").forEach((btn) => {
      btn.addEventListener("click", () => {
        clearMessages();
        Object.keys(subforms).forEach((k) => {
          if (subforms[k]) subforms[k].hidden = true;
        });
      });
    });

    if (subforms.renew) {
      subforms.renew.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearMessages();
        setSubmitting(subforms.renew, true);
        const password = subforms.renew.elements.password ? subforms.renew.elements.password.value : "";
        const code = (subforms.renew.elements.code ? subforms.renew.elements.code.value : "").trim();
        try {
          const res = await postJson(root.dataset.urlRenew || "/api/v1/auth/totp/recovery-codes", { password, code });
          if (!res.ok || !res.data) {
            handleFailure(res, subforms.renew);
            return;
          }
          if (subforms.renew.elements.password) subforms.renew.elements.password.value = "";
          if (subforms.renew.elements.code) subforms.renew.elements.code.value = "";
          renderRecoveryCodes(res.data.recovery_codes);
        } catch (_err) {
          showError(root.dataset.errNetwork || "");
        } finally {
          setSubmitting(subforms.renew, false);
        }
      });
    }

    if (subforms.disable) {
      subforms.disable.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        clearMessages();
        setSubmitting(subforms.disable, true);
        const password = subforms.disable.elements.password ? subforms.disable.elements.password.value : "";
        const code = (subforms.disable.elements.code ? subforms.disable.elements.code.value : "").trim();
        try {
          const res = await postJson(root.dataset.urlDisable || "/api/v1/auth/totp/disable", { password, code });
          if (!res.ok) {
            handleFailure(res, subforms.disable);
            return;
          }
          if (subforms.disable.elements.password) subforms.disable.elements.password.value = "";
          if (subforms.disable.elements.code) subforms.disable.elements.code.value = "";
          window.location.reload();
        } catch (_err) {
          showError(root.dataset.errNetwork || "");
        } finally {
          setSubmitting(subforms.disable, false);
        }
      });
    }
  });
})();
