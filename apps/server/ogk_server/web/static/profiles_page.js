// profiles_page.js — Owner: SV-UI · Task: T-095, T-123.
// Live controller for /children: add child, per-child split consent + pairing code
// (supports multiple children simultaneously, max 1 active code per child),
// clock-skew-free countdown (performance.now), visibility-aware 5 s panel poll,
// live VI/EN swap preserving active codes in memory, remove PC, delete child data.
// Zero CDN, zero storage/logging of pairing codes.
(() => {
  "use strict";

  const root = document.querySelector("[data-profiles-root]");
  if (!root) return;

  const listEl = document.getElementById("profiles-list");
  const banner = root.querySelector("[data-profiles-banner]");

  const POLL_MS = 5000;
  const DEFAULT_TIMEOUT_MS = 10000;
  const DELETE_TIMEOUT_MS = 30000;

  // childId -> { childId, childName, knownDevices: Set<string>, deadline, code, expired }
  const activePairs = new Map();
  let lastListHtml = null;
  let tickTimer = null;
  let pollTimer = null;

  const csrfToken = () =>
    document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";

  const msg = (key, params = {}) => {
    let text = root.getAttribute(`data-msg-${key}`) || "";
    for (const [k, v] of Object.entries(params)) {
      text = text.replace(`{${k}}`, String(v));
    }
    return text;
  };

  const showBanner = (text, kind, linkHref, linkText) => {
    if (!banner) return;
    banner.className = `toast toast-${kind}`;
    banner.textContent = text;
    if (linkHref && linkText) {
      banner.appendChild(document.createTextNode(" "));
      const a = document.createElement("a");
      a.href = linkHref;
      a.textContent = linkText;
      banner.appendChild(a);
    }
    banner.hidden = false;
    banner.scrollIntoView({ block: "center" });
  };

  const hideBanner = () => {
    if (banner) {
      banner.textContent = "";
      banner.hidden = true;
    }
  };

  const findChildCard = (childId) => {
    if (!listEl) return null;
    for (const card of listEl.querySelectorAll("[data-child-card]")) {
      if (card.getAttribute("data-child-id") === childId) return card;
    }
    return null;
  };

  const deviceIdsFor = (childId) => {
    const ids = new Set();
    const card = findChildCard(childId);
    if (!card) return ids;
    for (const row of card.querySelectorAll("[data-device-id]")) {
      const id = row.getAttribute("data-device-id");
      if (id) ids.add(id);
    }
    return ids;
  };

  const formatMmSs = (ms) => {
    const total = Math.max(0, Math.ceil(ms / 1000));
    const m = Math.floor(total / 60);
    const s = total % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  };

  const renderChildCode = (pair) => {
    const card = findChildCard(pair.childId);
    if (!card) return;
    const consentBox = card.querySelector("[data-consent-box]");
    const codeBox = card.querySelector("[data-child-code-box]");
    const codeTitle = codeBox?.querySelector("[data-code-title]");
    const codeValue = codeBox?.querySelector("[data-code-value]");
    const codeTimer = codeBox?.querySelector("[data-code-timer]");
    if (consentBox) consentBox.hidden = false;
    if (codeBox) codeBox.hidden = false;
    if (codeTitle) codeTitle.textContent = msg("code-for", { name: pair.childName });
    if (pair.expired) {
      if (codeValue) codeValue.textContent = "";
      if (codeTimer) codeTimer.textContent = msg("code-expired");
      return;
    }
    const left = pair.deadline - performance.now();
    if (left <= 0) {
      pair.expired = true;
      pair.code = "";
      if (codeValue) codeValue.textContent = "";
      if (codeTimer) codeTimer.textContent = msg("code-expired");
      return;
    }
    if (codeValue) codeValue.textContent = pair.code;
    if (codeTimer) codeTimer.textContent = msg("code-left", { time: formatMmSs(left) });
  };

  let exporting = false; // the server allows one download at a time per account

  const syncExportLinks = () => {
    for (const link of root.querySelectorAll("[data-export]")) {
      if (exporting) link.setAttribute("aria-disabled", "true");
      else link.removeAttribute("aria-disabled");
    }
  };

  const saveBlob = (blob, name) => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(link.href), 60000);
  };

  // No timeout: a slow connection may need minutes. blob() fails when the stream is cut, so only a whole file is saved.
  const downloadExport = async (url, childName) => {
    const resp = await fetch(url, { credentials: "same-origin" });
    if (resp.status === 401 || resp.status === 429) {
      await handleApiError(resp, "export");
      return;
    }
    if (!resp.ok) {
      if (resp.status === 404) await refreshList();
      showBanner(msg("export-failed", { name: childName }), "error");
      return;
    }
    const named = /filename="([^"]+)"/.exec(resp.headers.get("Content-Disposition") || "");
    saveBlob(await resp.blob(), named ? named[1] : "ogk-export.json");
    showBanner(msg("export-done", { name: childName }), "success");
  };

  root.addEventListener("click", async (ev) => {
    const link = ev.target.closest("[data-export]");
    if (!link) return;
    ev.preventDefault();
    if (exporting) return;
    const childName = link.getAttribute("data-child-name") || "";
    exporting = true;
    syncExportLinks();
    showBanner(msg("export-running", { name: childName }), "success");
    try {
      await downloadExport(link.href, childName);
    } catch {
      showBanner(msg("export-failed", { name: childName }), "error");
    } finally {
      exporting = false;
      syncExportLinks();
    }
  });

  const restoreActiveCodes = () => {
    syncExportLinks();
    for (const pair of activePairs.values()) {
      renderChildCode(pair);
    }
  };

  const hasLivePair = () => {
    for (const pair of activePairs.values()) {
      if (!pair.expired) return true;
    }
    return false;
  };

  const syncTimers = () => {
    if (hasLivePair()) {
      if (!tickTimer) tickTimer = window.setInterval(updateAllCountdowns, 1000);
      if (!pollTimer) pollTimer = window.setInterval(pollOnce, POLL_MS);
    } else {
      if (tickTimer) window.clearInterval(tickTimer);
      if (pollTimer) window.clearInterval(pollTimer);
      tickTimer = null;
      pollTimer = null;
    }
  };

  const closeChildCode = (childId) => {
    activePairs.delete(childId);
    const card = findChildCard(childId);
    const codeBox = card?.querySelector("[data-child-code-box]");
    if (codeBox) {
      const codeValue = codeBox.querySelector("[data-code-value]");
      const copyStatus = codeBox.querySelector("[data-copy-status]");
      if (codeValue) codeValue.textContent = "";
      if (copyStatus) copyStatus.textContent = "";
      codeBox.hidden = true;
    }
    syncTimers();
  };

  const updateAllCountdowns = () => {
    for (const pair of activePairs.values()) {
      if (!pair.expired) renderChildCode(pair);
    }
    syncTimers();
  };

  const fetchWithTimeout = async (url, options, timeoutMs) => {
    const ctrl = new AbortController();
    const timer = window.setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      return await fetch(url, { ...options, signal: ctrl.signal, credentials: "same-origin" });
    } finally {
      window.clearTimeout(timer);
    }
  };

  const refreshList = async (timeoutMs = DEFAULT_TIMEOUT_MS, { onlyIfChanged = false } = {}) => {
    if (!listEl) return false;
    try {
      const resp = await fetchWithTimeout("/children/list-panel", { method: "GET" }, timeoutMs);
      if (resp.redirected || resp.status === 401) {
        window.location.reload();
        return false;
      }
      if (!resp.ok) return false;
      const html = await resp.text();
      if (onlyIfChanged && lastListHtml !== null && html === lastListHtml) {
        return true;
      }
      lastListHtml = html;
      const doc = new DOMParser().parseFromString(html, "text/html");
      listEl.replaceChildren(...doc.body.childNodes);
      restoreActiveCodes();
      return true;
    } catch {
      return false;
    }
  };

  const pollOnce = async () => {
    if (!hasLivePair() || document.hidden) return;
    const ok = await refreshList(POLL_MS, { onlyIfChanged: true });
    if (!ok) return;
    for (const [childId, pair] of Array.from(activePairs.entries())) {
      if (pair.expired) continue;
      const current = deviceIdsFor(childId);
      for (const id of current) {
        if (!pair.knownDevices.has(id)) {
          closeChildCode(childId);
          showBanner(msg("paired", { name: pair.childName }), "success");
          break;
        }
      }
    }
  };

  const startPairing = (childId, childName, code, expiresAt, dateHeader) => {
    const serverNow = Date.parse(dateHeader || "") || Date.now();
    const expMs = Date.parse(expiresAt || "");
    const ttlMs = Number.isFinite(expMs) ? Math.max(0, expMs - serverNow) : 600000;
    const pair = {
      childId,
      childName,
      knownDevices: deviceIdsFor(childId),
      deadline: performance.now() + ttlMs,
      code,
      expired: false,
    };
    activePairs.set(childId, pair);
    renderChildCode(pair);
    syncTimers();
  };

  const applyLanguageSwap = async () => {
    try {
      const resp = await fetchWithTimeout("/children", { method: "GET" }, DEFAULT_TIMEOUT_MS);
      if (resp.redirected || !resp.ok) {
        window.location.reload();
        return;
      }
      lastListHtml = null;
      const doc = new DOMParser().parseFromString(await resp.text(), "text/html");
      document.documentElement.lang = doc.documentElement.lang || document.documentElement.lang;
      document.title = doc.title || document.title;

      const curNav = document.querySelector("header .nav-links");
      const newNav = doc.querySelector("header .nav-links");
      if (curNav && newNav) {
        curNav.setAttribute("aria-label", newNav.getAttribute("aria-label") || "");
        curNav.replaceChildren(...newNav.childNodes);
      }
      const curLogout = document.querySelector("[data-logout]");
      const newLogout = doc.querySelector("[data-logout]");
      if (curLogout && newLogout) {
        curLogout.textContent = newLogout.textContent;
        curLogout.setAttribute("data-err-network", newLogout.getAttribute("data-err-network") || "");
      }
      const newLangForm = doc.querySelector("[data-lang-form]");
      const curLangForm = document.querySelector("[data-lang-form]");
      if (curLangForm && newLangForm) {
        for (const btn of curLangForm.querySelectorAll('button[name="locale"]')) {
          const val = btn.getAttribute("value");
          const match = newLangForm.querySelector(`button[name="locale"][value="${val}"]`);
          if (match) {
            btn.setAttribute("aria-pressed", match.getAttribute("aria-pressed") || "false");
            btn.setAttribute("aria-label", match.getAttribute("aria-label") || "");
          }
        }
      }
      const newRoot = doc.querySelector("[data-profiles-root]");
      if (newRoot) {
        for (const attr of newRoot.attributes) {
          if (attr.name.startsWith("data-msg-") || attr.name === "data-consent-version") {
            root.setAttribute(attr.name, attr.value);
          }
        }
      }
      const curHeading = root.querySelector("[data-profiles-heading]");
      const newHeading = doc.querySelector("[data-profiles-heading]");
      if (curHeading && newHeading) curHeading.textContent = newHeading.textContent;

      const curIntro = document.getElementById("profiles-intro");
      const newIntro = doc.getElementById("profiles-intro");
      if (curIntro && newIntro) curIntro.replaceChildren(...newIntro.childNodes);

      const newList = doc.getElementById("profiles-list");
      if (listEl && newList) listEl.replaceChildren(...newList.childNodes);

      restoreActiveCodes();
    } catch {
      // Keep active codes intact on transient network failure during language swap.
    }
  };

  // Preserve active in-memory pairing codes across VI/EN switches without writing codes to storage/URL.
  document.addEventListener("ogk:lang-changed", (ev) => {
    if (activePairs.size === 0) return;
    ev.preventDefault();
    void applyLanguageSwap();
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && hasLivePair()) {
      updateAllCountdowns();
      void pollOnce();
    }
  });

  const handleApiError = async (resp, context) => {
    if (resp.status === 401) {
      window.location.reload();
      return;
    }
    let body = {};
    try {
      body = await resp.json();
    } catch {
      body = {};
    }
    const code = body.code || "";
    if (resp.status === 403 && code === "csrf_failed") {
      showBanner(msg("err-csrf"), "error");
      return;
    }
    if (resp.status === 429) {
      const secs = resp.headers.get("Retry-After") || "60";
      showBanner(msg("err-too-many", { seconds: secs }), "error");
      return;
    }
    if (resp.status === 409 && code === "child_limit") {
      const limit = body.limit || root.getAttribute("data-child-limit") || "10";
      showBanner(msg("err-limit", { limit }), "error");
      await refreshList();
      return;
    }
    if (resp.status === 409 && code === "consent_outdated") {
      showBanner(msg("err-consent"), "error");
      return;
    }
    if (resp.status === 422 && code === "child_consent_required") {
      showBanner(msg("err-child-consent"), "error");
      return;
    }
    if (resp.status === 422) {
      showBanner(msg("err-invalid"), "error");
      return;
    }
    if (resp.status === 404) {
      await refreshList();
      if (context === "remove") {
        showBanner(msg("removed"), "success");
      } else {
        showBanner(msg("err-network"), "error");
      }
      return;
    }
    showBanner(msg("err-network"), "error");
  };

  const apiCall = async (method, url, payload, timeoutMs, context) => {
    const headers = { "X-CSRF-Token": csrfToken() };
    const init = { method, headers };
    if (payload !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(payload);
    }
    try {
      const resp = await fetchWithTimeout(url, init, timeoutMs);
      if (resp.ok) return { ok: true, resp };
      await handleApiError(resp, context);
      return { ok: false, resp };
    } catch (err) {
      if (err && err.name === "AbortError") {
        showBanner(msg("unknown"), "error");
        await refreshList();
      } else {
        showBanner(msg("err-network"), "error");
      }
      return { ok: false, resp: null };
    }
  };

  const copyPairingCode = async (childId, statusEl) => {
    const pair = activePairs.get(childId);
    const text = pair && !pair.expired ? pair.code : "";
    if (!text) return;
    let copied = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        copied = true;
      }
    } catch {
      copied = false;
    }
    if (!copied) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      try {
        copied = document.execCommand("copy");
      } catch {
        copied = false;
      }
      ta.remove();
    }
    if (copied && statusEl) statusEl.textContent = msg("copied");
  };

  // The server's year decides from which birth year the child's own consent is asked, not this device's clock.
  const needsChildConsent = (select) => {
    const birthYear = Number.parseInt(select?.value || "", 10);
    const maxYear = Number.parseInt(select?.getAttribute("data-consent-max-year") || "", 10);
    return birthYear <= maxYear; // false when either is not a number
  };

  const syncChildConsentVisibility = () => {
    const select = root.querySelector("[data-birth-year-select]");
    const wrap = root.querySelector("[data-child-consent-wrap]");
    const box = root.querySelector("[data-child-consent-7plus]");
    if (!select || !wrap) return;
    const asksChild = needsChildConsent(select);
    wrap.hidden = !asksChild;
    if (box) {
      box.required = asksChild;
      if (!asksChild) box.checked = false;
    }
  };

  root.addEventListener("change", (ev) => {
    if (ev.target.matches("[data-birth-year-select]")) syncChildConsentVisibility();
  });
  syncChildConsentVisibility();

  root.addEventListener("submit", async (ev) => {
    const form = ev.target.closest("[data-add-child-form]");
    if (!form) return;
    ev.preventDefault();
    hideBanner();
    const btn = form.querySelector('button[type="submit"]');
    const nameInput = form.querySelector('input[name="display_name"]');
    const yearInput = form.querySelector('select[name="birth_year"]');
    const consentBox = form.querySelector("[data-child-consent-7plus]");
    const displayName = (nameInput?.value || "").trim();
    const birthYear = Number.parseInt(yearInput?.value || "", 10);
    if (!displayName || displayName.length > 32 || !Number.isFinite(birthYear)) {
      showBanner(msg("err-invalid"), "error");
      return;
    }
    const asksChild = needsChildConsent(yearInput);
    if (asksChild && !consentBox?.checked) {
      showBanner(msg("err-child-consent"), "error");
      consentBox?.focus();
      return;
    }
    const payload = { display_name: displayName, birth_year: birthYear };
    if (asksChild) payload.child_consent_confirmed = true;
    if (btn) btn.disabled = true;
    try {
      const res = await apiCall(
        "POST",
        "/api/v1/children",
        payload,
        DEFAULT_TIMEOUT_MS,
        "add_child",
      );
      if (res.ok && res.resp) {
        const data = await res.resp.json();
        await refreshList();
        const scheduleHref = `/children/${encodeURIComponent(data.child_id)}/schedule`;
        showBanner(msg("created", { name: displayName }), "success", scheduleHref, msg("set-limits"));
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  root.addEventListener("click", async (ev) => {
    const target = ev.target.closest("button");
    if (!target) return;

    if (target.hasAttribute("data-copy-code")) {
      const childId = target.getAttribute("data-child-id") || "";
      const statusEl = target.closest("[data-child-code-box]")?.querySelector("[data-copy-status]");
      await copyPairingCode(childId, statusEl);
      return;
    }
    if (target.hasAttribute("data-close-code")) {
      closeChildCode(target.getAttribute("data-child-id") || "");
      return;
    }
    if (target.hasAttribute("data-panel-cancel")) {
      const box = target.closest(
        "[data-consent-box], [data-remove-confirm], [data-delete-confirm], [data-delete-child-confirm]",
      );
      if (box) {
        const card = box.closest("[data-child-card]");
        const childId = card?.getAttribute("data-child-id");
        if (box.hasAttribute("data-consent-box") && childId) closeChildCode(childId);
        box.hidden = true;
      }
      return;
    }
    if (target.hasAttribute("data-consent-open")) {
      const card = target.closest("[data-child-card]");
      const box = card?.querySelector("[data-consent-box]");
      if (box) box.hidden = !box.hidden;
      return;
    }
    if (target.hasAttribute("data-remove-open")) {
      const row = target.closest(".pc-row");
      const box = row?.querySelector("[data-remove-confirm]");
      if (box) box.hidden = !box.hidden;
      return;
    }
    if (target.hasAttribute("data-delete-open")) {
      const card = target.closest("[data-child-card]");
      const box = card?.querySelector("[data-delete-confirm]");
      const other = card?.querySelector("[data-delete-child-confirm]");
      if (other) other.hidden = true;
      if (box) box.hidden = !box.hidden;
      return;
    }
    if (target.hasAttribute("data-delete-child-open")) {
      const card = target.closest("[data-child-card]");
      const box = card?.querySelector("[data-delete-child-confirm]");
      const other = card?.querySelector("[data-delete-confirm]");
      if (other) other.hidden = true;
      if (box) box.hidden = !box.hidden;
      return;
    }
    if (target.hasAttribute("data-create-code")) {
      hideBanner();
      const consentBox = target.closest("[data-consent-box]")?.querySelector("[data-pair-child-consent]");
      if (!consentBox?.checked) {
        showBanner(msg("err-child-consent"), "error");
        consentBox?.focus();
        return;
      }
      const childId = target.getAttribute("data-child-id") || "";
      const childName = target.getAttribute("data-child-name") || "";
      const consentVersion = root.getAttribute("data-consent-version") || "";
      target.disabled = true;
      try {
        const res = await apiCall(
          "POST",
          "/api/v1/enroll-codes",
          { child_id: childId, consent_version: consentVersion, child_consent_confirmed: true },
          DEFAULT_TIMEOUT_MS,
          "enroll_code",
        );
        if (res.ok && res.resp) {
          const data = await res.resp.json();
          startPairing(childId, childName, data.code, data.expires_at, res.resp.headers.get("Date"));
        }
      } finally {
        target.disabled = false;
      }
      return;
    }
    if (target.hasAttribute("data-remove-confirm-btn")) {
      hideBanner();
      const childId = target.getAttribute("data-child-id") || "";
      const deviceId = target.getAttribute("data-device-id") || "";
      target.disabled = true;
      try {
        const url = `/api/v1/devices/${encodeURIComponent(deviceId)}/profiles/${encodeURIComponent(childId)}`;
        const res = await apiCall("DELETE", url, undefined, DEFAULT_TIMEOUT_MS, "remove");
        if (res.ok) {
          await refreshList();
          showBanner(msg("removed"), "success");
        }
      } finally {
        target.disabled = false;
      }
      return;
    }
    if (target.hasAttribute("data-delete-confirm-btn")) {
      hideBanner();
      const childId = target.getAttribute("data-child-id") || "";
      const childName = target.getAttribute("data-child-name") || "";
      target.disabled = true;
      try {
        const url = `/api/v1/children/${encodeURIComponent(childId)}/data`;
        const res = await apiCall("DELETE", url, undefined, DELETE_TIMEOUT_MS, "delete_data");
        if (res.ok) {
          const box = target.closest("[data-delete-confirm]");
          if (box) box.hidden = true;
          showBanner(msg("data-deleted", { name: childName }), "success");
        }
      } finally {
        target.disabled = false;
      }
      return;
    }
    if (target.hasAttribute("data-delete-child-confirm-btn")) {
      hideBanner();
      const childId = target.getAttribute("data-child-id") || "";
      const childName = target.getAttribute("data-child-name") || "";
      target.disabled = true;
      try {
        const url = `/api/v1/children/${encodeURIComponent(childId)}`;
        const resp = await fetchWithTimeout(
          url,
          { method: "DELETE", headers: { "X-CSRF-Token": csrfToken() } },
          DELETE_TIMEOUT_MS,
        );
        if (resp.ok || resp.status === 404) {
          closeChildCode(childId);
          await refreshList();
          showBanner(msg("child-deleted", { name: childName }), "success");
          return;
        }
        if (resp.status === 401 || resp.status === 403 || resp.status === 429) {
          await handleApiError(resp, "delete_child");
          return;
        }
        await refreshList();
        if (!findChildCard(childId)) {
          closeChildCode(childId);
          showBanner(msg("child-deleted", { name: childName }), "success");
        } else {
          showBanner(msg("delete-child-unfinished", { name: childName }), "error");
        }
      } catch {
        await refreshList();
        if (!findChildCard(childId)) {
          closeChildCode(childId);
          showBanner(msg("child-deleted", { name: childName }), "success");
        } else {
          showBanner(msg("delete-child-unfinished", { name: childName }), "error");
        }
      } finally {
        target.disabled = false;
      }
    }
  });
})();
