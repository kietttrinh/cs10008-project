/* OGK Dashboard Rules page controller — supports demo mode & live T-032 API mode.
 * Owner: SV-UI · Task: T-035
 */
(() => {
  function toAsciiHost(raw) {
    const trimmed = String(raw || "").trim().toLowerCase();
    if (!trimmed || !/[^\x00-\x7f]/.test(trimmed)) return trimmed;
    try {
      return new URL(["http", trimmed].join("://")).hostname;
    } catch {
      return trimmed;
    }
  }

  function errorText(panel, code, status) {
    if (status === 403 || code === "csrf_failed" || code === "csrf_invalid") return panel.dataset.errCsrf || "";
    if (status === 429 || code === "rate_limited") return panel.dataset.errNetwork || "";
    if (code === "nt6_protected") return panel.dataset.errNt6 || "";
    if (code === "policy_conflict") return panel.dataset.errConflict || "";
    if (code === "rule_limit_reached") return panel.dataset.errLimit || "";
    return panel.dataset.errInvalid || "";
  }

  function showError(panel, msg) {
    const box = panel.querySelector("[data-rules-error]");
    if (!box) return;
    box.textContent = msg;
    box.hidden = !msg;
  }

  function buildApiRequest(panel, kind, fd) {
    const cid = encodeURIComponent(panel.dataset.childId || "");
    const base = `/api/v1/children/${cid}`;
    if (kind === "preset") {
      return {
        url: `${base}/preset`,
        method: "POST",
        payload: { base_version: Number(fd.get("base_version") || 0), preset: String(fd.get("preset") || "6-11") },
      };
    }
    if (kind === "safesearch") {
      return { url: `${base}/safesearch`, method: "PUT", payload: { level: String(fd.get("level") || "strict") } };
    }
    if (kind === "category") {
      const cat = encodeURIComponent(String(fd.get("category") || ""));
      const rawMin = String(fd.get("budget_min") || "").trim();
      return {
        url: `${base}/categories/${cat}`,
        method: "PUT",
        payload: { verdict: String(fd.get("verdict") || "allow"), budget_min: rawMin === "" ? null : Number(rawMin) },
      };
    }
    if (kind === "domain_add") {
      const suffix = encodeURIComponent(toAsciiHost(fd.get("suffix")));
      return {
        url: `${base}/domains/${suffix}`,
        method: "PUT",
        payload: { category: String(fd.get("category") || "uncategorized"), verdict: String(fd.get("verdict") || "block") },
      };
    }
    if (kind === "domain_delete") {
      const suffix = encodeURIComponent(toAsciiHost(fd.get("suffix")));
      return { url: `${base}/domains/${suffix}`, method: "DELETE", payload: null };
    }
    if (kind === "app_add") {
      const exe = encodeURIComponent(String(fd.get("exe") || "").trim());
      return {
        url: `${base}/apps/by-name/${exe}`,
        method: "PUT",
        payload: { category: String(fd.get("category") || "uncategorized"), verdict: String(fd.get("verdict") || "block") },
      };
    }
    const sha = String(fd.get("sha256") || "").trim();
    if (sha) return { url: `${base}/apps/by-hash/${encodeURIComponent(sha)}`, method: "DELETE", payload: null };
    const exe = encodeURIComponent(String(fd.get("exe") || "").trim());
    return { url: `${base}/apps/by-name/${exe}`, method: "DELETE", payload: null };
  }

  function bindRulesPanel() {
    const panel = document.getElementById("rules-panel");
    if (!panel) return;
    if (panel.dataset.apiMode === "1" && sessionStorage.getItem("ogk-rules-saved")) {
      sessionStorage.removeItem("ogk-rules-saved");
      const banner = document.createElement("div");
      banner.className = "toast toast-success";
      banner.setAttribute("role", "status");
      banner.setAttribute("data-rules-saved", "1");
      banner.textContent = panel.dataset.msgSaved || "";
      panel.prepend(banner);
    }

    panel.querySelectorAll("[data-filter-list]").forEach((input) => {
      input.addEventListener("input", () => {
        const list = panel.querySelector(`[data-list="${input.dataset.filterList}"]`);
        if (!list) return;
        const needle = input.value.trim().toLowerCase();
        list.querySelectorAll("[data-filter-item]").forEach((row) => {
          row.hidden = Boolean(needle) && !(row.dataset.filterItem || "").toLowerCase().includes(needle);
        });
      });
    });

    panel.querySelectorAll("[data-rule-form]").forEach((form) => {
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        showError(panel, "");
        const csrfMeta = document.querySelector('meta[name="csrf-token"]');
        const csrf = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
        const fd = new FormData(form);
        const kind = form.dataset.ruleForm;
        if (kind === "domain_add" || kind === "domain_delete") {
          fd.set("suffix", toAsciiHost(fd.get("suffix")));
        }

        try {
          if (panel.dataset.apiMode === "1") {
            const req = buildApiRequest(panel, kind, fd);
            const init = { method: req.method, headers: { "X-CSRF-Token": csrf } };
            if (req.payload !== null) {
              init.headers["Content-Type"] = "application/json";
              init.body = JSON.stringify(req.payload);
            }
            const resp = await fetch(req.url, init);
            if (resp.status === 401) {
              window.location.reload();
              return;
            }
            if (!resp.ok) {
              const err = await resp.json().catch(() => ({}));
              showError(panel, errorText(panel, err.code || err.detail || "", resp.status));
              return;
            }
            sessionStorage.setItem("ogk-rules-saved", "1"); // said after the reload, which shows the new version
            window.location.reload();
            return;
          }

          const url = form.getAttribute("action") || "/web/demo/rules";
          const resp = await fetch(url, { method: "POST", headers: { "X-CSRF-Token": csrf }, body: fd });
          if (resp.status === 401) {
            window.location.reload();
            return;
          }
          if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            showError(panel, errorText(panel, err.detail || err.code || "", resp.status));
            return;
          }
          const html = await resp.text();
          panel.outerHTML = html;
          bindRulesPanel();
        } catch {
          showError(panel, panel.dataset.errNetwork || "");
        }
      });
    });
  }

  bindRulesPanel();
})();
