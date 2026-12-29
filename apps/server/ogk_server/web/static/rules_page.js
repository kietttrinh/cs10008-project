/* OGK Dashboard Rules page controller — supports demo mode & live T-032 API mode.
 * Owner: SV-UI · Task: T-035
 */
(() => {
  const MAX_HASH_BYTES = 512 * 1024 ** 2; // the agent (app_guard.py) hashes no bigger file, so such a rule never matches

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
      const exe = String(fd.get("exe") || "").trim();
      const sha = String(fd.get("sha256") || "").trim().toLowerCase();
      if (sha) {
        return {
          url: `${base}/apps/by-hash/${encodeURIComponent(sha)}`,
          method: "PUT",
          payload: {
            name: exe,
            category: String(fd.get("category") || "uncategorized"),
            verdict: String(fd.get("verdict") || "block"),
          },
        };
      }
      return {
        url: `${base}/apps/by-name/${encodeURIComponent(exe)}`,
        method: "PUT",
        payload: { category: String(fd.get("category") || "uncategorized"), verdict: String(fd.get("verdict") || "block") },
      };
    }
    const sha = String(fd.get("sha256") || "").trim();
    if (sha) return { url: `${base}/apps/by-hash/${encodeURIComponent(sha)}`, method: "DELETE", payload: null };
    const exe = encodeURIComponent(String(fd.get("exe") || "").trim());
    return { url: `${base}/apps/by-name/${exe}`, method: "DELETE", payload: null };
  }

  function toHex(bytes) {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function sha256Fallback(data) {
    const K = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]);
    const H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const bytes = new Uint8Array(data);
    const bitLen = bytes.length * 8;
    const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(padLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(padLen - 4, bitLen >>> 0, false);
    const W = new Uint32Array(64);
    for (let off = 0; off < padLen; off += 64) {
      for (let i = 0; i < 16; i += 1) W[i] = view.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i += 1) {
        const s0 = ((W[i - 15] >>> 7) | (W[i - 15] << 25)) ^ ((W[i - 15] >>> 18) | (W[i - 15] << 14)) ^ (W[i - 15] >>> 3);
        const s1 = ((W[i - 2] >>> 17) | (W[i - 2] << 15)) ^ ((W[i - 2] >>> 19) | (W[i - 2] << 13)) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 64; i += 1) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i += 1) outView.setUint32(i * 4, H[i], false);
    return toHex(out);
  }

  async function computeSha256Hex(file) {
    const buf = await file.arrayBuffer();
    if (window.crypto && window.crypto.subtle) {
      const digest = await window.crypto.subtle.digest("SHA-256", buf);
      return toHex(new Uint8Array(digest));
    }
    return sha256Fallback(buf);
  }

  /* Picking a file only fills in the name. Its hash is sent when the parent ticks "this exact version":
   * a by-hash rule stops matching as soon as the app updates. */
  function bindAppPicker(panel) {
    const form = panel.querySelector('form[data-rule-form="app_add"]');
    if (!form) return;
    const pickBtn = form.querySelector("[data-app-pick-btn]");
    const fileInput = form.querySelector("[data-app-file-picker]");
    const status = form.querySelector("[data-app-pick-status]");
    const exactWrap = form.querySelector("[data-app-exact-wrap]");
    const exactBox = form.querySelector("[data-app-exact]");
    const exeInput = form.querySelector('input[name="exe"]');
    const shaInput = form.querySelector('input[name="sha256"]');
    const submitBtn = form.querySelector('button[type="submit"]');
    if (!pickBtn || !fileInput || !status || !exactWrap || !exactBox || !exeInput || !shaInput || !submitBtn) return;
    let picked = null;

    const forgetFile = () => {
      picked = null;
      fileInput.value = "";
      shaInput.value = "";
      exactBox.checked = false;
      exactWrap.hidden = true;
    };

    pickBtn.addEventListener("click", () => fileInput.click());
    exeInput.addEventListener("input", forgetFile); // a typed name no longer describes the picked file
    fileInput.addEventListener("change", () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      showError(panel, "");
      forgetFile();
      if (!file.name.toLowerCase().endsWith(".exe")) {
        showError(panel, panel.dataset.errAppExe || "");
        return;
      }
      picked = file;
      exeInput.value = file.name;
      exactWrap.hidden = false;
    });
    exactBox.addEventListener("change", async () => {
      shaInput.value = "";
      const file = picked;
      if (!exactBox.checked || !file) return;
      showError(panel, "");
      if (file.size > MAX_HASH_BYTES) {
        exactBox.checked = false; // the by-name rule still works for this app
        showError(panel, panel.dataset.errAppTooLarge || "");
        return;
      }
      status.textContent = panel.dataset.msgAppHashing || "";
      submitBtn.disabled = true;
      exactBox.disabled = true;
      try {
        const hash = await computeSha256Hex(file);
        if (picked === file) shaInput.value = hash;
      } catch {
        if (picked === file) exactBox.checked = false;
        showError(panel, panel.dataset.errInvalid || "");
      } finally {
        status.textContent = "";
        submitBtn.disabled = false;
        exactBox.disabled = false;
      }
    });
  }

  function bindRulesPanel() {
    const panel = document.getElementById("rules-panel");
    if (!panel) return;
    bindAppPicker(panel);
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
