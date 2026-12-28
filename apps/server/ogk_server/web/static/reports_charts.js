/* OGK Dashboard Reports: self-hosted HiDPI Canvas charts + request action handler.
 * Owner: SV-UI · Task: T-043, T-104 (real pages: requests_panel.js decides requests)
 */
(() => {
  const locale = document.documentElement.lang || "vi";
  const numFmt = new Intl.NumberFormat(locale);

  function chartColors() {
    const cs = getComputedStyle(document.documentElement);
    const get = (name, fallback) => (cs.getPropertyValue(name) || "").trim() || fallback;
    const primary = get("--primary", "#1d6fa5");
    const sky = get("--sky", "#5cb3e6");
    const other = get("--chart-other", "#7c6fd6");
    return {
      primary,
      text: get("--text", "#0f2d42"),
      muted: get("--text-muted", "#4a687d"),
      axis: get("--border-soft", "#d8e6f0"),
      track: get("--tonal", "#dcebf5"),
      palette: [primary, sky, "#15803d", "#d97706", "#b91c1c", other],
    };
  }

  function setupCanvas(canvas, height) {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const width = Math.max(260, Math.floor(canvas.parentElement ? canvas.parentElement.clientWidth : 320));
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    const ctx = canvas.getContext("2d");
    if (!ctx) return null;
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, width, height);
    return { ctx, width, height };
  }

  function drawVerticalBars(canvas, data) {
    const setup = setupCanvas(canvas, 220);
    if (!setup) return;
    const { ctx, width, height } = setup;
    const labels = data.labels || [];
    const values = data.values || [];
    if (!labels.length) return;

    const pad = { top: 24, right: 12, bottom: 36, left: 36 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;
    const maxVal = Math.max(10, ...values);
    const step = plotW / labels.length;
    const barW = Math.max(14, Math.min(36, step * 0.58));

    const c = chartColors();
    ctx.strokeStyle = c.axis;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(pad.left, pad.top + plotH);
    ctx.lineTo(width - pad.right, pad.top + plotH);
    ctx.stroke();

    ctx.font = "11px 'IBM Plex Mono', monospace";
    ctx.textAlign = "center";
    labels.forEach((lbl, i) => {
      const val = Number(values[i] || 0);
      const h = (val / maxVal) * plotH;
      const x = pad.left + i * step + (step - barW) / 2;
      const y = pad.top + plotH - h;

      ctx.fillStyle = c.primary;
      ctx.fillRect(x, y, barW, Math.max(2, h));

      ctx.fillStyle = c.text;
      ctx.fillText(numFmt.format(val), x + barW / 2, y - 6);
      ctx.fillStyle = c.muted;
      ctx.fillText(String(lbl).slice(0, 9), x + barW / 2, height - 12);
    });
  }

  function drawHorizontalBars(canvas, data) {
    const labels = data.labels || [];
    const values = data.values || [];
    const rowH = 34;
    const setup = setupCanvas(canvas, Math.max(160, labels.length * rowH + 16));
    if (!setup || !labels.length) return;
    const { ctx, width } = setup;
    const c = chartColors();

    const labelW = Math.min(130, Math.floor(width * 0.4));
    const valW = 48;
    const plotW = Math.max(60, width - labelW - valW - 16);
    const maxVal = Math.max(1, ...values);

    ctx.font = "12px 'Be Vietnam Pro', 'Segoe UI', sans-serif";
    labels.forEach((lbl, i) => {
      const val = Number(values[i] || 0);
      const y = 10 + i * rowH;
      const barW = (val / maxVal) * plotW;

      ctx.fillStyle = c.text;
      ctx.textAlign = "left";
      ctx.fillText(String(lbl).slice(0, 18), 4, y + 16);

      ctx.fillStyle = c.track;
      ctx.fillRect(labelW, y + 5, plotW, 14);
      ctx.fillStyle = c.palette[i % c.palette.length];
      ctx.fillRect(labelW, y + 5, barW, 14);

      ctx.fillStyle = c.muted;
      ctx.textAlign = "right";
      ctx.fillText(numFmt.format(val), width - 4, y + 16);
    });
  }

  function renderAllCharts() {
    document.querySelectorAll("canvas[data-chart]").forEach((canvas) => {
      try {
        const data = JSON.parse(canvas.dataset.chart || "{}");
        if (data.kind === "hbar") drawHorizontalBars(canvas, data);
        else drawVerticalBars(canvas, data);
      } catch {
        /* ignore malformed chart payload */
      }
    });
  }

  function bindRequestForms() {
    const panel = document.getElementById("requests-panel");
    if (!panel || panel.dataset.apiMode === "1") return;
    panel.querySelectorAll("[data-request-form]").forEach((form) => {
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const errBox = panel.querySelector("[data-requests-error]");
        if (errBox) errBox.hidden = true;
        const csrfMeta = document.querySelector('meta[name="csrf-token"]');
        const csrf = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
        const url = form.getAttribute("action") || "/web/demo/today";
        try {
          const resp = await fetch(url, { method: "POST", headers: { "X-CSRF-Token": csrf }, body: new FormData(form) });
          if (!resp.ok) {
            if (errBox) {
              errBox.textContent = resp.status === 403 ? panel.dataset.errCsrf || "" : panel.dataset.errNetwork || "";
              errBox.hidden = false;
            }
            return;
          }
          panel.outerHTML = await resp.text();
          bindRequestForms();
        } catch {
          if (errBox) {
            errBox.textContent = panel.dataset.errNetwork || "";
            errBox.hidden = false;
          }
        }
      });
    });
  }

  function bindDateStrip() {
    const strip = document.querySelector("[data-date-strip]");
    if (!strip) return;
    const active = strip.querySelector('[aria-current="true"]');
    if (active instanceof HTMLElement) {
      strip.scrollLeft = Math.max(0, active.offsetLeft - strip.clientWidth + active.offsetWidth + 16);
    }
    strip.addEventListener("click", async (ev) => {
      const link = ev.target instanceof Element ? ev.target.closest("[data-report-nav]") : null;
      if (!link) return;
      ev.preventDefault();
      const url = link.getAttribute("href");
      if (!url) return;
      try {
        const resp = await fetch(url, { headers: { "X-Requested-With": "fetch" } });
        if (!resp.ok || resp.redirected) {
          window.location.href = url; // redirected: the session ended
          return;
        }
        const doc = new DOMParser().parseFromString(await resp.text(), "text/html");
        const incoming = doc.getElementById("report-content");
        const current = document.getElementById("report-content");
        if (!incoming || !current) return;
        current.replaceWith(incoming);
        const heading = document.querySelector("[data-report-title]");
        const newHeading = doc.querySelector("[data-report-title]");
        if (heading && newHeading) heading.textContent = newHeading.textContent;
        document.title = doc.title;
        window.history.replaceState(null, "", url); // the language switch and a reload keep the chosen day
        strip.querySelectorAll("[data-report-nav]").forEach((el) => el.removeAttribute("aria-current"));
        link.setAttribute("aria-current", "true");
        renderAllCharts();
        bindRequestForms();
      } catch {
        window.location.href = url;
      }
    });
  }

  renderAllCharts();
  bindRequestForms();
  bindDateStrip();
  window.addEventListener("resize", renderAllCharts);
  window.addEventListener("ogk:theme-changed", renderAllCharts);
})();
