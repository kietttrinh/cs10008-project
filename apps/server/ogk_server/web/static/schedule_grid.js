/* OGK 7x48 Schedule Grid controller (vanilla ES6, self-hosted, zero CDN).
 * Bit layout matches ogk_core.domain.schedule.Schedule: 42 bytes (336 bits), MSB-first per byte.
 * Owner: SV-UI · Task: T-025
 */
(() => {
  "use strict";

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function encodeGridToB64(cells) {
    const bytes = new Uint8Array(42);
    for (const btn of cells) {
      const day = Number(btn.dataset.day);
      const slot = Number(btn.dataset.slot);
      if (btn.getAttribute("aria-pressed") === "true") {
        const idx = day * 48 + slot;
        bytes[idx >> 3] |= 1 << (7 - (idx & 7));
      }
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  }

  function bindSchedulePanel(panel) {
    if (!panel || panel.dataset.bound === "1") return;
    panel.dataset.bound = "1";

    const cells = Array.from(panel.querySelectorAll(".sched-cell"));
    const weekdayInput = panel.querySelector('input[name="weekday_b64"]');
    const weekendInput = panel.querySelector('input[name="weekend_b64"]');
    const form = panel.querySelector("form[data-schedule-form]");

    const syncHidden = () => {
      const b64 = encodeGridToB64(cells);
      if (weekdayInput) weekdayInput.value = b64;
      if (weekendInput) weekendInput.value = b64;
    };

    const setCell = (btn, open) => {
      btn.setAttribute("aria-pressed", open ? "true" : "false");
    };

    let painting = false;
    let paintValue = true;

    for (const btn of cells) {
      btn.addEventListener("pointerdown", (ev) => {
        ev.preventDefault();
        painting = true;
        paintValue = btn.getAttribute("aria-pressed") !== "true";
        setCell(btn, paintValue);
        syncHidden();
      });
      btn.addEventListener("pointerenter", () => {
        if (!painting) return;
        setCell(btn, paintValue);
        syncHidden();
      });
      btn.addEventListener("keydown", (ev) => {
        if (ev.key === " " || ev.key === "Enter") {
          ev.preventDefault();
          setCell(btn, btn.getAttribute("aria-pressed") !== "true");
          syncHidden();
        }
      });
    }

    window.addEventListener("pointerup", () => {
      painting = false;
    });

    panel.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = btn.dataset.preset;
        if (preset === "night") {
          cells.forEach((c) => {
            const slot = Number(c.dataset.slot);
            setCell(c, slot >= 12 && slot < 44); // 06:00..22:00 open
          });
        } else if (preset === "open_all") {
          cells.forEach((c) => setCell(c, true));
        } else if (preset === "close_all") {
          cells.forEach((c) => setCell(c, false));
        } else if (preset === "copy_mon") {
          const mon = new Map();
          cells.forEach((c) => {
            if (Number(c.dataset.day) === 0) mon.set(Number(c.dataset.slot), c.getAttribute("aria-pressed") === "true");
          });
          cells.forEach((c) => {
            const d = Number(c.dataset.day);
            if (d >= 1 && d <= 4) setCell(c, Boolean(mon.get(Number(c.dataset.slot))));
          });
        }
        syncHidden();
      });
    });

    if (form && typeof window.htmx === "undefined") {
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        syncHidden();
        const url = form.getAttribute("hx-post") || form.getAttribute("action") || window.location.href;
        const body = new URLSearchParams(new FormData(form));
        const resp = await fetch(url, {
          method: "POST",
          headers: { "X-CSRF-Token": csrfToken(), "HX-Request": "true" },
          body,
        });
        const html = await resp.text();
        panel.outerHTML = html;
        bindSchedulePanel(document.getElementById("schedule-panel"));
      });
    }
  }

  document.addEventListener("htmx:configRequest", (ev) => {
    const token = csrfToken();
    if (token) ev.detail.headers["X-CSRF-Token"] = token;
  });

  document.addEventListener("htmx:afterSwap", () => {
    bindSchedulePanel(document.getElementById("schedule-panel"));
  });

  document.addEventListener("DOMContentLoaded", () => {
    bindSchedulePanel(document.getElementById("schedule-panel"));
  });
})();
