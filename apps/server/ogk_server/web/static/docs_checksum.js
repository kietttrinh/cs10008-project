/* OGK Documentation checksum modal: opens a popup dialog showing /download/OGK.zip.sha256 with one-click copy.
 * Owner: SV-UI · Task: T-073
 */
(() => {
  const openBtn = document.querySelector("[data-checksum-open]");
  const dialog = document.querySelector("[data-checksum-dialog]");
  if (!openBtn || !dialog) return;

  const statusEl = dialog.querySelector("[data-checksum-status]");
  const valueEl = dialog.querySelector("[data-checksum-value]");
  const copyBtn = dialog.querySelector("[data-checksum-copy]");
  const closeBtn = dialog.querySelector("[data-checksum-close]");
  const url = openBtn.dataset.checksumUrl || "/download/OGK.zip.sha256";
  if (!statusEl || !valueEl || !copyBtn || !closeBtn) return;

  let currentHash = "";
  let loaded = false;

  async function loadChecksum() {
    statusEl.textContent = statusEl.dataset.labelLoading || "";
    statusEl.hidden = false;
    valueEl.hidden = true;
    copyBtn.hidden = true;
    try {
      const resp = await fetch(url, { cache: "no-store" });
      if (!resp.ok) throw new Error("not_available");
      const text = (await resp.text()).trim();
      const match = text.match(/[0-9a-fA-F]{64}/);
      if (!match) throw new Error("invalid_format");
      currentHash = match[0].toLowerCase();
      loaded = true;
      valueEl.textContent = currentHash;
      statusEl.hidden = true;
      valueEl.hidden = false;
      copyBtn.hidden = false;
    } catch {
      statusEl.textContent = statusEl.dataset.labelUnavailable || "";
      statusEl.hidden = false;
    }
  }

  openBtn.addEventListener("click", () => {
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    if (!loaded) loadChecksum();
  });

  closeBtn.addEventListener("click", () => {
    if (typeof dialog.close === "function") dialog.close();
    else dialog.removeAttribute("open");
  });

  dialog.addEventListener("click", (ev) => {
    if (ev.target === dialog && typeof dialog.close === "function") dialog.close();
  });

  copyBtn.addEventListener("click", async () => {
    if (!currentHash) return;
    try {
      await navigator.clipboard.writeText(currentHash);
      copyBtn.textContent = copyBtn.dataset.labelCopied || "Copied";
      window.setTimeout(() => {
        copyBtn.textContent = copyBtn.dataset.labelCopy || "Copy";
      }, 2000);
    } catch {
      const range = document.createRange();
      range.selectNodeContents(valueEl);
      const sel = window.getSelection();
      if (sel) {
        sel.removeAllRanges();
        sel.addRange(range);
      }
    }
  });
})();
