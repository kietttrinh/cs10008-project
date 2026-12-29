/* Opens the Terms of Use and Privacy Terms dialogs of /register. Self-hosted, zero CDN.
 * Owner: SV-UI · Task: T-121
 */
(() => {
  "use strict";

  document.querySelectorAll("dialog.legal-dialog").forEach((dialog) => {
    dialog.querySelector("[data-dialog-close]")?.addEventListener("click", () => dialog.close());
    dialog.addEventListener("click", (ev) => {
      if (ev.target === dialog) dialog.close(); // a click on the backdrop
    });
  });

  document.querySelectorAll("[data-dialog-open]").forEach((opener) => {
    const dialog = document.getElementById(opener.dataset.dialogOpen);
    if (!dialog) return;
    opener.addEventListener("click", () => {
      dialog.showModal();
      const body = dialog.querySelector(".legal-body");
      if (body) body.scrollTop = 0;
    });
  });
})();
