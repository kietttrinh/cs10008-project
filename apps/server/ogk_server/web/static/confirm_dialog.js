/* OGK Dashboard confirm dialog: `await window.ogkConfirm(text, actionLabel)` is true only for the action button.
 * The native <dialog> of base.html brings the focus trap and Esc. Owner: SV-UI · Task: T-127
 */
(() => {
  "use strict";

  const dialog = document.querySelector("[data-confirm-dialog]");
  if (!dialog) return;

  window.ogkConfirm = (text, actionLabel) =>
    new Promise((resolve) => {
      // textContent only: the text holds names typed by people.
      dialog.querySelector("[data-confirm-text]").textContent = text;
      dialog.querySelector("[data-confirm-ok]").textContent = actionLabel;
      dialog.returnValue = ""; // Esc keeps the value of the last time
      dialog.addEventListener("close", () => resolve(dialog.returnValue === "ok"), { once: true });
      dialog.showModal();
    });
})();
