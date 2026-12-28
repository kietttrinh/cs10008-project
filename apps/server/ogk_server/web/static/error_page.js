/* OGK error page: shows "Go back" when there is a page to go back to.
 * Owner: SV-UI · Task: T-118
 */
(() => {
  const button = document.querySelector("[data-go-back]");
  if (!button || window.history.length < 2) return;
  button.hidden = false;
  button.addEventListener("click", () => window.history.back());
})();
