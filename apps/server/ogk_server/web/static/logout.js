/* OGK Dashboard sign out: deletes the session on the server, then opens the login page.
 * Owner: SV-UI · Task: T-104
 */
(() => {
  const button = document.querySelector("[data-logout]");
  if (!button) return;
  button.addEventListener("click", async () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    button.disabled = true;
    try {
      const resp = await fetch("/api/v1/auth/logout", {
        method: "POST",
        headers: { "X-CSRF-Token": meta ? meta.getAttribute("content") || "" : "" },
        signal: AbortSignal.timeout(10000),
      });
      if (resp.ok || resp.status === 401) {
        window.location.replace("/login");
        return;
      }
    } catch {
      /* still signed in: say so below */
    }
    button.disabled = false;
    window.alert(button.dataset.errNetwork || "");
  });
})();
