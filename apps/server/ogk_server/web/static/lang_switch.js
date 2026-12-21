/* OGK Dashboard runtime language toggle — self-hosted progressive enhancement.
 * Owner: SV-UI · Task: T-072
 */
(() => {
  const form = document.querySelector("[data-lang-form]");
  if (!form) return;

  form.addEventListener("submit", async (ev) => {
    const submitter = ev.submitter;
    if (!submitter || submitter.name !== "locale") return;
    ev.preventDefault();

    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const csrf = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
    const body = new FormData(form);
    body.set("locale", submitter.value);

    try {
      const resp = await fetch(form.action, {
        method: "POST",
        headers: { "X-CSRF-Token": csrf, "X-Requested-With": "fetch" },
        body,
      });
      if (!resp.ok) {
        form.submit();
        return;
      }
      const next = new URL(window.location.href);
      next.searchParams.delete("lang");
      window.location.replace(next.pathname + next.search + next.hash);
    } catch {
      form.submit();
    }
  });
})();
