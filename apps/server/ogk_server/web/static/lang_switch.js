/* OGK Dashboard runtime language toggle — self-hosted progressive enhancement.
 * Owner: SV-UI · Task: T-072
 */
(() => {
  const form = document.querySelector("[data-lang-form]");
  if (!form) return;

  let bypassing = false;

  function fallbackSubmit(submitter) {
    bypassing = true;
    if (typeof form.requestSubmit === "function") {
      form.requestSubmit(submitter);
      return;
    }
    const hidden = document.createElement("input");
    hidden.type = "hidden";
    hidden.name = "locale";
    hidden.value = submitter.value;
    form.appendChild(hidden);
    form.submit();
  }

  form.addEventListener("submit", async (ev) => {
    if (bypassing) return;
    const submitter = ev.submitter;
    if (!submitter || submitter.name !== "locale") return;
    ev.preventDefault();

    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
    const csrf = csrfMeta ? csrfMeta.getAttribute("content") || "" : "";
    const body = new FormData(form);
    body.set("locale", submitter.value);

    try {
      const resp = await fetch(form.getAttribute("action") || "/web/prefs/locale", {
        method: "POST",
        headers: { "X-CSRF-Token": csrf, "X-Requested-With": "fetch" },
        body,
      });
      if (resp.status === 403) {
        window.location.reload();
        return;
      }
      if (resp.status === 429) return; // a native form post would replace the page with a raw error
      if (!resp.ok) {
        fallbackSubmit(submitter);
        return;
      }
      const changed = new CustomEvent("ogk:lang-changed", { cancelable: true });
      if (!document.dispatchEvent(changed)) return; // a link page reloads itself, keeping its token
      const next = new URL(window.location.href);
      next.searchParams.delete("lang");
      window.location.replace(next.pathname + next.search + next.hash);
    } catch {
      fallbackSubmit(submitter);
    }
  });
})();
