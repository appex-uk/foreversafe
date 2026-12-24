// A tiny hash router: each view is a <section data-view="name"> and the URL
// fragment "#/name" shows one of them. Later screens only add sections and links.

export function startRouter({ defaultView, onChange } = {}) {
  const views = [...document.querySelectorAll("[data-view]")];
  const links = [...document.querySelectorAll("[data-nav]")];
  const names = new Set(views.map((v) => v.dataset.view));

  const show = () => {
    const wanted = location.hash.replace(/^#\//, "");
    const name = names.has(wanted) ? wanted : defaultView;
    for (const v of views) v.hidden = v.dataset.view !== name;
    for (const a of links) {
      if (a.dataset.nav === name) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    document.title = `${views.find((v) => v.dataset.view === name)?.dataset.title ?? "ForeverSafe"} · ForeverSafe`;
    onChange?.(name);
  };
  addEventListener("hashchange", show);
  show();
}
