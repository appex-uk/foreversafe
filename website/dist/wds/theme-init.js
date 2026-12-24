/**
 * WDS theme bootstrap. Load it as a blocking classic script in <head>, before
 * wds.css, so a saved dark/light choice is applied before first paint:
 *
 *   <script src="/wds/theme-init.js"></script>
 *
 * It is an external file rather than an inline snippet so it also works under a
 * strict Content-Security-Policy (no 'unsafe-inline' scripts).
 */
(() => {
  const saved = localStorage.getItem("wds-theme");
  if (saved) document.documentElement.setAttribute("data-wds-theme", saved);
})();
