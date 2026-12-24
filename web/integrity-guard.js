// Runs before everything else (a classic script, pinned in index.html). Any script, module or
// stylesheet that fails to load is reported on the page, and that includes one whose bytes do not
// match the hash pinned for it: the browser refuses it and fires an error event. If the page's code
// cannot be loaded exactly as published, the person is told not to enter a passphrase here.
(() => {
  const problems = [];

  function render() {
    const box = document.getElementById("integrity-failure");
    const list = document.getElementById("integrity-problems");
    if (!box || !list) return;
    list.replaceChildren(...problems.map((text) => Object.assign(document.createElement("li"), { textContent: text })));
    box.hidden = problems.length === 0;
  }

  function report(text) {
    if (!problems.includes(text)) problems.push(text);
    render();
  }

  addEventListener("error", (event) => {
    const t = event.target;
    if (!(t instanceof Element) || (t.tagName !== "SCRIPT" && t.tagName !== "LINK")) return;
    const url = t.src || t.href;
    if (url) report(`${new URL(url).pathname} did not load, or does not match the hash pinned for it.`);
  }, true);
  document.addEventListener("DOMContentLoaded", render);

  globalThis.foreversafeIntegrity = { report, problems };
})();
