import { theme } from "/wds/wds.js";

const toggle = document.querySelector("[data-theme-toggle]");
if (toggle) {
  toggle.addEventListener("click", () => theme.toggle());
}
