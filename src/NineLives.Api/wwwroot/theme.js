// Sets the colours before the page is drawn, so that nobody at night looks into a white flash. The choice is made in the
// account menu and stays in this browser.
(() => {
  "use strict";
  const key = "ninelives:theme";
  const system = window.matchMedia("(prefers-color-scheme: dark)");
  const chosen = () => {
    try { return window.localStorage.getItem(key) || "system"; } catch { return "system"; }
  };
  const apply = () => {
    const theme = chosen();
    document.documentElement.dataset.theme = theme === "system" ? (system.matches ? "dark" : "light") : theme;
  };
  apply();
  system.addEventListener("change", apply);
  // Another tab of the same browser
  window.addEventListener("storage", (evt) => { if (evt.key === key) apply(); });
  window.ninelivesTheme = {
    chosen,
    choose(theme) {
      try { window.localStorage.setItem(key, theme); } catch { /* Then it is only for this page */ }
      apply();
      if (chosen() !== theme && theme !== "system") document.documentElement.dataset.theme = theme;
    }
  };
})();
