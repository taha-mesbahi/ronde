// Runs before anything is drawn. The first page of the site, and only that one, goes to the language of the
// device. A language chosen by hand wins, and is remembered on this device only.
(() => {
  "use strict";
  const NAME = "ronde-language", html = document.documentElement;
  let chosen;
  try { chosen = localStorage.getItem(NAME); } catch { /* Refused by the browser: the device decides. */ }
  addEventListener("click", (event) => {
    const link = event.target.closest?.("a[hreflang]");
    if (link) try { localStorage.setItem(NAME, link.hreflang); } catch { /* Nothing is remembered. */ }
  });
  if (!html.dataset.languages) return;
  const known = html.dataset.languages.split(" ");
  const ours = (tag) => known.find((code) => tag.toLowerCase().split("-")[0] === code);
  const want = known.includes(chosen) ? chosen : (navigator.languages ?? [navigator.language]).map(ours).find(Boolean);
  if (want && want !== html.lang) location.replace(`${want}/${location.search}${location.hash}`);
})();
