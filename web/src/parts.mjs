// What every page of the site shares: the head, the header and the footer.
export const SITE = "https://taha-mesbahi.github.io/ronde/";
export const CODE = "https://github.com/taha-mesbahi/ronde";
export const RELEASE = `${CODE}/releases/latest`;
export const AUTHOR = { "@type": "Person", name: "Taha Mesbahi", url: "https://github.com/taha-mesbahi", sameAs: ["https://github.com/taha-mesbahi"] };
export const esc = (text) => String(text).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
export const home = (code) => (code === "en" ? "" : `${code}/`);
/** The address of the first page in each language. A guide has its own. */
export const HOMES = Object.fromEntries(["en", "fr", "ar"].map((code) => [code, home(code)]));
export const fill = (text, values) => text.replace(/\{(\w+)\}/g, (all, key) => values[key] ?? all);
const LOCALE = { en: "en_US", fr: "fr_FR", ar: "ar_AR" };

export const icon = (name) => `<svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><use href="#i-${name}"/></svg>`;

/** The round and its lamp. On the site, the lamp shows how far the reader has come. */
export const emblem = `<svg class="emblem" viewBox="0 0 100 100" aria-hidden="true"><circle class="track" cx="50" cy="50" r="38"/><g transform="rotate(-45 50 50)"><circle class="trail" cx="50" cy="50" r="38" pathLength="100" stroke-dasharray="0 100"/><circle class="lamp" cx="88" cy="50" r="10"/></g><path class="keyhole" d="M50 34a9 9 0 0 1 4.500 16.800L58 65a2 2 0 0 1-2 2.500H44A2 2 0 0 1 42 65l3.500-14.200A9 9 0 0 1 50 34z"/></svg>`.replace(/(\.\d)0+(?=\D)/g, "$1");

export function head({ code, title, description, all, base, tag, data, index = true, path = HOMES, type = "website" }) {
  const url = SITE + path[code], rtl = code === "ar";
  return `<!doctype html>
<html lang="${code}"${rtl ? ' dir="rtl"' : ""}${index && !path[code] ? ` data-languages="${all.map((l) => l.code).join(" ")}"` : ""}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'">
<meta name="referrer" content="no-referrer">
<script src="${base}lang.js?v=${tag}"></script>
<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
${index ? `<link rel="canonical" href="${url}">
${all.map((l) => `<link rel="alternate" hreflang="${l.code}" href="${SITE}${path[l.code]}">`).join("\n")}
<link rel="alternate" hreflang="x-default" href="${SITE}${path.en}">
<meta name="robots" content="index, follow, max-image-preview:large, max-snippet:-1">
<meta name="author" content="Taha Mesbahi">
<meta property="og:type" content="${type}">
<meta property="og:site_name" content="Ronde">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${SITE}social/${code}.jpg">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(title)}">
<meta property="og:locale" content="${LOCALE[code]}">
${all.filter((l) => l.code !== code).map((l) => `<meta property="og:locale:alternate" content="${LOCALE[l.code]}">`).join("\n")}
<meta name="twitter:card" content="summary_large_image">` : '<meta name="robots" content="noindex">'}
<meta name="theme-color" content="#2a3594">
<link rel="icon" href="${base}icon.png">
<link rel="apple-touch-icon" href="${base}icon.png">
<link rel="preload" href="${base}fonts/readex-pro${rtl ? "-arabic" : ""}.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${base}site.css?v=${tag}">
${data ? `<script type="application/ld+json">${JSON.stringify(data).replace(/</g, "\\u003c")}</script>\n` : ""}</head>`;
}

export function top({ code, t, all, base, icons, here = "", path = HOMES }) {
  const used = ["files", "programs", "system", "spyware", "quarantine", "pause", "copies", "network", "watchman", "behaviour", "traps", "sites", "search", "check", "ai", "done", "minus"];
  return `<body>
<svg class="defs" width="0" height="0" aria-hidden="true"><defs>${used.map((name) => `<symbol id="i-${name}" viewBox="0 0 24 24">${icons[name]}</symbol>`).join("")}</defs></svg>
<a class="skip" href="#content">${esc(t.skip)}</a>
<header class="top">
  <a class="brand" href="${base}${home(code)}">${emblem}Ronde</a>
  <nav aria-label="Ronde"><a href="${here}#watch">${esc(t.nav.watch)}</a><a href="${here}#why">${esc(t.nav.why)}</a><a href="${here}#measured">${esc(t.nav.measured)}</a><a href="${here}#faq">${esc(t.nav.faq)}</a></nav>
  <details class="languages"><summary aria-label="${esc(t.language)}: ${t.name}">${t.name}</summary><div>${all.map((l) => `<a href="${base}${path[l.code]}" hreflang="${l.code}" lang="${l.code}"${l.code === code ? ' aria-current="page"' : ""}>${l.t.name}</a>`).join("")}</div></details>
  <a class="button small" href="${here}#get">${esc(t.nav.download)}</a>
</header>
`;
}

export const foot = ({ code, t, all, base, tag, path = HOMES, guides, paths }) => `<footer>
  <p>${esc(t.footer.by)} <a href="https://github.com/taha-mesbahi" rel="author">Taha Mesbahi</a></p>
  <p>${esc(t.footer.name)}</p>
  <nav aria-label="${esc(t.guides.h2)}">${guides.map((guide) => `<a href="${base}${paths[guide.id][code]}">${esc(guide.h1)}</a>`).join("")}</nav>
  <nav aria-label="${esc(t.language)}">${all.map((l) => `<a href="${base}${path[l.code]}" hreflang="${l.code}" lang="${l.code}">${l.t.name}</a>`).join("")}</nav>
  <nav aria-label="GitHub"><a href="${CODE}">GitHub</a><a href="${CODE}/blob/main/SECURITY.md">${esc(t.footer.security)}</a><a href="${CODE}/blob/main/LICENSE">GPL-3.0</a><a href="${base}llms.txt">llms.txt</a></nav>
</footer>
<script src="${base}site.js?v=${tag}" defer></script>
</body>
</html>
`;
