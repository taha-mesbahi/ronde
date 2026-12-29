// Puts the site together in dist/: one full page per language, and what search engines and language models read.
// It needs Node and nothing else.
import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import llms from "./src/llms.mjs";
import guidePage, { filled } from "./src/guide.mjs";
import page, { missing } from "./src/page.mjs";
import { HOMES, SITE, home } from "./src/parts.mjs";

const base = process.env.BASE ?? "/ronde/", read = (path) => readFileSync(path, "utf8");
// French keeps a space before some signs, and that space must never end a line.
const tidy = { fr: (text) => text.replace(/ ([?!:;»%])/g, "\u00a0$1").replace(/« /g, "«\u00a0").replace(/(\d) (?=\d{3}\b)/g, "$1\u00a0") };
const texts = (folder, code) => JSON.parse((tidy[code] ?? String)(read(`src/${folder}/${code}.json`)));
const all = Object.keys(HOMES).map((code) => ({ code, t: texts("i18n", code), guides: texts("guides", code) }));
const shape = (value) => (Array.isArray(value) ? value.map(shape) : value && typeof value === "object" ? Object.fromEntries(Object.entries(value).sort().map(([k, v]) => [k, shape(v)])) : 0);
for (const folder of ["t", "guides"]) for (const one of all) if (JSON.stringify(shape(one[folder])) !== JSON.stringify(shape(all[0][folder]))) throw new Error(`${one.code}.json does not have the same ${folder === "t" ? "texts" : "guides"} as en.json`);

// One drawing for the app and for the site: the icons come from the app's own code.
const icons = Object.fromEntries([...read("../src/page/icons.rs").matchAll(/\(\s*"([a-z-]+)",\s*r#"([\s\S]*?)"#,?\s*\)/g)].map(([, name, path]) => [name, path]));
const art = read("../assets/icon.svg"), version = read("../Cargo.toml").match(/^version = "(.+)"/m)[1], bench = JSON.parse(read("../bench/results.json"));

/** The day of the last commit that touched the site: the only honest "last modified". */
function lastChange() {
  const written = "2026-12-24";
  try { return execSync("git log -1 --format=%cs -- . ../bench/results.json", { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() || written; } catch { return written; }
}
const date = lastChange();

// The figures of the guides are those that were measured, written the way each language writes them.
const paths = Object.fromEntries(all[0].guides.map(({ id }, i) => [id, Object.fromEntries(all.map(({ code, guides }) => [code, `${home(code)}${guides[i].slug}/`]))]));
for (const one of all) {
  const number = (n) => n.toLocaleString(one.code === "fr" ? "fr" : "en", { maximumFractionDigits: 1 }), { folder, seconds, archives } = bench;
  const figures = { mb: folder.megabytes, clamav: number(seconds.clamav), ronde: number(seconds.ronde), made: archives.made, clamavFound: archives.found.clamav, rondeFound: archives.found.ronde };
  one.guides = one.guides.map((guide) => filled(guide, figures));
}

rmSync("dist", { recursive: true, force: true });
mkdirSync("dist");
for (const file of ["site.css", "site.js", "lang.js"]) cpSync(`src/${file}`, `dist/${file}`);
for (const folder of ["fonts", "shots", "social"]) cpSync(`src/${folder}`, `dist/${folder}`, { recursive: true });
cpSync("src/icon.png", "dist/icon.png");
// A new version of a script or a style has a new address, so that nobody mixes an old one with a new page.
const tag = createHash("sha256").update(read("src/site.css")).update(read("src/site.js")).update(read("src/lang.js")).digest("hex").slice(0, 10);

for (const { code, t, guides } of all) {
  const shared = { code, t, all, base, date, tag, icons, guides, paths };
  mkdirSync(`dist/${home(code)}`, { recursive: true });
  writeFileSync(`dist/${home(code)}index.html`, page({ ...shared, version, bench, art }));
  for (const guide of guides) {
    mkdirSync(`dist/${paths[guide.id][code]}`);
    writeFileSync(`dist/${paths[guide.id][code]}index.html`, guidePage({ ...shared, guide }));
  }
}
writeFileSync("dist/404.html", missing({ all, base, tag, icons, guides: all[0].guides, paths }));
writeFileSync("dist/llms.txt", llms(all[0].t, { version, bench, all, date, guides: all[0].guides, paths }));

// The map for search engines: every page, its translations, and the pictures it shows
const image = (name) => `<image:image><image:loc>${SITE}shots/${name}.webp</image:loc></image:image>`;
const links = (path) => [...Object.entries(path), ["x-default", path.en]].map(([code, to]) => `<xhtml:link rel="alternate" hreflang="${code}" href="${SITE}${to}"/>`).join("");
const entry = (path, code, more = "") => `<url><loc>${SITE}${path[code]}</loc><lastmod>${date}</lastmod>${links(path)}${more}</url>`;
writeFileSync("dist/sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">
${all.flatMap(({ code }) => [entry(HOMES, code, image(`overview-${code === "fr" ? "fr" : "en"}`)), ...Object.values(paths).map((path) => entry(path, code))]).join("\n")}
</urlset>
`);
// Proves to Bing, Yandex and the others that indexnow.mjs speaks for this site. It is public by design.
const KEY = "5e3cc6b2554d7d40f9f4432d368a5053"; // gitleaks:allow
writeFileSync(`dist/${KEY}.txt`, KEY);
// The same for Google Search Console: the proof is the one of the author's other site.
cpSync("src/google41c2ff71a59b8192.html", "dist/google41c2ff71a59b8192.html");
console.log(`${all.length} languages, ${all[0].guides.length} guides in each, version ${version}`);
