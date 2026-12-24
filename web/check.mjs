// Reads the built site the way a search engine does, and fails on anything that would confuse one.
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const SITE = "https://taha-mesbahi.github.io/ronde/", BASE = "/ronde/", problems = [];
const files = readdirSync("dist", { recursive: true }).filter((f) => f.endsWith("index.html")).map((f) => f.replaceAll("\\", "/"));
const pages = Object.fromEntries(files.map((f) => [SITE + f.slice(0, -"index.html".length), readFileSync(join("dist", f), "utf8")]));
const all = (html, pattern) => [...html.matchAll(pattern)].map((m) => m.slice(1));
const wide = (text) => [...text.replace(/&\w+;/g, "x")].reduce((n, c) => n + (c > "\u2e80" ? 2 : 1), 0);
const titles = {}, descriptions = {};
for (const [url, html] of Object.entries(pages)) {
  const bad = (what) => problems.push(`${url} ${what}`);
  const [title] = all(html, /<title>(.*?)<\/title>/g)[0], [description] = all(html, /<meta name="description" content="(.*?)">/g)[0];
  if (wide(title) > 62) bad(`title is ${wide(title)} wide`);
  if (wide(description) < 90 || wide(description) > 165) bad(`description is ${wide(description)} wide`);
  if (titles[title]) bad(`has the title of ${titles[title]}`);
  if (descriptions[description]) bad(`has the description of ${descriptions[description]}`);
  titles[title] = descriptions[description] = url;
  const [canonical] = all(html, /<link rel="canonical" href="(.*?)">/g).flat();
  if (canonical !== url) bad(`says its address is ${canonical}`);
  // Two languages must name each other, or search engines ignore both.
  const versions = all(html, /<link rel="alternate" hreflang="(.*?)" href="(.*?)">/g);
  if (!versions.some(([, to]) => to === url)) bad("does not name itself among its translations");
  for (const [code, to] of versions) {
    if (!pages[to]) bad(`names a ${code} translation that does not exist: ${to}`);
    else if (!pages[to].includes(`href="${url}"`)) bad(`is not named back by ${to}`);
  }
  if (all(html, /(<h1)/g).length !== 1) bad("does not have one main heading");
  const levels = all(html, /<h([1-6])/g).map(([n]) => +n);
  levels.forEach((n, i) => { if (i && n > levels[i - 1] + 1) bad(`jumps from heading ${levels[i - 1]} to ${n}`); });
  for (const [json] of all(html, /<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) JSON.parse(json);
  for (const [tag] of all(html, /(<img [^>]*>)/g)) if (!/alt="[^"]+"/.test(tag) || !/width=/.test(tag)) bad(`has a picture without words or size: ${tag.slice(0, 80)}`);
  for (const [to] of all(html, /(?:href|src|srcset|content)="((?:\/ronde\/|https:\/\/taha-mesbahi\.github\.io\/ronde\/)[^"]*)"/g)) for (const part of to.split(", ")) {
    const [path, anchor] = part.split(" ")[0].replace(SITE, BASE).split("?")[0].split("#");
    const file = join("dist", path.slice(BASE.length) || ".", path.endsWith("/") ? "index.html" : "");
    if (!existsSync(file)) bad(`links to ${path}, which does not exist`);
    else if (anchor && !readFileSync(file, "utf8").includes(`id="${anchor}"`)) bad(`links to #${anchor}, which does not exist`);
  }
  for (const [anchor] of all(html, /href="#([^"]+)"/g)) if (!html.includes(`id="${anchor}"`)) bad(`links to #${anchor}, which does not exist`);
}
const mapped = all(readFileSync("dist/sitemap.xml", "utf8"), /<loc>(.+?)<\/loc>/g).flat();
for (const url of Object.keys(pages)) if (!mapped.includes(url)) problems.push(`${url} is not in the sitemap`);
for (const url of mapped) if (!pages[url]) problems.push(`the sitemap names ${url}, which does not exist`);
console.log(problems.length ? problems.join("\n") : `${files.length} pages, nothing to repair`);
if (problems.length) process.exitCode = 1;
