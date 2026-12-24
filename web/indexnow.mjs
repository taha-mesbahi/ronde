// Tells the search engines that share IndexNow (Bing, Yandex, Naver, Seznam and others) that the pages changed.
// Google does not take part: it reads the sitemap. https://www.indexnow.org/documentation
import { readFileSync, readdirSync } from "node:fs";

const SITE = "https://taha-mesbahi.github.io/ronde/";
const key = readdirSync("dist").find((name) => /^[0-9a-f]{32}\.txt$/.test(name)).slice(0, -4);
const urlList = [...readFileSync("dist/sitemap.xml", "utf8").matchAll(/<loc>(.+?)<\/loc>/g)].map(([, url]) => url);
const answer = await fetch("https://api.indexnow.org/indexnow", {
  method: "POST",
  headers: { "Content-Type": "application/json; charset=utf-8" },
  body: JSON.stringify({ host: new URL(SITE).host, key, keyLocation: `${SITE}${key}.txt`, urlList }),
});
console.log(`${process.env.GITHUB_ACTIONS ? "::notice::" : ""}${urlList.length} pages, answer ${answer.status} ${answer.statusText}`);
if (answer.status >= 400) process.exitCode = 1;
