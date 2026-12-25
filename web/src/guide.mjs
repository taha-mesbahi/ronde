// One guide: a plain article that answers one question people type in a search engine.
import { AUTHOR, CODE, RELEASE, SITE, esc, fill, foot, head, home, icon, top } from "./parts.mjs";

const COMMAND = /\b(?:brew uninstall clamav|xprotect status)\b|\/(?:opt|usr)\/[\w/]+/g;

/** Where a link of the text goes: another guide, the first page, or another site. */
function address(to, { base, code, paths }) {
  if (to.startsWith("guide:")) return base + paths[to.slice(6)][code];
  if (to.startsWith("home:")) return base + home(code) + to.slice(5);
  return to;
}

/** The three signs a text may use: **strong**, `command` and [words](address). Everything else is plain. */
const words = (text, page) => esc(text)
  .replace(/`([^`]+)`/g, '<code dir="ltr">$1</code>')
  .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, to) => `<a href="${esc(address(to, page))}">${label}</a>`)
  .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
const command = (code) => `<pre dir="ltr" tabindex="0"><code>${esc(code)}</code></pre>`;

function block(part, page) {
  if (typeof part === "string") return `<p>${words(part, page)}</p>`;
  if (part.code) return command(part.code);
  if (part.list) return `<ul class="plain">${part.list.map((line) => `<li>${words(line, page)}</li>`).join("")}</ul>`;
  if (part.steps) return `<ol class="steps">${part.steps.map((step) => `<li><div><h3>${esc(step.h3)}</h3><p>${words(step.p, page)}</p>${step.code ? command(step.code) : ""}</div></li>`).join("")}</ol>`;
  const { head: names, rows } = part.table;
  return `<table><thead><tr>${names.map((name) => `<th scope="col">${esc(name)}</th>`).join("")}</tr></thead><tbody>${rows.map((row) => `<tr>${row.map((cell, i) => `<td data-label="${esc(names[i])}">${words(cell, page)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}

/** A guide with the measured figures in place of their names. */
export const filled = (guide, figures) => JSON.parse(fill(JSON.stringify(guide), figures));

export const cards = (guides, { base, code, paths }, tag = "h3") => `<ul class="cards">${guides
  .map((guide) => `<li><a href="${base}${paths[guide.id][code]}">${icon(guide.icon)}<${tag}>${esc(guide.h1)}</${tag}><p>${esc(guide.card)}</p></a></li>`).join("")}</ul>`;

export default function guidePage({ code, t, all, base, date, tag, icons, guide, guides, paths }) {
  const path = paths[guide.id], url = SITE + path[code], here = base + home(code), page = { base, code, paths };
  const day = new Intl.DateTimeFormat({ en: "en-GB", fr: "fr", ar: "ar-u-nu-latn" }[code], { dateStyle: "long", timeZone: "UTC" }).format(new Date(date));
  const plain = (text) => words(text, page).replace(/<[^>]+>/g, "");
  const data = [
    {
      "@context": "https://schema.org", "@type": "TechArticle", "@id": `${url}#article`, headline: guide.title, description: guide.description, url, inLanguage: code,
      abstract: guide.lead, author: AUTHOR, publisher: AUTHOR, datePublished: guide.published, dateModified: date, image: `${SITE}social/${code}.jpg`,
      isAccessibleForFree: true, isPartOf: { "@id": `${SITE}#site` }, about: { "@type": "OperatingSystem", name: "macOS" },
    },
    {
      "@context": "https://schema.org", "@type": "BreadcrumbList",
      itemListElement: [["Ronde", SITE + home(code)], [t.guides.h2, `${SITE}${home(code)}#guides`], [guide.h1, url]].map(([name, item], i) => ({ "@type": "ListItem", position: i + 1, name, item })),
    },
    { "@context": "https://schema.org", "@type": "FAQPage", inLanguage: code, mainEntity: guide.faq.map(({ q, a }) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: plain(a) } })) },
  ];
  const [before, after] = t.guides.about.split("{author}").map((text) => esc(fill(text, { date: day })));
  return `${head({ code, title: guide.title, description: guide.description, all, base, tag, data, path, type: "article" })}
${top({ code, t, all, base, icons, here, path })}
<main id="content" class="guide">
<div class="night"><header>
  <p class="way"><a href="${here}">Ronde</a><span aria-hidden="true">/</span><a href="${here}#guides">${esc(t.guides.h2)}</a></p>
  <h1>${esc(guide.h1)}</h1>
  <p class="lead">${words(guide.lead, page)}</p>
  <p class="quiet">${before}<a href="${AUTHOR.url}" rel="author">${AUTHOR.name}</a>${after.replace(esc(day), `<time datetime="${date}">${esc(day)}</time>`)}</p>
</header></div>
<article>
${guide.parts.map((part) => `<section><h2>${esc(part.h2)}</h2>${part.body.map((item) => block(item, page)).join("")}</section>`).join("\n")}
<section class="answers"><h2>${esc(t.guides.faq)}</h2>${guide.faq.map(({ q, a }) => `<h3>${esc(q)}</h3><p>${esc(a).replace(COMMAND, '<code dir="ltr">$&</code>')}</p>`).join("")}</section>
</article>
<aside class="offer"><div><h2>${esc(t.guides.try)}</h2><p>${esc(t.guides.tryp)}</p></div><p class="acts"><a class="button" href="${RELEASE}">${esc(t.hero.cta)}</a><a class="button soft" href="${CODE}">${esc(t.hero.code)}</a></p></aside>
<section class="more"><h2>${esc(t.guides.others)}</h2>${cards(guides.filter((other) => other.id !== guide.id), page)}</section>
</main>
${foot({ code, t, all, base, tag, path, guides, paths })}`;
}
