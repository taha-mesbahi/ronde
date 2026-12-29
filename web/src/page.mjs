// The page, for one language. Everything a visitor or a machine reads is here as plain HTML; the script only moves it.
import { cards } from "./guide.mjs";
import { AUTHOR, CODE, RELEASE, SITE, emblem, esc, fill, foot, head, home, icon, top } from "./parts.mjs";

export const SOURCES = [
  "https://www.eset.com/blog/en/home-topics/device-protection/can-macs-get-viruses/",
  "https://objective-see.org/blog/blog_0x84.html",
  "https://www.bitdefender.com/en-us/blog/hotforsecurity/macos-threat-report-2026-browser-attacks",
];
const COURT = "https://9to5mac.com/2021/05/19/craig-federighi-mac-malware-problem/";
const AREAS = ["files", "programs", "system", "spyware"], NIGHT = ["quarantine", "pause", "traps", "copies", "network", "watchman"], ADDS = ["files", "behaviour", "traps", "sites", "copies", "network"], DECIDE = ["search", "check", "ai"];

/** The same sky on every build: stars placed by a small fixed sum, never by chance. */
function stars() {
  let seed = 7;
  const next = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  return `<svg class="stars" viewBox="0 0 1440 1100" preserveAspectRatio="xMidYMid slice" aria-hidden="true">${Array.from({ length: 90 }, () => `<circle cx="${(next() * 1440).toFixed(0)}" cy="${(next() * 1100).toFixed(0)}" r="${(0.7 + next() ** 3 * 1.9).toFixed(1)}" opacity="${(0.25 + next() * 0.6).toFixed(2)}"/>`).join("")}</svg>`;
}

/** Two bars that take the length of what was measured. The first one is Ronde's. */
function bars(title, better, rows, most) {
  return `<figure class="bars"><figcaption><h3>${esc(title)}</h3><span>${esc(better)}</span></figcaption><dl>${rows
    .map(([name, value, label]) => `<div><dt><bdi>${name}</bdi></dt><dd><svg viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true"><rect width="${Math.max((value / most) * 100, 1.2).toFixed(1)}" height="10"/></svg><b><bdi dir="ltr">${label}</bdi></b></dd></div>`).join("")}</dl></figure>`;
}

export default function page({ code, t, all, base, version, bench, date, tag, icons, art, guides, paths }) {
  const url = SITE + home(code), shot = code === "fr" ? "fr" : "en";
  const seconds = (n) => `${n.toLocaleString(code === "fr" ? "fr" : "en", { minimumFractionDigits: 1, maximumFractionDigits: 1 })} s`;
  const { folder, seconds: took, archives } = bench;
  const data = [
    { "@context": "https://schema.org", "@type": "WebSite", "@id": `${SITE}#site`, name: "Ronde", url: SITE, inLanguage: all.map((l) => l.code), publisher: AUTHOR },
    {
      "@context": "https://schema.org", "@type": "SoftwareApplication", "@id": `${SITE}#app`, name: "Ronde", url, description: t.description,
      applicationCategory: "SecurityApplication", applicationSubCategory: "Antivirus", operatingSystem: "macOS 14 or later, Apple silicon", softwareVersion: version,
      isAccessibleForFree: true, offers: { "@type": "Offer", price: "0", priceCurrency: "EUR" }, downloadUrl: RELEASE, releaseNotes: `${CODE}/releases`,
      license: "https://www.gnu.org/licenses/gpl-3.0.html", image: `${SITE}icon.png`, sameAs: [CODE], screenshot: [`${SITE}shots/overview-${shot}.webp`],
      featureList: [...t.questions.items.map((i) => i.p), ...t.adds.items.map((i) => i.h3)], author: AUTHOR, inLanguage: ["en", "fr"], dateModified: date,
    },
    { "@context": "https://schema.org", "@type": "FAQPage", inLanguage: code, mainEntity: t.faq.items.map(({ q, a }) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a } })) },
  ];
  // The ids inside the drawing are its own. Its square is hidden by the style, so that the lamp lights the page itself.
  return `${head({ code, title: t.title, description: t.description, all, base, tag, data })}
${top({ code, t, all, base, icons })}
<main id="content">
<div class="night">
<section class="hero">
  <div class="art" aria-hidden="true">${art.replace(/<svg [^>]*>/, '<svg viewBox="150 150 724 724">')}</div>
  <div class="say">
    <h1>${esc(t.hero.h1)}</h1>
    <p class="lead">${esc(t.hero.lead)}</p>
    <p class="acts"><a class="button" href="${RELEASE}">${esc(t.hero.cta)}</a><a class="button soft" href="${CODE}">${esc(t.hero.code)}</a></p>
    <p class="quiet">${esc(t.hero.note)}</p>
  </div>
  <div class="stage"><img class="window" src="${base}shots/overview-${shot}.webp" srcset="${base}shots/overview-${shot}-small.webp 1180w, ${base}shots/overview-${shot}.webp 2360w" sizes="(max-width: 1180px) 94vw, 1100px" width="1180" height="800" alt="${esc(t.hero.alt)}" fetchpriority="high" decoding="async"></div>
</section>

<section class="questions" id="watch">
  <div class="text"><h2>${esc(t.questions.h2)}</h2><p>${esc(t.questions.p)}</p></div>
  <div class="doors">
    <div class="walk-round" aria-hidden="true">${emblem}<div class="signs">${AREAS.map(icon).join("")}</div></div>
    <ul>${t.questions.items.map((item, i) => `<li>${icon(AREAS[i])}<div><h3>${esc(item.h3)}</h3><p>${esc(item.p)}</p></div></li>`).join("")}</ul>
  </div>
  <p class="honest">${icon("minus")}<span>${esc(t.questions.honest)}</span></p>
</section>

<section class="hours">
  ${stars()}
  <div class="text"><h2>${esc(t.night.h2)}</h2><p>${esc(t.night.p)}</p></div>
  <ol id="hours">${t.night.items.map((item, i) => `<li><time datetime="${item.time}"><bdi dir="ltr">${item.time}</bdi></time>${icon(NIGHT[i])}<div><h3>${esc(item.h3)}</h3><p>${esc(item.p)}</p></div></li>`).join("")}</ol>
</section>
</div>
<div class="dawn" aria-hidden="true"><i class="sun"></i><i class="horizon"></i></div>

<div class="day">
<section class="why" id="why">
  <h2>${esc(t.why.h2)}</h2>
  <ul>${t.why.facts.map((fact, i) => `<li><strong><bdi>${esc(fact.figure)}</bdi></strong><p>${esc(fact.p)}</p><a href="${SOURCES[i]}">${esc(fact.source)}</a></li>`).join("")}</ul>
  <p>${esc(t.why.apple)} <a href="${COURT}">${esc(t.why.quote)}</a>.</p>
</section>

<section class="adds">
  <div class="text"><h2>${esc(t.adds.h2)}</h2><p>${esc(t.adds.p)}</p></div>
  <ul>${t.adds.items.map((item, i) => `<li>${icon(ADDS[i])}<div><h3>${esc(item.h3)}</h3><p>${esc(item.p)}</p></div></li>`).join("")}</ul>
</section>

<section class="measured" id="measured">
  <div class="text"><h2>${esc(t.measured.h2)}</h2><p>${esc(t.measured.p)}</p></div>
  <div class="pair">
    ${bars(fill(t.measured.speed, { mb: folder.megabytes }), t.measured.shorter, [["Ronde", took.ronde, seconds(took.ronde)], ["ClamAV", took.clamav, seconds(took.clamav)]], took.clamav)}
    ${bars(fill(t.measured.hidden, { n: archives.made }), t.measured.longer, [["Ronde", archives.found.ronde, `${archives.found.ronde}/${archives.made}`], ["ClamAV", archives.found.clamav, `${archives.found.clamav}/${archives.made}`]], archives.made)}
  </div>
  <ul class="plain">${t.measured.more.map((line) => `<li>${esc(line)}</li>`).join("")}</ul>
  <p class="quiet">${esc(t.measured.note)} <a href="${CODE}/blob/main/bench/bench.py">${esc(t.measured.link)}</a></p>
</section>

<section class="decide">
  <h2>${esc(t.decide.h2)}</h2>
  <ol class="line">${t.decide.steps.map((step, i) => `<li>${icon(DECIDE[i])}<h3>${esc(step.h3)}</h3><p>${esc(step.p)}</p></li>`).join("")}</ol>
</section>

<section class="limits" id="limits">
  <h2>${esc(t.limits.h2)}</h2>
  <ul class="plain">${t.limits.items.map((line) => `<li>${esc(line)}</li>`).join("")}</ul>
</section>

<section class="faq" id="faq">
  <h2>${esc(t.faq.h2)}</h2>
  <div>${t.faq.items.map(({ q, a }, i) => `<details${i ? "" : " open"}><summary><h3>${esc(q)}</h3></summary><p>${esc(a)}</p></details>`).join("")}</div>
</section>

<section class="guides" id="guides">
  <div class="text"><h2>${esc(t.guides.h2)}</h2><p>${esc(t.guides.p)}</p></div>
  ${cards(guides, { base, code, paths })}
</section>

<section class="get" id="get">
  <div class="text"><h2>${esc(t.get.h2)}</h2><p>${esc(fill(t.get.p, { version }))}</p><p class="acts"><a class="button" href="${RELEASE}">${esc(t.hero.cta)}</a></p></div>
  <ol>${t.get.steps.map((step, i) => `<li><div><h3>${esc(step.h3)}</h3><p>${esc(step.p)}</p>${i === 2 ? '<pre dir="ltr">brew install clamav</pre>' : ""}</div></li>`).join("")}</ol>
</section>
</div>
</main>
${foot({ code, t, all, base, tag, guides, paths })}`;
}

export function missing({ all, base, tag, icons, guides, paths }) {
  const { t } = all[0];
  return `${head({ code: "en", title: `${t.missing.title} | Ronde`, description: t.description, all, base, tag, index: false })}
${top({ code: "en", t, all, base, icons, here: base })}
<main id="content"><div class="night alone"><section>${emblem}<h1>${esc(t.missing.h1)}</h1><p class="lead">${esc(t.missing.p)}</p><p class="acts"><a class="button" href="${base}">${esc(t.missing.back)}</a></p></section></div></main>
${foot({ code: "en", t, all, base, tag, guides, paths })}`;
}
