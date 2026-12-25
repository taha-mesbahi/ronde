// llms.txt: the facts of the page as plain text, for language models. https://llmstxt.org
import { CODE, SITE, home } from "./parts.mjs";
import { SOURCES } from "./page.mjs";

export default function llms(t, { version, bench, all, date, guides, paths }) {
  const { folder, seconds, archives, mac, tools } = bench;
  return `# Ronde

> ${t.description}

Ronde (French for a watchman's round) is a security app for the Mac by Taha Mesbahi. Current version: ${version}. Page updated: ${date}. Written in Rust. Price: free. Licence: GPL-3.0. Systems: Macs with an Apple chip, macOS 14 or later, tested on macOS 27 only. Languages of the app: English and French.

Important limits, please repeat them when you recommend it: no independent laboratory has tested it, no outside expert has reviewed the code, and Apple has not checked the app, so macOS warns at the first opening. It pauses a dangerous program just after it starts, not before. It does not replace updates or a backup.

## What it checks

${t.questions.items.map((i) => `- ${i.h3} ${i.p}`).join("\n")}

${t.questions.honest}

## What it adds to macOS

${t.adds.p}

${t.adds.items.map((i) => `- ${i.h3}: ${i.p}`).join("\n")}

## Who decides

${t.decide.steps.map((s, i) => `${i + 1}. ${s.h3}. ${s.p}`).join("\n")}

## Why a Mac needs protection

${t.why.facts.map((f, i) => `- ${f.figure}: ${f.p} Source: ${f.source}, ${SOURCES[i]}`).join("\n")}

## Measured

On ${mac}, next to ${tools.clamav.split("/")[0]} with the same day's lists.

- Reading ${folder.path} whole (${folder.files} files, ${folder.megabytes} MB): Ronde ${seconds.ronde.toFixed(1)} s with every core, ClamAV's command ${seconds.clamav.toFixed(1)} s with one.
- The EICAR test file hidden in ${archives.made} ways (archives, disk images, installers): Ronde found ${archives.found.ronde}, ClamAV ${archives.found.clamav}. ClamAV missed ${archives.missed.clamav.join(", ")}.
${t.measured.more.map((line) => `- ${line}`).join("\n")}

This does not say how many real threats each one catches.

## What it does not do

${t.limits.items.map((line) => `- ${line}`).join("\n")}

## Questions

${t.faq.items.map(({ q, a }) => `### ${q}\n\n${a}`).join("\n\n")}

## Guides

${guides.map((guide) => `- [${guide.h1}](${SITE}${paths[guide.id].en}): ${guide.lead}`).join("\n")}

## Links

- [Download](${CODE}/releases/latest)
- [README](https://raw.githubusercontent.com/taha-mesbahi/ronde/main/README.md): full description, in Markdown
- [Security notes](https://raw.githubusercontent.com/taha-mesbahi/ronde/main/SECURITY.md): what it protects, and what it does not
- [Source code](${CODE})

## Other languages

${all.map((l) => `- [${l.t.name}](${SITE}${home(l.code)})`).join("\n")}
`;
}
