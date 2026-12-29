#!/usr/bin/env node
// Takes the pictures of the README and of the website from the app's own pages, with invented data.
//
// Needs: node 22, ImageMagick (magick), cwebp, and a Chromium named by the variable CHROMIUM.
// Usage: cargo run --example pages -- FOLDER && node assets/pictures.mjs FOLDER     (from the project's folder)
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const [folder] = process.argv.slice(2), { CHROMIUM } = process.env;
if (!folder || !CHROMIUM) throw new Error("CHROMIUM=PATH node assets/pictures.mjs FOLDER");
const work = mkdtempSync(join(tmpdir(), "ronde-pictures-")), at = (name) => join(work, `${name}.png`);
process.on("exit", () => rmSync(work, { recursive: true, force: true, maxRetries: 5 }));
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** The three buttons and the round corners that macOS gives to a window. */
const WINDOW = `(() => {
  const buttons = document.createElement("div");
  buttons.style.cssText = "position:fixed;z-index:99;top:19px;left:20px;display:flex;gap:8px";
  for (const color of ["#ff5f57", "#febc2e", "#28c840"]) {
    const button = document.createElement("i");
    button.style.cssText = "width:12px;height:12px;border-radius:50%;background:" + color;
    buttons.append(button);
  }
  document.body.append(buttons);
  document.documentElement.style.background = "transparent";
  document.body.style.clipPath = "inset(0 round 11px)";
})()`;

/** One headless browser that opens nothing but the pages of the folder. */
async function start() {
  const options = ["--headless", "--hide-scrollbars", "--no-first-run", "--disable-background-networking", "--remote-debugging-port=0", `--user-data-dir=${join(work, "profile")}`];
  const browser = spawn(CHROMIUM, [...options, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
  const address = await new Promise((found, failed) => {
    let said = "";
    browser.once("exit", () => failed(new Error(`the browser stopped: ${said}`)));
    browser.stderr.on("data", (text) => { const [url] = (said += text).match(/ws:\/\/\S+/) ?? []; if (url) found(url); });
  });
  return { stop: () => browser.kill(), base: `http://${new URL(address).host}/json` };
}

/** Opens a page, then takes one picture after each step. */
async function visit(base, { page, size: [width, height], scale = 1, steps }) {
  const tab = await (await fetch(`${base}/new?about:blank`, { method: "PUT" })).json();
  const socket = new WebSocket(tab.webSocketDebuggerUrl), waiting = new Map();
  await new Promise((open) => (socket.onopen = open));
  let last = 0, loaded;
  socket.onmessage = ({ data }) => {
    const { id, method, result, error } = JSON.parse(data);
    if (method === "Page.loadEventFired") loaded();
    if (id) waiting.get(id)[error ? 1 : 0](error ? new Error(error.message) : result);
  };
  const send = (method, params = {}) => new Promise((...ends) => { waiting.set(++last, ends); socket.send(JSON.stringify({ id: last, method, params })); });
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: false });
  await send("Emulation.setDefaultBackgroundColorOverride", { color: { r: 0, g: 0, b: 0, a: 0 } });
  const ready = new Promise((done) => (loaded = done)), [file, hash = ""] = page.split("#");
  await send("Page.navigate", { url: `${pathToFileURL(resolve(folder, `${file}.html`))}#${hash}` });
  await ready;
  await sleep(1500);
  await send("Runtime.evaluate", { expression: WINDOW });
  await sleep(250);
  for (const { name, go, wait = 0 } of steps) {
    if (go) await send("Runtime.evaluate", { expression: `location.hash = "#${go}"` });
    await sleep(wait);
    writeFileSync(at(name), Buffer.from((await send("Page.captureScreenshot", { format: "png" })).data, "base64"));
  }
  await fetch(`${base}/close/${tab.id}`);
}

const windows = { overviewEn: "clear-en-light", overviewFr: "clear-fr-light", finding: "alert-en-light#findings", journal: "clear-en-dark#journal" };
const visits = Object.entries(windows).map(([name, page]) => ({ page, size: [1180, 800], scale: 2, steps: [{ name }] }));

// The animation: four steps of welcome, then a round. Each frame says how long it stays, in hundredths of a second.
const frames = [["hello", 170]], film = [1000, 678], welcome = [{ name: "hello" }];
for (const [step, stay] of [[2, 260], [3, 230], [4, 200]]) {
  for (let i = 0; i < 6; i++) {
    welcome.push({ name: `step${step}-${i}`, wait: 45, ...(i ? {} : { go: `welcome/${step}` }) });
    frames.push([`step${step}-${i}`, 7]);
  }
  welcome.push({ name: `step${step}`, wait: 600 });
  frames.push([`step${step}`, stay]);
}
visits.push({ page: "welcome-en-light", size: film, steps: welcome });
for (let done = 0; done <= 9; done++) {
  visits.push({ page: `running-${done}-en-light`, size: film, steps: [{ name: `round${done}` }] });
  frames.push([`round${done}`, done ? 26 : 40]);
}
visits.push({ page: "clear-en-light", size: film, steps: [{ name: "answer" }] });
frames.push(["answer", 500]);

const browser = await start();
try {
  await Promise.all(Array.from({ length: 4 }, async () => { while (visits.length) await visit(browser.base, visits.shift()); }));
} finally {
  browser.stop();
}

const run = (tool, ...list) => execFileSync(tool, list.flat(2).map(String), { stdio: "inherit" });
for (const lang of ["En", "Fr"]) {
  const out = `web/src/shots/overview-${lang.toLowerCase()}`;
  run("cwebp", "-quiet", "-q", 86, at(`overview${lang}`), "-o", `${out}.webp`);
  run("cwebp", "-quiet", "-q", 84, "-resize", 1180, 0, at(`overview${lang}`), "-o", `${out}-small.webp`);
}
const gap = ["(", "-size", "40x10", "xc:none", ")"], side = (name) => ["(", at(name), "-resize", "1120x", ")"];
run("magick", side("finding"), gap, side("journal"), "-background", "none", "+append", "-quality", 90, "assets/screens.webp");
run("magick", "-loop", 0, "-dispose", "none", frames.map(([name, stay]) => ["-delay", stay, at(name)]), "-background", "#ffffff", "-alpha", "remove", "-resize", "800x", "+dither", "-colors", 160, "-layers", "optimize", "assets/demo.gif");
console.log(`${readFileSync("assets/demo.gif").length} bytes of animation, ${frames.length} frames`);
