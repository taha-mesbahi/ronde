// The page is complete without this. The script says how far the reader has come, in `--p` from 0 to 1,
// and the style does the rest. When the reader asked for less motion, everything is shown as it ends.
(() => {
  "use strict";
  const root = document.documentElement, find = (selector) => document.querySelector(selector);
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  root.classList.add("js");

  const within = (value) => Math.min(Math.max(value, 0), 1);
  const trail = find(".top .trail"), lamp = find(".top .lamp"), walk = find(".art .walk");
  const doors = find(".doors"), questions = doors ? [...doors.querySelectorAll("li")] : [], signs = doors ? [...doors.querySelectorAll(".signs .icon")] : [];
  const hours = find("#hours"), stops = hours ? [...hours.children] : [];
  const line = find(".line"), steps = line ? [...line.children] : [];

  /** What moves with the page: the element that is told, the one that is measured, and how far it has come. */
  const scenes = [
    [find(".stage"), null, () => scrollY / (innerHeight * 0.55)],
    [doors, doors, (box) => (innerHeight * 0.5 - box.top) / box.height],
    [find(".stars"), find(".hours"), (box) => (innerHeight * 0.5 - box.top) / box.height],
    [find(".dawn"), find(".dawn"), (box) => (innerHeight * 0.75 - box.top) / box.height],
    [line, line, (box) => (innerHeight * 0.82 - box.top) / (innerHeight * 0.42)],
  ].filter(([told]) => told);

  function follow() {
    waiting = false;
    const done = within(scrollY / Math.max(root.scrollHeight - innerHeight, 1));
    trail.style.strokeDasharray = `${done * 100} 100`;
    lamp.style.transform = `rotate(${done * 360}deg)`;
    if (!hours) return;
    // Measured first, moved after: the browser lays the page out only once.
    const middle = innerHeight * 0.5, night = innerHeight * 0.62, box = hours.getBoundingClientRect();
    const walked = scenes.map(([, measured, how]) => within(how(measured?.getBoundingClientRect())));
    const near = questions.map((item) => { const { top, height } = item.getBoundingClientRect(); return Math.abs(top + height / 2 - middle); });
    const at = near.indexOf(Math.min(...near)), passed = stops.map((stop) => stop.getBoundingClientRect().top + 40 < night);
    if (!calm) {
      scenes.forEach(([told], i) => told.style.setProperty("--p", walked[i].toFixed(4)));
      walk?.style.setProperty("transform", `rotate(${within(scrollY / innerHeight) * 150}deg)`);
    }
    hours.style.setProperty("--done", within((night - box.top) / box.height).toFixed(4));
    stops.forEach((stop, i) => stop.classList.toggle("passed", passed[i]));
    questions.forEach((item, i) => item.classList.toggle("now", i === at));
    signs.forEach((sign, i) => sign.classList.toggle("now", i === at));
    const last = calm ? 1 : walked[scenes.findIndex(([told]) => told === line)];
    steps.forEach((step, i) => step.classList.toggle("passed", last >= (i / steps.length) * 0.95 + 0.02));
  }
  let waiting = false;
  const ask = () => { if (!waiting) { waiting = true; requestAnimationFrame(follow); } };
  addEventListener("scroll", ask, { passive: true });
  addEventListener("resize", ask, { passive: true });
  follow();

  /** Counts up to the number that is written, and ends on exactly the same words. */
  function count(place) {
    const words = place.textContent, [number] = words.match(/\d{2,}/) ?? [];
    if (!number || calm) return;
    const start = performance.now();
    const step = (now) => {
      const part = 1 - (1 - within((now - start) / 1100)) ** 4;
      place.textContent = part < 1 ? words.replace(number, Math.round(number * part)) : words;
      if (part < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }
  const seen = new IntersectionObserver((entries) => {
    for (const { isIntersecting, target } of entries) {
      if (!isIntersecting) continue;
      seen.unobserve(target);
      if (target.matches(".bars")) target.classList.add("seen");
      else count(target);
    }
  }, { threshold: 0.6 });
  for (const target of document.querySelectorAll(".bars, .why strong bdi")) seen.observe(target);

  // The list of languages closes like any menu.
  const languages = find(".languages");
  addEventListener("click", (event) => { if (!languages.contains(event.target)) languages.open = false; });
  addEventListener("keydown", (event) => { if (event.key === "Escape") languages.open = false; });
})();
