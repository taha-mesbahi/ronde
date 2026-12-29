(() => {
  'use strict';

  // The page is already complete HTML. This script only shows, hides and filters it: it never builds
  // markup, so text found in a round can never become code. In the app, new parts come ready-made
  // from Ronde, and the page's policy refuses any script inside them.

  const root = document.documentElement;
  const inApp = 'app' in root.dataset;
  const host = inApp ? window.ipc : null;
  const tell = (order) => host.postMessage(JSON.stringify(order));

  const apps = [...document.querySelectorAll('.app')];
  const narrow = matchMedia('(max-width: 860px)');
  const state = { view: 'overview', step: 1, area: 'all', severity: 'all', query: '', finding: null };

  const simplify = (text) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
  const current = () => apps.find((app) => !app.hidden);

  const searchable = new Map();
  for (const app of apps) {
    for (const item of app.querySelectorAll('[data-item]')) {
      const detail = app.querySelector(`[data-detail="${item.dataset.item}"]`);
      searchable.set(item, simplify(`${item.textContent} ${detail.textContent}`));
    }
  }

  const hasView = (name) => Boolean(apps[0].querySelector(`.view-${CSS.escape(name)}`));

  function readAddress() {
    const [view, part] = location.hash.slice(1).split('/');
    state.finding = null;
    if (view === 'finding') {
      const item = [...current().querySelectorAll('[data-item]')].find((entry) => entry.dataset.item === part);
      state.view = 'findings';
      if (!item) return;
      state.finding = part;
      if (state.area !== item.dataset.area) state.area = 'all';
      return;
    }
    // The first time, the app opens on its welcome.
    const start = hasView('welcome') ? 'welcome' : 'overview';
    state.view = view && hasView(view) ? view : start;
    if (state.view === 'findings') state.area = part || 'all';
    if (state.view === 'welcome') state.step = Number(part) || 1;
  }

  const isVisible = (item) =>
    (state.area === 'all' || item.dataset.area === state.area) &&
    (state.severity === 'all' || item.dataset.severity === state.severity) &&
    searchable.get(item).includes(simplify(state.query.trim()));

  function markCurrent(link, isCurrent, kind) {
    if (isCurrent) link.setAttribute('aria-current', kind);
    else link.removeAttribute('aria-current');
  }

  function showFindings(app) {
    const items = [...app.querySelectorAll('[data-item]')];
    const visible = items.filter(isVisible);
    const inArea = items.some((item) => state.area === 'all' || item.dataset.area === state.area);
    const picked = visible.find((item) => item.dataset.item === state.finding) ?? visible[0];

    for (const item of items) {
      item.hidden = !visible.includes(item);
      markCurrent(item.firstElementChild, item === picked, 'true');
    }
    for (const detail of app.querySelectorAll('[data-detail]')) {
      detail.hidden = detail.dataset.detail !== picked?.dataset.item;
    }
    for (const empty of app.querySelectorAll('[data-empty]')) {
      empty.hidden = Boolean(picked) || empty.dataset.empty !== (inArea ? 'filtered' : state.area);
    }

    for (const head of app.querySelectorAll('[data-head]')) head.hidden = head.dataset.head !== state.area;
    app.querySelector('[data-shown]').textContent = String(visible.length);
    app.querySelector('.filters').hidden = !inArea;
    app.querySelector('[data-search]').value = state.query;
    for (const radio of app.querySelectorAll('[data-severity-filter]')) radio.checked = radio.value === state.severity;
    app.toggleAttribute('data-detail-open', state.finding !== null && Boolean(picked));
  }

  function show() {
    // A screen inside another one, such as “Checks” inside “About Ronde”, lights up the link of that one.
    const { within } = apps[0].querySelector(`[data-view="${CSS.escape(state.view)}"]`).dataset;
    const here = state.view === 'findings' && state.area !== 'all' ? `#findings/${state.area}` : `#${within ?? state.view}`;
    for (const app of apps) {
      app.dataset.current = state.view;
      for (const view of app.querySelectorAll('[data-view]')) view.hidden = view.dataset.view !== state.view;
      for (const link of app.querySelectorAll('[data-nav]')) markCurrent(link, link.dataset.nav === here, 'page');
      for (const step of app.querySelectorAll('[data-step]')) step.hidden = Number(step.dataset.step) !== state.step;
      app.dataset.atStep = state.step;
      showFindings(app);
    }
  }

  // Motion shows what changed and where it went. Without it, nothing is lost: every page is complete.
  const EASE = 'cubic-bezier(0.16, 1, 0.3, 1)';
  const calm = matchMedia('(prefers-reduced-motion: reduce)');

  function arrive(element, shift, duration) {
    const from = calm.matches ? 'none' : `0 ${shift}px`;
    element.animate([{ opacity: 0, translate: from }, { opacity: 1, translate: 'none' }], { duration, easing: EASE });
  }

  /** The mark of the current screen slides from the last one, so that the eye follows. */
  function slideMark(from, to) {
    const distance = from.getBoundingClientRect().top - to.getBoundingClientRect().top;
    if (calm.matches || !distance) return;
    const frames = [{ transform: `translateY(${distance}px)` }, { transform: 'none' }];
    to.animate(frames, { duration: 320, easing: EASE, pseudoElement: '::before' });
  }

  function goTo() {
    const app = current();
    const [view, step, link] = [app.dataset.current, app.dataset.atStep, app.querySelector('.nav-link[aria-current]')];
    show();
    const next = app.querySelector('.nav-link[aria-current]');
    if (link && next && link !== next) slideMark(link, next);
    const screen = app.querySelector(`[data-view="${CSS.escape(state.view)}"]`);
    if (view !== state.view) arrive(screen, 10, 320);
    else if (state.view === 'welcome' && step !== app.dataset.atStep) {
      const next = screen.querySelector('[data-step]:not([hidden])');
      arrive(next, 14, 420);
      next.querySelector('h1').focus();
    }
  }

  /** A round that has just ended is shown once: the lamp walks the whole way, and each stop lights up. */
  function greet() {
    const { round } = current().dataset;
    if (!round) return;
    try {
      if (sessionStorage.getItem('ronde.round') === round) return;
      sessionStorage.setItem('ronde.round', round);
    } catch { return; }
    current().classList.add('is-arriving');
  }

  // Elements with orders carry their own name (`data-keep`): one can never turn into another under a click.
  const nameOf = (node) => node?.dataset?.keep;
  const isAlike = (old, next) => old?.nodeName === next.nodeName && !nameOf(old) && !nameOf(next);

  function patch(old, next) {
    if (old.nodeType !== Node.ELEMENT_NODE) {
      if (old.data !== next.data) old.data = next.data;
      return;
    }
    for (const { name, value } of next.attributes) if (old.getAttribute(name) !== value) old.setAttribute(name, value);
    for (const { name } of [...old.attributes]) if (name !== 'open' && !next.hasAttribute(name)) old.removeAttribute(name);
    patchChildren(old, next);
  }

  function patchChildren(old, next) {
    const named = new Map([...old.children].filter(nameOf).map((child) => [nameOf(child), child]));
    let place = old.firstChild;
    for (const child of [...next.childNodes]) {
      const same = nameOf(child) ? named.get(nameOf(child)) : isAlike(place, child) && place;
      if (!same) {
        old.insertBefore(child, place);
        if (nameOf(child)) arrive(child, 6, 260);
        continue;
      }
      if (same === place) place = place.nextSibling;
      else old.insertBefore(same, place);
      patch(same, child);
    }
    while (place) {
      const gone = place;
      place = place.nextSibling;
      gone.remove();
    }
  }

  function setMenu(open) {
    const app = current();
    app.dataset.menu = open ? 'open' : 'closed';
    app.querySelector('[data-action="menu"]').setAttribute('aria-expanded', String(open));
    app.querySelector(open ? '.nav-link' : '[data-action="menu"]').focus();
  }

  // Preferences. Storage can be refused for local files: the page then follows the system.
  // The app keeps them itself.
  const stored = {
    get(name) {
      if (inApp) return root.dataset[name === 'theme' ? 'savedTheme' : 'savedLang'] ?? 'auto';
      try { return localStorage.getItem(`ronde.${name}`) ?? 'auto'; } catch { return 'auto'; }
    },
    set(name, value) {
      if (host) return tell({ do: name, id: value });
      try { localStorage.setItem(`ronde.${name}`, value); } catch { /* The choice lasts until the page closes. */ }
    },
  };

  function readerLanguage(choice) {
    const known = apps.map((app) => app.dataset.lang);
    const wanted = choice === 'auto' ? navigator.languages.map((code) => code.slice(0, 2).toLowerCase()) : [choice];
    return wanted.find((code) => known.includes(code)) ?? known[0];
  }

  const settings = {
    theme(value) {
      if (value === 'auto') delete root.dataset.theme;
      else root.dataset.theme = value;
    },
    lang(value) {
      const lang = readerLanguage(value);
      for (const app of apps) app.hidden = app.dataset.lang !== lang;
      root.lang = lang;
      document.title = current().dataset.title;
    },
  };

  function applySetting(name, value) {
    settings[name](value);
    for (const input of document.querySelectorAll(`[data-setting="${name}"]`)) input.checked = input.value === value;
  }

  function changeSetting(input) {
    const { setting } = input.dataset;
    const before = current();
    stored.set(setting, input.value);
    applySetting(setting, input.value);
    if (current() === before) return;
    before.querySelector('[popover]').hidePopover();
    const menu = current().querySelector('[popover]');
    menu.showPopover();
    menu.querySelector(`[data-setting="${setting}"]:checked`).focus();
  }

  const actions = {
    menu: () => setMenu(current().dataset.menu !== 'open'),
    'close-menu': () => setMenu(false),
    clear() {
      state.severity = 'all';
      state.query = '';
      show();
      current().querySelector('[data-search]').focus();
    },
    skip(event) {
      event.preventDefault();
      current().querySelector('main').focus();
    },
    back(event) {
      event.preventDefault();
      const last = state.finding;
      location.hash = state.area === 'all' ? '#findings' : `#findings/${state.area}`;
      state.finding = null;
      show();
      current().querySelector(`[data-item="${last}"] a`)?.focus();
    },
  };

  if (host) {
    // Brings the parts that changed up to date. What is open stays open, and the keyboard keeps its place.
    window.ronde = (parts) => {
      for (const [name, markup] of Object.entries(parts)) {
        const place = document.getElementById(`part-${name}`);
        if (!place) continue;
        const fresh = document.createElement('template');
        fresh.innerHTML = markup;
        patchChildren(place, fresh.content);
      }
    };
    const isEmptySpace = (target) => target.closest('[data-drag]') && !target.closest('a, button, input, label, [popover]');
    document.addEventListener('mousedown', (event) => {
      if (event.button === 0 && isEmptySpace(event.target)) tell({ do: event.detail === 2 ? 'zoom' : 'drag' });
    });
    document.addEventListener('contextmenu', (event) => {
      if (!event.target.closest('input') && getSelection().isCollapsed) event.preventDefault();
    });
  }

  document.addEventListener('click', (event) => {
    const order = event.target.closest('[data-do]');
    if (order) {
      const { do: name, id, on } = order.dataset;
      return tell({ do: name, id, on: on === undefined ? undefined : on === 'true' });
    }
    const outside = host && event.target.closest('a[href^="https:"]');
    if (outside) {
      event.preventDefault();
      return tell({ do: 'link', id: outside.href });
    }
    const control = event.target.closest('[data-action]');
    if (control) return actions[control.dataset.action](event);
    const link = event.target.closest('a[href^="#"]');
    if (!link) return;
    if (link.dataset.filter) {
      state.severity = link.dataset.filter;
      state.query = '';
    }
    if (current().dataset.menu === 'open') setMenu(false);
    if (link.hash === location.hash) {
      readAddress();
      show();
    }
  });

  document.addEventListener('input', (event) => {
    const { target } = event;
    if (target.matches('[data-search]')) state.query = target.value;
    else if (target.matches('[data-severity-filter]')) state.severity = target.value;
    else if (target.matches('[data-setting]')) return changeSetting(target);
    else return;
    show();
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && current().dataset.menu === 'open') return setMenu(false);
    const item = event.target.closest('[data-item]');
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!item || !step) return;
    event.preventDefault();
    const visible = [...item.parentElement.children].filter((entry) => !entry.hidden);
    const next = visible[visible.indexOf(item) + step];
    if (!next) return;
    next.firstElementChild.focus();
    if (!narrow.matches) location.replace(next.firstElementChild.href);
  });

  addEventListener('hashchange', () => {
    readAddress();
    goTo();
    if (narrow.matches && state.finding) {
      const app = current();
      app.querySelector('.detail-pane').scrollTop = 0;
      app.querySelector(`[data-detail="${state.finding}"]`).focus();
    } else if (state.view !== 'findings') {
      current().querySelector('main').scrollTop = 0;
    }
  });

  applySetting('theme', stored.get('theme'));
  applySetting('lang', stored.get('lang'));
  readAddress();
  show();
  greet();
})();
