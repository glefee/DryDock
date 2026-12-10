// Shared shell of the Drydock mock-ups.

"use strict";

const DAY = 86400000;
const LOCALES = { fr: "fr-FR", en: "en-GB" };

const COMMON_MESSAGES = {
  fr: {
    "nav.aria": "Sections",
    "nav.dashboard": "Tableau de bord",
    "nav.urgent": "Urgences",
    "nav.compliance": "Conformité",
    "nav.vulns": "Vulnérabilités",
    "nav.lifecycle": "Cycle de vie",
    "nav.inventory": "Inventaire",
    "nav.activity": "Activité",
    "nav.docs": "Documentation",
    "tools.command": "Rechercher ou lancer une commande",
    "tools.lang": "Langue",
    "tools.theme": "Thème",
    "tools.light": "Jour",
    "tools.dark": "Nuit",
    "tools.density": "Densité",
    "tools.comfortable": "Aéré",
    "tools.compact": "Dense",
    "level.critical": "Critique",
    "level.serious": "Élevée",
    "level.warning": "Moyenne",
    "foot.mock": "MAQUETTE",
    "foot.data": "DONNÉES FICTIVES",
    pts: "pts",
  },
  en: {
    "nav.aria": "Sections",
    "nav.dashboard": "Dashboard",
    "nav.urgent": "Urgent",
    "nav.compliance": "Compliance",
    "nav.vulns": "Vulnerabilities",
    "nav.lifecycle": "Lifecycle",
    "nav.inventory": "Inventory",
    "nav.activity": "Activity",
    "nav.docs": "Documentation",
    "tools.command": "Search or run a command",
    "tools.lang": "Language",
    "tools.theme": "Theme",
    "tools.light": "Day",
    "tools.dark": "Night",
    "tools.density": "Density",
    "tools.comfortable": "Roomy",
    "tools.compact": "Dense",
    "level.critical": "Critical",
    "level.serious": "High",
    "level.warning": "Medium",
    "foot.mock": "MOCK-UP",
    "foot.data": "FICTIONAL DATA",
    pts: "pts",
  },
};

const NAV = [
  { key: "dashboard", href: "dashboard.html" },
  { key: "urgent", href: "#" },
  { key: "compliance", href: "#" },
  { key: "vulns", href: "#" },
  { key: "lifecycle", href: "#" },
  { key: "inventory", href: "machine.html" },
  { key: "activity", href: "#" },
  { key: "docs", href: "#" },
];

const ICONS = {
  critical: "M6 0l6 6-6 6-6-6z",
  serious: "M6 0.5l6 11H0z",
  warning: "M6 0a6 6 0 100 12A6 6 0 006 0z",
  good: "M0 0h12v12H0z",
};

let PAGE_MESSAGES = { fr: {}, en: {} };

const state = { lang: "fr", theme: "light", density: "comfortable" };

const $ = (id) => document.getElementById(id);

function t(key, vars) {
  let text = PAGE_MESSAGES[state.lang][key] ?? COMMON_MESSAGES[state.lang][key] ?? key;
  for (const [name, value] of Object.entries(vars ?? {})) {
    text = text.replace(`{${name}}`, value);
  }
  return text;
}

function fmt() {
  const locale = LOCALES[state.lang];
  return {
    int: new Intl.NumberFormat(locale),
    score: new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 }),
    percent1: new Intl.NumberFormat(locale, { style: "percent", minimumFractionDigits: 1, maximumFractionDigits: 1 }),
    percent0: new Intl.NumberFormat(locale, { style: "percent" }),
    signed: new Intl.NumberFormat(locale, { signDisplay: "always", minimumFractionDigits: 1, maximumFractionDigits: 1 }),
    long: new Intl.DateTimeFormat(locale, { dateStyle: "long", timeStyle: "short", timeZone: "Europe/Paris" }),
    day: new Intl.DateTimeFormat(locale, { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }),
    short: new Intl.DateTimeFormat(locale, { day: "numeric", month: "short", timeZone: "UTC" }),
    month: new Intl.DateTimeFormat(locale, { month: "short", timeZone: "UTC" }),
  };
}

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs ?? {})) {
    if (name === "class") node.className = value;
    else if (name === "style") node.style.cssText = value;
    else node.setAttribute(name, value);
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function svg(tag, attrs, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attrs ?? {})) node.setAttribute(name, value);
  if (text != null) node.textContent = text;
  return node;
}

function status(level, label) {
  const icon = svg("svg", { viewBox: "0 0 12 12", "aria-hidden": "true" });
  icon.append(svg("path", { d: ICONS[level] }));
  return el("span", { class: `status ${level}` }, icon, label);
}

function delta(value, f) {
  return el("span", { class: `delta num ${value >= 0 ? "good" : "bad"}` }, `${f.signed.format(value)} ${t("pts")}`);
}

function seg(id, key, options) {
  return el(
    "div",
    { class: "seg", role: "group", id, "aria-label": t(`tools.${key}`) },
    ...options.map(([value, label]) =>
      el("button", { type: "button", "data-key": key, "data-value": value, "aria-pressed": String(state[key] === value) }, label),
    ),
  );
}

function query() {
  return `?lang=${state.lang}&theme=${state.theme}&density=${state.density}`;
}

function renderTitleblock(page) {
  const mark = svg("svg", { viewBox: "0 0 30 30", fill: "none", stroke: "currentColor", "stroke-width": "2", "aria-hidden": "true" });
  mark.append(
    svg("path", { d: "M2 4v22h26V4", "stroke-linecap": "square" }),
    svg("path", { d: "M7 9h16l-2.5 9h-11z", fill: "currentColor", "stroke-linejoin": "round" }),
    svg("path", { d: "M10 22.5h2.5M17.5 22.5H20", "stroke-width": "3" }),
  );

  const top = el(
    "div",
    { class: "tb-top" },
    el("a", { class: "brand", href: `dashboard.html${query()}`, "aria-label": "Drydock" }, mark, el("span", { class: "brand-name" }, "Drydock")),
    el(
      "button",
      { class: "command", type: "button" },
      el("span", null, t("tools.command")),
      el("span", null, el("kbd", null, "Ctrl"), " ", el("kbd", null, "K")),
    ),
    el(
      "div",
      { class: "tools" },
      seg("lang", "lang", [["fr", "FR"], ["en", "EN"]]),
      seg("theme", "theme", [["light", t("tools.light")], ["dark", t("tools.dark")]]),
      seg("density", "density", [["comfortable", t("tools.comfortable")], ["compact", t("tools.compact")]]),
    ),
  );

  const nav = el(
    "nav",
    { class: "nav", "aria-label": t("nav.aria") },
    ...NAV.map((item, i) =>
      el(
        "a",
        { href: item.href === "#" ? "#" : item.href + query(), ...(item.key === page ? { "aria-current": "page" } : {}) },
        el("span", { class: "mono" }, String(i + 1).padStart(2, "0")),
        el("span", null, t(`nav.${item.key}`)),
      ),
    ),
  );

  $("titleblock").replaceChildren(top, nav);
}

function start(page, render) {
  const params = new URLSearchParams(location.search);
  for (const key of Object.keys(state)) {
    if (params.has(key)) state[key] = params.get(key);
  }

  const renderAll = () => {
    document.documentElement.lang = state.lang;
    document.documentElement.dataset.theme = state.theme;
    document.documentElement.dataset.density = state.density;
    renderTitleblock(page);
    for (const node of document.querySelectorAll("[data-i18n]")) node.textContent = t(node.dataset.i18n);
    render();
  };

  $("titleblock").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-key]");
    if (!button) return;
    state[button.dataset.key] = button.dataset.value;
    history.replaceState(null, "", query());
    renderAll();
  });

  renderAll();
}
