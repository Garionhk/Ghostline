// Talking to the Rust side, building elements, and translations.

const tauri = window.__TAURI__;

/** Call a Rust command. Rejects with { code, text }. */
export const api = (name, args) => tauri.core.invoke(name, args);
export const listen = (name, handler) => tauri.event.listen(name, (e) => handler(e.payload));
export const appWindow = () => tauri.window.getCurrentWindow();

// ---- elements ----

/**
 * Create an element. Text is always set as text, never parsed as HTML: names
 * and messages come from other people.
 */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") el.className = value;
    else if (key === "on") for (const [type, fn] of Object.entries(value)) el.addEventListener(type, fn);
    else if (key in el && key !== "list" && key !== "form") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

export const $ = (id) => document.getElementById(id);

const ICONS = {
  plus: "M12 5v14M5 12h14",
  group: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM2.5 20c0-3.6 2.9-6 6.5-6s6.5 2.4 6.5 6M16 4.5a3.3 3.3 0 0 1 0 6.3M18 14.5c2.2.8 3.5 2.8 3.5 5.5",
  lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3",
  settings: "M4 7h10M18 7h2M4 17h2M10 17h10M16 9.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4ZM8 19.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4Z",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 7v5l3.5 2",
  clip: "m20 11.5-8.2 8.2a5 5 0 0 1-7-7l8.5-8.6a3.4 3.4 0 0 1 4.8 4.8l-8.5 8.5a1.7 1.7 0 0 1-2.4-2.4l7.8-7.8",
  send: "M4 12 20 4l-5 16-3.5-6.5L4 12Z",
  check: "m5 12.5 4.5 4.5L19 7.5",
  warn: "M12 4 2.8 20h18.4L12 4ZM12 10v4.5M12 17.4h.01",
  image: "M4 5h16v14H4zM4 16l4.5-4.5 4 4 3-3L20 17M9 9.5h.01",
  audio: "M9 18V6l10-2v12M9 18a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0ZM19 16a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0Z",
  file: "M6 3h8l4 4v14H6zM14 3v4h4",
  qr: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h2v2h-2zM18 18h2v2h-2zM18 14h2M14 20h2",
  min: "M6 12h12",
  max: "M6 6h12v12H6z",
  x: "m6 6 12 12M18 6 6 18",
  down: "m6 9 6 6 6-6",
};

const SVG = "http://www.w3.org/2000/svg";

export function icon(name) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("icon", `icon-${name}`);
  const path = document.createElementNS(SVG, "path");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}

/** Our ghost, as decoration. */
export const ghost = (cls) => h("img", { class: cls, src: "icon.svg", alt: "", draggable: false });

/** Draw a QR code given as rows of 0 and 1. */
export function qrImage({ size, cells }) {
  const margin = 4;
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", `0 0 ${size + 2 * margin} ${size + 2 * margin}`);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.classList.add("qr");
  let d = "";
  for (let i = 0; i < cells.length; i++) {
    if (cells[i] === "1") d += `M${(i % size) + margin} ${Math.floor(i / size) + margin}h1v1h-1z`;
  }
  const path = document.createElementNS(SVG, "path");
  path.setAttribute("d", d);
  svg.append(path);
  return svg;
}

/** A button showing only an icon, with its meaning as a tooltip. */
export const iconButton = (name, label, onclick, cls = "icon-btn") =>
  h("button", { class: cls, type: "button", title: label, "aria-label": label, on: { click: onclick } }, icon(name));

export const button = (label, onclick, cls = "") =>
  h("button", { class: `btn ${cls}`, type: "button", on: { click: onclick } }, label);

export function avatar(name, { group = false, online, mine = false } = {}) {
  const words = [...name.trim().split(/\s+/)];
  const letters = words.length > 1 ? [...words[0]][0] + [...words[1]][0] : [...name.trim()].slice(0, 2).join("");
  return h(
    "span",
    { class: `avatar${mine ? " self" : ""}`, "aria-hidden": "true" },
    group ? icon("group") : letters.toUpperCase(),
    online === undefined ? null : h("span", { class: `dot${online ? " on" : ""}` }),
  );
}

// ---- translations ----

export const LOCALES = { en: "English", "zh-Hant": "繁體中文", "zh-Hans": "简体中文" };
let texts = {};
export let locale = "en";

export async function setLocale(wanted) {
  locale = wanted in LOCALES ? wanted : systemLocale();
  texts = await (await fetch(`i18n/${locale}.json`)).json();
  document.documentElement.lang = locale;
}

function systemLocale() {
  const lang = navigator.language.toLowerCase();
  if (!lang.startsWith("zh")) return "en";
  return /hant|tw|hk|mo/.test(lang) ? "zh-Hant" : "zh-Hans";
}

/** Translate, filling in {placeholders}. */
export function t(key, values = {}) {
  const text = texts[key] ?? key;
  return text.replace(/\{(\w+)\}/g, (all, name) => values[name] ?? all);
}

/** Explain an error from the Rust side. */
export function errorText(err) {
  const key = `err.${err?.code}`;
  return key in texts && err.code !== "other" ? t(key) : t("err.other", { text: err?.text ?? String(err) });
}

// ---- formatting ----

const format = (options) => new Intl.DateTimeFormat(locale, options);
export const clock = (secs) => format({ hour: "2-digit", minute: "2-digit" }).format(secs * 1000);

const dayNumber = (date) => Math.floor((date - date.getTimezoneOffset() * 60000) / 86400000);

export function day(secs) {
  const date = new Date(secs * 1000);
  const ago = dayNumber(new Date()) - dayNumber(date);
  if (ago === 0) return t("chat.today");
  if (ago === 1) return t("chat.yesterday");
  return format({ dateStyle: "medium" }).format(date);
}

/** Time today, otherwise the date. */
export const when = (secs) =>
  dayNumber(new Date()) === dayNumber(new Date(secs * 1000))
    ? clock(secs)
    : format({ month: "numeric", day: "numeric" }).format(secs * 1000);

export function bytes(n) {
  if (n < 1000) return `${n} B`;
  const [value, unit] = n < 1e6 ? [n / 1e3, "kB"] : [n / 1e6, "MB"];
  return `${value.toLocaleString(locale, { maximumFractionDigits: 1 })} ${unit}`;
}

// ---- short messages ----

let toastTimer;
export function toast(text, isError = false) {
  const el = $("toast");
  el.textContent = text;
  el.className = `show${isError ? " error" : ""}`;
  // A modal dialog would cover it otherwise.
  const open = document.querySelector("dialog[open]:last-of-type");
  (open ?? document.body).append(el);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.className = ""), isError ? 6000 : 3000);
}

/** Run an action and show what goes wrong. Returns undefined on failure. */
export async function attempt(action) {
  try {
    return await action();
  } catch (err) {
    toast(errorText(err), true);
    return undefined;
  }
}

export async function copy(text) {
  await navigator.clipboard.writeText(text);
  toast(t("copied"));
}
