// Puts the interface together and keeps it up to date.

import {
  $, api, appWindow, attempt, avatar, copy, h, icon, iconButton, listen, setLocale, t, toast, when,
} from "./util.js";
import * as dialogs from "./dialogs.js";
import { ChatView } from "./chat.js";

const app = {
  info: null,
  prefs: null,
  tor: null,
  /** Conversations as the Rust side reports them, plus `id`. */
  chats: [],
  current: null,
  unlocked: false,
};

let view;

// ---- frame ----

function drawTitleBar() {
  const win = appWindow();
  $("titlebar").replaceChildren(
    h("img", { class: "logo", src: "icon-small.svg", alt: "", "data-tauri-drag-region": true }),
    h("strong", { "data-tauri-drag-region": true }, "Ghostline"),
    h("span", { class: "subtitle", "data-tauri-drag-region": true }, t("app.subtitle")),
    h("span", { class: "space", "data-tauri-drag-region": true }),
    iconButton("min", t("win.minimize"), () => win.minimize(), "win-btn"),
    iconButton("max", t("win.maximize"), () => win.toggleMaximize(), "win-btn"),
    iconButton("x", t("win.close"), () => win.close(), "win-btn close"),
  );
}

function drawSidebar() {
  const query = $("search")?.value ?? "";
  $("sidebar").replaceChildren(
    h(
      "header",
      {},
      h("h1", {}, t("side.title")),
      iconButton("plus", t("menu.add"), addContact, "icon-btn accent"),
      iconButton("group", t("menu.new_group"), createGroup),
      iconButton("lock", t("menu.lock"), lock),
      iconButton("settings", t("menu.settings"), () => dialogs.settings(settingsApp)),
    ),
    h("input", {
      id: "search", type: "search", value: query, placeholder: t("side.search"), "aria-label": t("side.search"),
      spellcheck: false, on: { input: drawChats },
    }),
    h("ul", { id: "chats" }),
    h("button", { id: "me", type: "button", title: t("side.identity"), on: { click: dialogs.myCard } }),
    h("div", { id: "tor" }),
  );
  drawChats();
  drawTor();
}

function drawTor() {
  const el = $("tor");
  if (!el || !app.tor) return;
  const { state, percent, text } = app.tor;
  const label = h("span", { title: text ?? t(`tor.${state}`, { n: percent }) }, t(`tor.${state}`, { n: percent }));
  const address =
    app.onion &&
    state === "ready" &&
    h("button", { type: "button", class: "onion", title: t("tor.copy"), on: { click: () => copy(app.onion) } }, app.onion);
  el.replaceChildren(h("span", { class: `lamp ${state}` }), label, ...[address].filter(Boolean));
}

// ---- conversations ----

function preview({ last, group }) {
  if (group?.status === "invited") return h("span", { class: "invite" }, t("preview.invite"));
  if (!last) return group ? t("group.count", { n: group.members.length }) : "";
  const text = last.text ?? t(`preview.${last.kind}`);
  return last.mine ? t("preview.you", { text }) : text;
}

function drawChats() {
  const list = $("chats");
  if (!list) return;
  const query = $("search").value.trim().toLowerCase();
  const rank = (c) => (c.group?.status === "invited" ? Infinity : (c.last?.ts ?? 0));
  const chats = app.chats
    .filter((c) => c.name.toLowerCase().includes(query))
    .sort((a, b) => rank(b) - rank(a) || a.name.localeCompare(b.name));
  const focused = document.activeElement?.dataset?.id;
  list.replaceChildren(
    ...chats.map((chat) => {
      const { contact, group, last, unread } = chat;
      const row = h(
        "button",
        {
          type: "button",
          class: "chat-row",
          "aria-current": chat.id === app.current ? "true" : null,
          on: {
            click: () => select(chat.id),
            contextmenu: (e) => (e.preventDefault(), chatMenu(chat, e)),
          },
        },
        avatar(chat.name, { group: !!group, online: contact?.online }),
        h(
          "span",
          { class: "lines" },
          h(
            "span",
            { class: "line" },
            h("span", { class: "name" }, chat.name),
            contact?.verified ? h("span", { class: "verified", title: t("badge.verified") }, icon("check")) : null,
            last ? h("time", {}, when(last.ts)) : null,
          ),
          h("span", { class: "line" }, h("span", { class: "preview" }, preview(chat)), unread ? h("span", { class: "unread" }, String(unread)) : null),
        ),
      );
      row.dataset.id = chat.id;
      return h("li", {}, row);
    }),
  );
  if (!chats.length) list.append(h("li", { class: "empty" }, t(query ? "side.none" : "side.empty")));
  if (focused) list.querySelector(`[data-id="${CSS.escape(focused)}"]`)?.focus();
}

async function select(id) {
  const chat = app.chats.find((c) => c.id === id);
  if (!chat) return;
  if (id === app.current) {
    view.input?.focus();
    return;
  }
  app.current = id;
  drawChats();
  await view.open(chat);
  await markRead();
}

async function markRead() {
  const chat = app.chats.find((c) => c.id === app.current);
  if (!chat?.unread || !document.hasFocus()) return;
  await attempt(() => api("mark_read", { thread: chat.thread }));
  chat.unread = 0;
  drawChats();
}

const contacts = () => app.chats.map((c) => c.contact).filter(Boolean);

function chatMenu(chat, at) {
  const { contact, group } = chat;
  const sure = async (title, text, action, command, args) => {
    if (await dialogs.confirm(title, text, action)) {
      await attempt(() => api(command, args));
      refresh();
    }
  };
  if (contact) {
    const { id, name } = contact;
    dialogs.menu(at, [
      [t("menu.verify"), () => dialogs.verify(id)],
      [t("menu.rename"), () => dialogs.rename(contact)],
      [t("menu.delete_contact"), () => sure(t("menu.delete_contact"), t("delete.contact", { name }), t("delete.button"), "delete_contact", { id }), true],
    ]);
    return;
  }
  const args = { group: group.id };
  const leave = group.admin ? "close" : "leave";
  dialogs.menu(at, [
    group.status === "active" && [t("menu.members"), () => dialogs.members(group.id, contacts())],
    group.status === "active" && [
      t(`menu.${leave === "close" ? "close_group" : "leave"}`),
      () => sure(chat.name, t(`group.${leave}_confirm`), t(leave === "close" ? "menu.close_group" : "menu.leave"), "leave_group", args),
      true,
    ],
    ["left", "removed"].includes(group.status) && [
      t("menu.delete_group"),
      () => sure(chat.name, t("group.delete_confirm"), t("delete.button"), "delete_group", args),
      true,
    ],
  ]);
}

async function addContact() {
  const id = await dialogs.addContact();
  if (id === undefined) return;
  await refresh();
  await select(JSON.stringify({ Contact: id }));
}

async function createGroup() {
  const id = await dialogs.createGroup(contacts());
  if (id == null) return;
  await refresh();
  await select(JSON.stringify({ Group: id }));
}

// ---- keeping up to date ----

let refreshing = null;
let again = false;

/** Fetch the state again. Calls during a refresh lead to one more. */
function refresh() {
  if (refreshing) {
    again = true;
    return refreshing;
  }
  refreshing = (async () => {
    do {
      again = false;
      await update();
    } while (again);
    refreshing = null;
  })();
  return refreshing;
}

async function update() {
  if (!app.unlocked) return;
  let state;
  try {
    state = await api("chats");
  } catch (err) {
    if (err?.code !== "locked") console.error(err);
    return;
  }
  if (!app.unlocked) return;
  app.chats = state.chats.map((c) => ({ ...c, id: JSON.stringify(c.thread) }));
  app.onion = state.onion;
  $("me").replaceChildren(
    avatar(state.me, { mine: true }),
    h("span", { class: "lines" }, h("strong", {}, state.me), h("small", {}, t("side.identity"))),
    icon("qr"),
  );
  drawChats();
  drawTor();
  const unread = app.chats.reduce((sum, c) => sum + c.unread, 0);
  document.title = unread ? `(${unread}) Ghostline` : "Ghostline";
  if (!app.current) return;
  const chat = app.chats.find((c) => c.id === app.current);
  if (chat) {
    view.update(chat);
    await view.load();
    await markRead();
  } else {
    app.current = null;
    view.clear();
  }
}

function onCore(event) {
  switch (event.type) {
    case "tor":
      app.tor = event.tor;
      drawTor();
      return;
    case "unlocked":
      showMain();
      return;
    case "locked":
      showGate(true);
      return;
    case "wiped":
      showGate(false);
      return;
    case "receiving":
      // Only the announcement changes more than a progress bar.
      if (event.received) return view.progress(event.key, event.received);
      break;
    case "message":
      // Lets the taskbar button blink if we are in the background.
      if (!document.hasFocus()) api("message", { key: event.key }).catch(() => {});
      break;
  }
  refresh();
}

// ---- locking ----

function showMain() {
  app.unlocked = true;
  lastInput = Date.now();
  $("gate").replaceChildren();
  $("gate").hidden = true;
  $("main").hidden = false;
  drawSidebar();
  refresh();
}

function showGate(hasIdentity) {
  app.unlocked = false;
  app.chats = [];
  app.current = null;
  app.onion = null;
  document.title = "Ghostline";
  dialogs.closeAll();
  view.clear(true);
  $("sidebar").replaceChildren();
  $("main").hidden = true;
  $("gate").hidden = false;
  $("gate").replaceChildren(dialogs.gate({ hasIdentity, minPassphrase: app.info.minPassphrase }));
}

const lock = () => app.unlocked && attempt(() => api("lock"));

let lastInput = Date.now();
for (const type of ["pointermove", "pointerdown", "keydown", "wheel"]) {
  addEventListener(type, () => (lastInput = Date.now()), { passive: true, capture: true });
}
setInterval(() => {
  const limit = (app.prefs?.autoLockMinutes ?? 0) * 60000;
  if (limit && Date.now() - lastInput > limit) lock();
}, 5000);

async function wipe() {
  if (!app.info || !(await dialogs.confirm(t("wipe.title"), t("wipe.text"), t("wipe.confirm")))) return;
  await attempt(() => api("wipe"));
}

// ---- settings ----

const settingsApp = {
  get prefs() {
    return app.prefs;
  },
  get info() {
    return app.info;
  },
  async savePrefs(change) {
    const prefs = { ...app.prefs, ...change };
    if ((await attempt(async () => (await api("set_prefs", { prefs }), true))) === true) app.prefs = prefs;
  },
  relabel() {
    drawTitleBar();
    drawSidebar();
    refresh();
    const open = app.current;
    app.current = null;
    view.saveDraft();
    view.clear();
    if (open) select(open);
  },
  wipe,
};

// ---- keyboard, files, focus ----

addEventListener("keydown", (event) => {
  const ctrl = event.ctrlKey || event.metaKey;
  const key = event.key.toLowerCase();
  if (ctrl && event.shiftKey && key === "w") wipe();
  else if (ctrl && key === "l") lock();
  else if (ctrl && (key === "f" || key === "k")) $("search")?.focus();
  // The web view would reload the interface.
  else if (key !== "f5" && !(ctrl && key === "r") && !(ctrl && key === "p")) return;
  event.preventDefault();
});

// The web view's own menu makes sense only for text.
addEventListener("contextmenu", (event) => {
  const text = event.target.closest?.("input, textarea") || getSelection().toString();
  if (!text) event.preventDefault();
});

addEventListener("focus", () => app.unlocked && markRead());

async function onFiles([kind, names]) {
  const canSend = app.unlocked && app.current && view.footerKind === "write" && !document.querySelector("dialog[open]");
  $("drop").hidden = !(kind === "enter" && canSend);
  if (kind !== "drop" || !canSend || !names.length) return;
  const { thread, name } = view.chat;
  const text = t("chat.drop_confirm", { files: names.join(", "), name });
  if (await dialogs.confirm(t("chat.attach"), text, t("chat.send"), false)) {
    await attempt(() => api("send_dropped", { thread }));
  }
}

// ---- start ----

async function start() {
  app.info = await api("boot");
  app.prefs = app.info.prefs;
  app.tor = app.info.tor;
  await setLocale(app.prefs.locale);
  $("drop").textContent = t("chat.drop");
  drawTitleBar();
  if (app.info.error) {
    const known = { "already running": "start.running", "not writable": "start.readonly" }[app.info.error];
    $("gate").hidden = false;
    $("gate").append(
      h("div", { class: "gate" }, h("span", { class: "big-icon" }, icon("warn")), h("h1", {}, t("start.failed")), h("p", { class: "hint" }, known ? t(known, { path: app.info.dataDir }) : app.info.error)),
    );
    return;
  }
  view = new ChatView($("chat"), { chatMenu });
  await listen("core", onCore);
  await listen("files", onFiles);
  if (app.info.unlocked) showMain();
  else showGate(app.info.hasIdentity);
}

start().catch((err) => toast(String(err?.text ?? err), true));
