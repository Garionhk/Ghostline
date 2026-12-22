// The open conversation.

import {
  api, attempt, avatar, bytes, button, clock, copy, day, ghost, h, icon, iconButton, t, toast,
} from "./util.js";
import * as dialogs from "./dialogs.js";

const PAGE = 50;
/** Picture formats shown inside the app, after a click. Others can be saved. */
const PICTURES = ["image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp"];

export class ChatView {
  /** `app` offers contacts(), select(), refresh() and chatMenu(). */
  constructor(root, app) {
    this.root = root;
    this.app = app;
    this.drafts = new Map();
    this.clear();
  }

  /** Forget everything shown, for example when locking. */
  clear(forgetDrafts = false) {
    if (forgetDrafts) this.drafts.clear();
    this.releaseMedia();
    this.chat = null;
    this.messages = [];
    this.rows = new Map();
    this.root.replaceChildren(
      h("div", { class: "nothing" }, ghost("ghost"), h("h2", {}, t("chat.none")), h("p", {}, t("chat.none_hint"))),
    );
  }

  releaseMedia() {
    for (const url of this.urls ?? []) URL.revokeObjectURL(url);
    this.urls = [];
    this.players = new Map();
  }

  async open(chat) {
    this.saveDraft();
    this.releaseMedia();
    this.chat = chat;
    this.id = chat.id;
    this.messages = [];
    this.rows = new Map();
    this.hasOlder = false;
    this.firstUnread = null;
    this.stick = true;

    this.header = h("header", { class: "chat-header" });
    this.list = h("ol", { class: "messages", "aria-live": "polite", "aria-label": t("side.title") });
    this.scroller = h("div", { class: "scroller", tabIndex: 0, on: { scroll: () => this.scrolled() } }, this.list);
    this.jump = iconButton("down", t("chat.new"), () => this.toBottom(), "icon-btn jump");
    this.jump.hidden = true;
    this.input = h("textarea", {
      rows: 1, maxLength: 60000, value: this.drafts.get(this.id) ?? "",
      on: { input: () => this.grow(), keydown: (e) => this.key(e) },
    });
    this.footer = h("footer", { class: "composer" });
    // Stay at the end when the window or the composer changes size.
    this.resizer?.disconnect();
    this.resizer = new ResizeObserver(() => this.stick && this.toBottom());
    this.resizer.observe(this.scroller);
    this.root.replaceChildren(this.header, h("div", { class: "thread" }, this.scroller, this.jump), this.footer);
    this.footerKind = null;
    this.update(chat);
    await this.load(chat.unread);
    this.grow();
  }

  saveDraft() {
    if (this.chat && this.input) this.drafts.set(this.id, this.input.value);
  }

  // ---- header and composer ----

  /** Show the current state of the contact or group. */
  update(chat) {
    this.chat = chat;
    const { contact, group } = chat;
    let status;
    if (contact) {
      status = h("span", { class: contact.online ? "online" : "" }, t(contact.online ? "presence.online" : "presence.offline"));
    } else {
      const n = group.members.length;
      const count = n === 1 ? t("group.count_one") : t("group.count", { n });
      status = h("span", { title: t(group.admin ? "group.you_admin" : "group.relay") }, `${count} · ${group.members.map((m) => m.name).join(", ")}`);
    }
    const pill =
      contact &&
      h(
        "button",
        { type: "button", class: `pill${contact.verified ? " ok" : ""}`, on: { click: () => dialogs.verify(contact.id) } },
        icon(contact.verified ? "check" : "warn"),
        t(contact.verified ? "badge.verified" : "badge.unverified"),
      );
    const timer = contact && iconButton("clock", t("timer.title"), () => dialogs.timer(contact));
    if (timer && contact.disappear) {
      timer.classList.add("active");
      timer.append(t(`time.short.${contact.disappear}`));
    }
    const more = iconButton("more", t("menu.members"), () => this.app.chatMenu(this.chat, more));
    more.setAttribute("aria-label", "⋯");
    more.removeAttribute("title");
    // Rebuilding would close nothing important, but keep the keyboard focus.
    const focused = [...this.header.querySelectorAll("button")].indexOf(document.activeElement);
    this.header.replaceChildren(
      avatar(chat.name, { group: !!group, online: contact?.online }),
      h("div", { class: "who" }, h("div", { class: "title" }, h("h1", {}, chat.name), pill), h("p", {}, status)),
      ...[timer, more].filter(Boolean),
    );
    if (focused >= 0) this.header.querySelectorAll("button")[focused]?.focus();
    this.updateFooter();
  }

  updateFooter() {
    const { group } = this.chat;
    const kind = !group ? "write" : group.status !== "active" ? group.status : group.member ? "write" : "waiting";
    if (kind === this.footerKind) return;
    this.footerKind = kind;
    if (kind === "write") {
      const label = t(group ? "chat.group_placeholder" : "chat.placeholder");
      this.input.placeholder = label;
      this.input.setAttribute("aria-label", label);
      const send = h("button", { class: "btn accent send", type: "button", on: { click: () => this.send() } }, t("chat.send"), icon("send"));
      const attach = () =>
        attempt(async () => {
          const { thread } = this.chat;
          await api("choose_files");
          await dialogs.sendFiles(thread);
        });
      this.footer.replaceChildren(iconButton("clip", t("chat.attach"), attach, "icon-btn large"), this.input, send);
      this.input.focus();
    } else if (kind === "invited") {
      const answer = (accept) => () => attempt(() => api("answer_invite", { group: group.id, accept }));
      this.footer.replaceChildren(
        h("p", {}, t("group.invited")),
        button(t("group.decline"), answer(false)),
        button(t("group.join"), answer(true), "accent"),
      );
    } else {
      this.footer.replaceChildren(h("p", {}, t(`group.${kind}`)));
    }
  }

  grow() {
    this.input.style.height = "auto";
    this.input.style.height = `${Math.min(this.input.scrollHeight + 2, 160)}px`;
  }

  key(event) {
    // While composing, Enter chooses a word, for example in Chinese input.
    if (event.key !== "Enter" || event.shiftKey || event.isComposing || event.keyCode === 229) return;
    event.preventDefault();
    this.send();
  }

  async send() {
    const text = this.input.value;
    if (!text.trim() || this.sending) return;
    this.sending = true;
    this.stick = true;
    const { thread } = this.chat;
    const id = this.id;
    const sent = await attempt(async () => (await api("send_text", { thread, text }), true));
    this.sending = false;
    if (!sent) return;
    this.drafts.delete(id);
    if (id === this.id && this.input.value === text) {
      this.input.value = "";
      this.grow();
      this.input.focus();
    }
  }

  // ---- messages ----

  async load(unread = 0) {
    const id = this.id;
    const limit = Math.max(PAGE, Math.min(200, this.messages.length || unread + 10));
    const latest = await attempt(() => api("messages", { thread: this.chat.thread, before: null, limit }));
    if (!latest || id !== this.id) return;
    // Keep older pages that were loaded before.
    const first = latest[0];
    const cut = first ? this.messages.findIndex((m) => m.key === first.key) : -1;
    const older = cut > 0 ? this.messages.slice(0, cut) : [];
    if (!older.length) this.hasOlder = latest.length === limit;
    if (unread) this.firstUnread = latest.filter((m) => m.author !== null).at(-unread)?.key ?? null;
    this.show([...older, ...latest]);
  }

  async loadOlder() {
    const id = this.id;
    const page = await attempt(() => api("messages", { thread: this.chat.thread, before: this.messages[0].key, limit: PAGE }));
    if (!page || id !== this.id) return;
    this.hasOlder = page.length === PAGE;
    const height = this.scroller.scrollHeight;
    this.stick = false;
    this.show([...page, ...this.messages]);
    this.scroller.scrollTop += this.scroller.scrollHeight - height;
  }

  /** Bring the list up to date, reusing what has not changed. */
  show(messages) {
    const grew = messages.at(-1)?.key !== this.messages.at(-1)?.key;
    this.messages = messages;
    const rows = new Map();
    const items = [];
    if (this.hasOlder) items.push(h("li", { class: "note" }, button(t("chat.older"), () => this.loadOlder(), "small")));
    let lastDay = null;
    let lastAuthor;
    for (const message of messages) {
      const today = day(message.ts);
      if (today !== lastDay) {
        items.push(h("li", { class: "note" }, today));
        lastDay = today;
        lastAuthor = undefined;
      }
      if (message.key === this.firstUnread) items.push(h("li", { class: "note new" }, t("chat.new")));
      const showAuthor = this.chat.group && message.author !== null && message.author !== lastAuthor;
      lastAuthor = message.author;
      const paused = message.status === "receiving" && this.chat.contact?.online === false;
      const state = JSON.stringify([message, showAuthor, this.chat.group?.members.length, paused]);
      const old = this.rows.get(message.key);
      const row = old?.state === state ? old : { state, el: this.row(message, showAuthor) };
      rows.set(message.key, row);
      items.push(row.el);
    }
    if (!messages.length) items.push(h("li", { class: "note" }, t("chat.empty")));
    this.rows = rows;
    this.list.replaceChildren(...items);
    if (this.stick) this.toBottom();
    else if (grew) this.jump.hidden = false;
  }

  row(m, showAuthor) {
    const mine = m.author === null;
    const all = (this.chat.group?.members.length ?? 1) - 1;
    const receiving = m.status === "receiving";
    let status = "";
    if (mine) {
      status = t(`status.${m.status}`);
      if (this.chat.group && m.delivered_to) status = t("status.read_by", { n: m.delivered_to, all: Math.max(all, m.delivered_to) });
    } else if (receiving && !m.held) {
      status = this.progressText(m);
    }
    const meta = h(
      "p",
      { class: "meta" },
      m.expires ? h("span", { title: t("chat.expires", { when: `${day(m.expires)} ${clock(m.expires)}` }) }, icon("clock")) : null,
      m.timer ? h("span", { title: t("chat.timer") }, icon("clock")) : null,
      h("time", {}, clock(m.ts)),
      status ? h("span", receiving ? { class: "progress-text", "aria-live": "off" } : {}, status) : null,
    );
    const body = m.kind === "text" ? h("p", { class: "text" }, m.text) : this.file(m);
    const bubble = h("div", { class: "bubble" }, showAuthor ? h("p", { class: "author" }, m.author) : null, body, meta);
    const menu = (event) => {
      if (getSelection().toString()) return;
      event.preventDefault();
      dialogs.menu(event, [
        m.kind === "text" && [t("menu.copy"), () => copy(m.text)],
        m.kind !== "text" && m.status !== "receiving" && [t("file.save"), () => this.save(m)],
        [t("menu.delete_message"), () => this.remove(m), true],
      ]);
    };
    return h("li", { class: mine ? "mine" : "theirs", on: { contextmenu: menu } }, bubble);
  }

  async remove(m) {
    if (await dialogs.confirm(t("menu.delete_message"), t("delete.message"), t("delete.button"))) {
      await attempt(() => api("delete_message", { key: m.key }));
    }
  }

  // ---- files ----

  file(m) {
    const ready = m.status !== "receiving";
    const actions = h("div", { class: "actions" });
    const el = h(
      "div",
      { class: "file" },
      h("div", { class: "file-head" }, icon(m.kind), h("span", { class: "name" }, m.text), h("small", {}, bytes(m.size))),
      actions,
    );
    if (m.held) {
      const accept = () => attempt(() => api("accept_file", { key: m.key }));
      const decline = () => attempt(() => api("delete_message", { key: m.key }));
      el.insertBefore(h("p", { class: "held" }, t("file.held")), actions);
      actions.append(button(t("file.accept"), accept, "small accent"), button(t("file.decline"), decline, "small"));
      return el;
    }
    if (!ready) {
      el.append(h("progress", { max: m.size, value: m.received ?? 0, "aria-label": t("file.progress") }));
      return el;
    }
    // Nothing is opened until the user asks: decoding a file from someone else
    // always carries some risk.
    if (PICTURES.includes(m.mime)) actions.append(button(t("file.view"), () => this.view(m), "small"));
    if (m.kind === "audio") {
      const play = button(t("file.play"), async () => {
        const url = await this.fetch(m);
        if (!url) return;
        const player = h("audio", { controls: true, src: url, autoplay: true, on: { error: () => toast(t("file.broken"), true) } });
        this.players.set(m.key, player);
        play.replaceWith(player);
      }, "small");
      actions.append(this.players.get(m.key) ?? play);
    }
    actions.append(button(t("file.save"), () => this.save(m), "small"));
    return el;
  }

  progressText(m) {
    // 100 % is for the finished file, which has been checked as well.
    const n = Math.min(99, Math.floor((100 * (m.received ?? 0)) / Math.max(1, m.size)));
    return t(this.chat.contact?.online === false ? "status.paused" : "status.receiving", { n, done: bytes(m.received ?? 0) });
  }

  /** More of a file has arrived. */
  progress(key, received) {
    const m = this.messages.find((message) => message.key === key);
    const el = this.rows.get(key)?.el;
    if (m?.status !== "receiving" || m.held || !el) return;
    m.received = received;
    el.querySelector("progress").value = received;
    el.querySelector(".progress-text").textContent = this.progressText(m);
  }

  async fetch(m) {
    const data = await attempt(() => api("attachment", { key: m.key }));
    if (!data) return null;
    const url = URL.createObjectURL(new Blob([data], { type: m.mime }));
    this.urls.push(url);
    return url;
  }

  async view(m) {
    const url = await this.fetch(m);
    if (!url) return;
    await dialogs.open(
      m.text,
      (close) => {
        const failed = () => {
          close();
          toast(t("file.broken"), true);
        };
        return [
          h("img", { class: "picture", src: url, alt: m.text, on: { error: failed } }),
          h("footer", {}, button(t("file.save"), () => this.save(m))),
        ];
      },
      { wide: true },
    );
    URL.revokeObjectURL(url);
  }

  async save(m) {
    if (await attempt(() => api("save_attachment", { key: m.key }))) toast(t("saved"));
  }

  // ---- scrolling ----

  scrolled() {
    const { scrollTop, clientHeight, scrollHeight } = this.scroller;
    this.stick = scrollTop + clientHeight >= scrollHeight - 48;
    if (this.stick) this.jump.hidden = true;
  }

  toBottom() {
    this.scroller.scrollTop = this.scroller.scrollHeight;
    this.stick = true;
    this.jump.hidden = true;
  }
}
