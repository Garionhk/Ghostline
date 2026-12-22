// Dialogs and menus.

import {
  $, LOCALES, api, attempt, button, copy, errorText, ghost, h, icon, iconButton, locale, qrImage, setLocale, t, toast,
} from "./util.js";

export const TIMES = [30, 300, 3600, 86400, 604800];

/** Open a dialog. `build(close)` returns its content. Resolves when closed. */
export function open(title, build, { wide = false } = {}) {
  return new Promise((resolve) => {
    let result;
    const close = (value) => {
      result = value;
      el.close();
    };
    const id = `dialog-${Date.now()}`;
    const el = h(
      "dialog",
      { class: wide ? "wide" : "", "aria-labelledby": id },
      h("header", {}, h("h2", { id }, title), iconButton("x", t("close"), () => close(), "icon-btn plain")),
    );
    el.append(...[build(close)].flat().filter(Boolean));
    el.addEventListener("close", () => {
      if (el.contains($("toast"))) document.body.append($("toast"));
      el.remove();
      resolve(result);
    });
    document.body.append(el);
    el.showModal();
  });
}

export function closeAll() {
  closeMenu();
  for (const el of document.querySelectorAll("dialog")) el.close();
}

export const confirm = (title, text, action, danger = true) =>
  open(title, (close) => [
    ...[text].flat().map((part) => h("p", {}, part)),
    h("footer", {}, button(t("cancel"), () => close(false)), button(action, () => close(true), danger ? "danger" : "accent")),
  ]).then(Boolean);

const warnAbout = (files) => t("reveal.text", { files: files.join(", ") });

/**
 * Send the files that were chosen or dropped. `ask` is a question to answer
 * first; files with details we cannot remove always need a confirmation.
 */
export async function sendFiles(thread, ask) {
  const { count, telling } = await api("check_files");
  if (!count) return;
  const questions = [ask, telling.length && warnAbout(telling)].filter(Boolean);
  if (questions.length && !(await confirm(t("chat.attach"), questions, t("chat.send"), telling.length > 0))) return;
  await api("send_files", { thread });
}

const field = (label, input, hint) =>
  h("label", { class: "field" }, h("span", {}, label), input, hint ? h("small", {}, hint) : null);

/** A form whose failure is shown next to its button. */
function form(content, action, submit, extra) {
  const error = h("p", { class: "error", role: "alert" });
  const go = h("button", { class: "btn accent", type: "submit" }, action);
  const onsubmit = async (event) => {
    event.preventDefault();
    error.textContent = "";
    go.disabled = true;
    try {
      await submit();
    } catch (err) {
      error.textContent = errorText(err);
    } finally {
      go.disabled = false;
    }
  };
  return h("form", { on: { submit: onsubmit } }, content, error, h("footer", {}, extra, go));
}

// ---- menu ----

let menuOpener;

/** Show a menu at a point or below an element. */
export function menu(at, items) {
  closeMenu();
  menuOpener = document.activeElement;
  const entries = items.filter(Boolean).map(([label, action, danger]) =>
    h("button", { type: "button", role: "menuitem", class: danger ? "danger" : "", on: { click: () => (closeMenu(), action()) } }, label),
  );
  if (!entries.length) return;
  const el = h("div", { id: "menu", role: "menu", on: { keydown: moveInMenu } }, entries);
  document.body.append(el);
  const box = at instanceof Element ? at.getBoundingClientRect() : null;
  const x = box ? box.right - el.offsetWidth : at.clientX;
  const y = box ? box.bottom + 4 : at.clientY;
  el.style.left = `${Math.max(8, Math.min(x, innerWidth - el.offsetWidth - 8))}px`;
  el.style.top = `${Math.max(8, Math.min(y, innerHeight - el.offsetHeight - 8))}px`;
  entries[0].focus();
}

export function closeMenu() {
  if (!$("menu")) return;
  $("menu").remove();
  menuOpener?.focus?.();
}

function moveInMenu(event) {
  const items = [...event.currentTarget.children];
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (step) items[(items.indexOf(document.activeElement) + step + items.length) % items.length].focus();
  else if (event.key === "Escape" || event.key === "Tab") closeMenu();
  else return;
  event.preventDefault();
  event.stopPropagation();
}

document.addEventListener("pointerdown", (e) => $("menu") && !$("menu").contains(e.target) && closeMenu());
addEventListener("blur", closeMenu);

// ---- identity and contacts ----

const number = (text) => h("p", { class: "number" }, text.split(" ").map((group) => h("span", {}, group)));

export async function myCard() {
  const me = await attempt(() => api("identity"));
  if (!me) return;
  await open(t("card.title"), () => [
    h("p", { class: "hint" }, t("card.hint")),
    qrImage(me.qr),
    h("textarea", { class: "card", readOnly: true, rows: 3, value: me.card, "aria-label": t("card.title") }),
    h("h3", {}, t("card.number")),
    number(me.number),
    h(
      "footer",
      {},
      button(t("card.export"), async () => (await attempt(() => api("export_card"))) && toast(t("saved"))),
      button(t("card.copy"), () => copy(me.card), "accent"),
    ),
  ]);
}

/** Returns the new contact's id. */
export async function addContact() {
  const id = await open(t("add.title"), (close) => {
    const card = h("textarea", { class: "card", rows: 5, autofocus: true, spellcheck: false, placeholder: "GL1:…", required: true });
    const fromFile = async () => {
      const added = await attempt(() => api("add_contact_from_file"));
      if (added != null) close(added);
    };
    return form(
      field(t("add.hint"), card),
      t("add.button"),
      async () => close(await api("add_contact", { card: card.value })),
      button(t("add.file"), fromFile, "left"),
    );
  });
  if (id == null) return undefined;
  const { contact } = await api("contact", { id });
  toast(t("add.done", { name: contact.name }));
  return id;
}

export async function verify(id) {
  const info = await attempt(() => api("contact", { id }));
  if (!info) return;
  const { name, verified } = info.contact;
  const set = (value, close) => async () => {
    await attempt(() => api("set_verified", { id, verified: value }));
    close();
  };
  await open(t("verify.title", { name }), (close) => [
    h("p", { class: "hint" }, t("verify.hint", { name })),
    h("h3", {}, t("verify.theirs", { name })),
    number(info.number),
    h("h3", {}, t("verify.mine")),
    number(info.mine),
    h("footer", {}, verified ? button(t("verify.undo"), set(false, close)) : button(t("verify.yes"), set(true, close), "accent")),
  ]);
}

export const rename = (contact) =>
  open(t("rename.title"), (close) => {
    const name = h("input", { value: contact.name, maxLength: 60, required: true, autofocus: true });
    return form(field(t("label.name"), name, t("rename.hint")), t("save"), async () => {
      await api("rename_contact", { id: contact.id, name: name.value });
      close();
    });
  });

export const timer = (contact) =>
  open(t("timer.title"), (close) => {
    const choose = (secs) => async () => {
      await attempt(() => api("set_disappear", { id: contact.id, secs }));
      close();
    };
    const option = (secs) =>
      h(
        "button",
        { type: "button", class: "option", "aria-pressed": String(contact.disappear === secs), on: { click: choose(secs) } },
        secs ? t(`time.${secs}`) : t("time.off"),
        contact.disappear === secs ? icon("check") : null,
      );
    return [h("p", { class: "hint" }, t("timer.hint")), h("div", { class: "options" }, [null, ...TIMES].map(option))];
  });

// ---- groups ----

const checkbox = (contact) =>
  h("label", { class: "check" }, h("input", { type: "checkbox", value: contact.id }), h("span", {}, contact.name));

/** Returns the new group's id. */
export const createGroup = (contacts) =>
  open(t("menu.new_group"), (close) => {
    const verified = contacts.filter((c) => c.verified);
    const name = h("input", { maxLength: 60, required: true, autofocus: true, placeholder: t("group.name_example") });
    const list = h("div", { class: "checks" }, verified.map(checkbox));
    return form(
      [
        field(t("group.name"), name),
        h("h3", {}, t("group.pick")),
        verified.length ? list : h("p", { class: "hint" }, t("group.no_verified")),
        h("p", { class: "hint" }, t("group.you_admin")),
      ],
      t("group.create"),
      async () => {
        const invite = [...list.querySelectorAll(":checked")].map((box) => Number(box.value));
        close(await api("create_group", { name: name.value, invite }));
      },
    );
  });

export async function members(id, contacts) {
  const group = await attempt(() => api("group", { id }));
  if (!group) return;
  await open(t("group.members", { name: group.name }), (close) => {
    // Reopen to show the new state.
    const act = (command, args) => async () => {
      await attempt(() => api(command, args));
      close();
      members(id, contacts);
    };
    const remove = (m) => async () => {
      const sure = await confirm(t("group.remove"), t("group.remove_confirm", { name: m.name }), t("group.remove"));
      if (sure) await act("remove_member", { group: id, contact: m.contact })();
    };
    const row = (m, badge) =>
      h(
        "li",
        {},
        h("span", { class: "name" }, m.contact === null ? `${m.name} (${t("group.you")})` : m.name),
        badge ? h("span", { class: "badge" }, badge) : null,
        group.admin && m.contact !== null ? button(t("group.remove"), remove(m), "small") : null,
      );
    const known = [...group.members, ...group.invited].map((m) => m.contact);
    const others = contacts.filter((c) => c.verified && !known.includes(c.id));
    const invite = (c) =>
      h("li", {}, h("span", { class: "name" }, c.name), button(t("group.invite"), act("invite", { group: id, contact: c.id }), "small accent"));
    return [
      h("p", { class: "hint" }, t(group.admin ? "group.you_admin" : "group.relay")),
      h(
        "ul",
        { class: "people" },
        group.members.map((m) => row(m, m.admin && t("group.admin"))),
        group.invited.map((m) => row(m, t("group.pending"))),
      ),
      group.admin && others.length ? [h("h3", {}, t("group.pick")), h("ul", { class: "people" }, others.map(invite))] : null,
    ].flat();
  });
}

// ---- settings ----

const select = (options, current, onchange) =>
  h(
    "select",
    { on: { change: (e) => onchange(e.target.value) } },
    options.map(([value, label]) => h("option", { value: String(value), selected: String(value) === String(current) }, label)),
  );

const toggle = (label, hint, checked) => {
  const box = h("input", { type: "checkbox", checked, role: "switch" });
  return [box, h("label", { class: "toggle" }, h("span", {}, label, h("small", {}, hint)), box)];
};

/** `app` offers prefs, savePrefs, wipe, relabel and info. */
export async function settings(app) {
  const now = await attempt(() => api("settings"));
  if (!now) return;
  const again = await open(t("settings.title"), (close) => {
    const language = async (value) => {
      await app.savePrefs({ locale: value });
      await setLocale(value);
      app.relabel();
      close("again");
    };
    const keepOptions = [["", t("settings.keep_off")]].concat(
      [3600, 86400, 604800, 2592000].map((s) => [s, t("settings.after", { time: t(`time.${s}`) })]),
    );
    const keep = (value) => attempt(() => api("set_keep", { secs: value ? Number(value) : null }));
    const lockOptions = [0, 1, 5, 15, 30].map((m) => [m, m ? t("settings.after", { time: t(`settings.minutes.${m}`) }) : t("settings.minutes.0")]);

    const [lan, lanRow] = toggle(t("settings.lan"), t("settings.lan_hint"), now.lan);
    const [tor, torRow] = toggle(t("settings.tor"), t("settings.tor_hint"), now.tor);
    const bridges = h("textarea", { class: "card", rows: 3, spellcheck: false, value: now.bridges.join("\n") });
    const network = () =>
      api("set_network", {
        lan: lan.checked,
        tor: tor.checked,
        bridges: bridges.value.split("\n").filter((line) => line.trim()),
      });
    lan.onchange = tor.onchange = () => attempt(network);
    const apply = button(t("settings.apply"), () => attempt(async () => (await network(), toast(t("saved")))), "small");

    const proxy = now.proxy ?? { kind: "", host: "", port: "", user: "", password: "" };
    const kinds = [["", t("settings.proxy_none")], ["socks5", "SOCKS5"], ["http", "HTTP"]];
    const kind = select(kinds, proxy.kind, () => (address.hidden = !kind.value));
    const text = (value, extra = {}) => h("input", { type: "text", value, spellcheck: false, autocomplete: "off", ...extra });
    const host = text(proxy.host, { placeholder: "127.0.0.1" });
    const port = text(proxy.port, { inputMode: "numeric", placeholder: "1080" });
    const user = text(proxy.user);
    const password = text(proxy.password, { type: "password" });
    const address = h(
      "div",
      { class: "proxy", hidden: !proxy.kind },
      field(t("settings.proxy_host"), host),
      field(t("settings.proxy_port"), port),
      field(t("settings.proxy_user"), user),
      field(t("settings.proxy_password"), password),
    );
    const [webPorts, webPortsRow] = toggle(t("settings.web_ports"), t("settings.web_ports_hint"), now.webPorts);
    const restrict = async () => {
      // Anything that is no port becomes 0, which is refused.
      const number = /^\d{1,5}$/.test(port.value.trim()) && Number(port.value) < 65536 ? Number(port.value) : 0;
      const chosen = { kind: kind.value, host: host.value, port: number, user: user.value, password: password.value };
      await api("set_restrictions", { proxy: kind.value ? chosen : null, webPorts: webPorts.checked });
      toast(t("saved"));
    };

    return [
      field(t("settings.language"), select(Object.entries(LOCALES), locale, language)),
      field(t("settings.auto_lock"), select(lockOptions, app.prefs.autoLockMinutes, (m) => app.savePrefs({ autoLockMinutes: Number(m) }))),
      field(t("settings.keep"), select(keepOptions, now.keepSecs ?? "", keep)),
      h("h3", {}, t("settings.network")),
      lanRow,
      torRow,
      button(t("settings.renew"), async () => {
        if (!(await confirm(t("settings.renew"), t("settings.renew_text"), t("settings.renew"), false))) return;
        await attempt(async () => (await api("renew_onion"), toast(t("settings.renewed"))));
      }),
      h("details", { open: now.bridges.length > 0 }, h("summary", {}, t("settings.bridges")), field(t("settings.bridges_hint"), bridges), apply),
      h(
        "details",
        { class: "restricted", open: Boolean(now.proxy) || now.webPorts },
        h("summary", {}, t("settings.restricted")),
        field(t("settings.proxy"), kind),
        address,
        h("p", { class: "hint" }, t("settings.proxy_hint")),
        webPortsRow,
        button(t("settings.apply"), () => attempt(restrict), "small"),
      ),
      h("hr"),
      button(t("settings.passphrase"), () => changePassphrase(app.info.minPassphrase)),
      h("p", { class: "hint path" }, `${t("settings.data")}: ${app.info.dataDir}`),
      h("section", { class: "danger-zone" }, h("h3", {}, t("settings.danger")), button(t("wipe.button"), app.wipe, "danger")),
      h("p", { class: "hint" }, `Ghostline ${app.info.version}`),
    ];
  });
  if (again) await settings(app);
}

const secret = (label, autocomplete, extra = {}) => {
  const input = h("input", { type: "password", required: true, autocomplete, ...extra });
  return [input, field(label, input)];
};

const changePassphrase = (n) =>
  open(t("settings.passphrase"), (close) => {
    const [old, oldRow] = secret(t("label.passphrase_old"), "current-password", { autofocus: true });
    const [next, nextRow] = secret(t("label.passphrase_new", { n }), "new-password");
    const [again, againRow] = secret(t("label.passphrase_again"), "new-password");
    return form([oldRow, nextRow, againRow], t("save"), async () => {
      if (next.value !== again.value) throw { code: "mismatch" };
      await api("change_passphrase", { old: old.value, new: next.value });
      close();
      toast(t("passphrase.changed"));
    });
  });

// ---- before the main view ----

/** The screen for creating an identity or unlocking. */
export function gate({ hasIdentity, minPassphrase }) {
  const error = h("p", { class: "error", role: "alert" });
  const pass = h("input", {
    type: "password", required: true, placeholder: t("label.passphrase"), "aria-label": t("label.passphrase"),
    autocomplete: hasIdentity ? "current-password" : "new-password",
  });
  const name = h("input", { required: true, maxLength: 60, placeholder: t("label.name"), "aria-label": t("label.name") });
  const again = h("input", {
    type: "password", required: true, placeholder: t("label.passphrase_again"),
    "aria-label": t("label.passphrase_again"), autocomplete: "new-password",
  });
  const label = t(hasIdentity ? "unlock.button" : "create.button");
  const go = h("button", { class: "btn accent", type: "submit" }, label);
  const submit = async (event) => {
    event.preventDefault();
    error.textContent = "";
    go.disabled = true;
    go.textContent = t(hasIdentity ? "unlock.working" : "create.working");
    try {
      if (hasIdentity) {
        await api("unlock", { passphrase: pass.value });
      } else {
        if (pass.value !== again.value) throw { code: "mismatch" };
        await api("create_identity", { name: name.value, passphrase: pass.value });
      }
    } catch (err) {
      error.textContent = errorText(err);
      pass.select();
      pass.focus();
    } finally {
      go.disabled = false;
      go.textContent = label;
    }
  };
  const el = h(
    "form",
    { class: "gate", on: { submit } },
    hasIdentity ? h("span", { class: "big-icon" }, icon("lock")) : ghost("ghost"),
    h("h1", {}, t(hasIdentity ? "unlock.title" : "create.title")),
    h("p", { class: "hint" }, t(hasIdentity ? "unlock.hint" : "create.hint")),
    hasIdentity ? [pass] : [name, pass, h("small", {}, t("passphrase.min", { n: minPassphrase })), again],
    go,
    error,
  );
  queueMicrotask(() => (hasIdentity ? pass : name).focus());
  return el;
}
