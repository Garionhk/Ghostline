// Drives the real desktop app and checks what it shows. Windows only, because
// it uses WebView2's debugging port.
//
//   cargo build -p gl-app -p gl-cli
//   node tools/ui-test.mjs [folder for screenshots]
//
// It opens windows, uses the local network, and keeps its data in a temporary
// folder.

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { setTimeout as sleep } from "node:timers/promises";

const bin = resolve(import.meta.dirname, "../target/debug");
const shots = process.argv[2];
if (shots) mkdirSync(shots, { recursive: true });
const temp = mkdtempSync(join(tmpdir(), "ghostline-ui-"));
const running = [];
const friends = [];

async function until(what, check, seconds = 30) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await sleep(60);
  }
}

/** The desktop app. */
class App {
  static async start(name, port) {
    const app = new App();
    app.name = name;
    app.errors = [];
    app.process = spawn(join(bin, "ghostline.exe"), {
      env: {
        ...process.env,
        GHOSTLINE_DATA_DIR: join(temp, name),
        WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-port=${port}`,
      },
      stdio: ["ignore", "ignore", "inherit"],
    });
    running.push(app.process);
    const target = await until("the window", async () => {
      const list = await fetch(`http://127.0.0.1:${port}/json`).then((r) => r.json()).catch(() => []);
      return list.find((t) => t.type === "page" && t.url.includes("tauri.localhost"));
    });
    app.socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((done) => (app.socket.onopen = done));
    app.waiting = new Map();
    app.socket.onmessage = ({ data }) => {
      const message = JSON.parse(data);
      if (message.id) app.waiting.get(message.id)(message);
      else if (message.method === "Runtime.exceptionThrown") app.errors.push(message.params.exceptionDetails);
      else if (message.method === "Log.entryAdded" && message.params.entry.level === "error") app.errors.push(message.params.entry);
    };
    await app.send("Runtime.enable");
    await app.send("Log.enable");
    await app.send("Emulation.setFocusEmulationEnabled", { enabled: true });
    return app;
  }

  id = 0;
  send(method, params = {}) {
    const id = ++this.id;
    this.socket.send(JSON.stringify({ id, method, params }));
    return new Promise((done) => this.waiting.set(id, done));
  }

  async eval(expression) {
    const { result } = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (result.exceptionDetails) throw new Error(`${expression}: ${JSON.stringify(result.exceptionDetails.exception)}`);
    return result.result.value;
  }

  /** JavaScript finding a visible element by selector and, optionally, text. */
  static find(selector, text) {
    return `[...document.querySelectorAll(${JSON.stringify(selector)})].findLast((e) => e.checkVisibility() && ${
      text === undefined ? "true" : `(e.textContent + "|" + (e.title ?? "") + "|" + (e.value ?? "")).includes(${JSON.stringify(text)})`
    })`;
  }

  see(selector, text, seconds) {
    return until(`${this.name} shows ${selector} ${text ?? ""}`, () => this.eval(`!!${App.find(selector, text)}`), seconds);
  }

  gone(selector, text) {
    return until(`${this.name} hides ${selector} ${text ?? ""}`, () => this.eval(`!${App.find(selector, text)}`));
  }

  /** A real mouse click, which fails if something covers the element. */
  async click(selector, text, mouse = "left") {
    await this.see(selector, text);
    const spot = await until(`${this.name} can click ${selector} ${text ?? ""}`, () =>
      this.eval(`(() => {
        const e = ${App.find(selector, text)};
        e.scrollIntoView({ block: "nearest" });
        const b = e.getBoundingClientRect();
        const [x, y] = [b.x + b.width / 2, b.y + b.height / 2];
        const top = document.elementFromPoint(x, y);
        return !e.disabled && top && (e.contains(top) || top.contains(e)) ? { x, y } : null;
      })()`),
    );
    const args = { ...spot, button: mouse, clickCount: 1 };
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", ...spot });
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", ...args });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", ...args });
  }

  async type(selector, text, which) {
    await this.click(selector, which);
    await this.eval(`document.activeElement.select?.()`);
    await this.send("Input.insertText", { text });
  }

  async press(key, modifiers = 0) {
    const code = { Enter: 13, Escape: 27, Tab: 9, ArrowDown: 40 }[key] ?? key.toUpperCase().charCodeAt(0);
    const event = { key, windowsVirtualKeyCode: code, modifiers, text: key === "Enter" ? "\r" : undefined };
    await this.send("Input.dispatchKeyEvent", { type: event.text ? "keyDown" : "rawKeyDown", ...event });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...event, text: undefined });
  }

  async shot(name) {
    if (!shots) return;
    await sleep(250);
    const { result } = await this.send("Page.captureScreenshot", { format: "png" });
    writeFileSync(join(shots, `${name}.png`), Buffer.from(result.data, "base64"));
  }

  text(selector) {
    return this.eval(`${App.find(selector)}?.textContent ?? ""`);
  }
}

/** The command-line app, as someone to talk to. */
class Friend {
  constructor(name) {
    this.name = name;
    this.lines = [];
    this.all = [];
    this.process = spawn(join(bin, "ghostline-cli.exe"), ["--no-tor", "--data-dir", join(temp, name)]);
    running.push(this.process);
    friends.push(this);
    createInterface(this.process.stdout).on("line", (line) => (this.lines.push(line), this.all.push(line)));
    for (const line of [name, "passphrase", "passphrase"]) this.say(line);
  }
  say(line) {
    this.process.stdin.write(`${line}\n`);
  }
  expect(text) {
    return until(`${this.name} prints ${text}`, () => {
      const i = this.lines.findIndex((line) => line.includes(text));
      return i >= 0 && this.lines.splice(0, i + 1).at(-1);
    });
  }
  async card() {
    this.say("/card");
    return (await this.expect("GL1:")).match(/GL1:\S+/)[0];
  }
}

const step = (text) => console.log(`- ${text}`);
const same = (a, b, what) => {
  if (a !== b) throw new Error(`${what}: got ${JSON.stringify(a)}, expected ${JSON.stringify(b)}`);
};

async function test() {
  const app = await App.start("Ann", 9333);

  step("create an identity");
  await app.eval(`window.__TAURI__.core.invoke("set_prefs", { prefs: { locale: "en", autoLockMinutes: 15 } }).then(() => location.reload())`);
  await app.see(".gate h1", "Welcome");
  await app.shot("01-create");
  await app.type(".gate input:first-of-type", "Ann Chan 小安");
  await app.eval(`document.querySelectorAll(".gate input")[1].focus()`);
  await app.send("Input.insertText", { text: "correct horse" });
  await app.eval(`document.querySelectorAll(".gate input")[2].focus()`);
  await app.send("Input.insertText", { text: "correct mouse" });
  await app.press("Enter");
  await app.see(".gate .error", "do not match");
  await app.type(".gate input:last-of-type", "correct horse");
  await app.click(".gate button");
  await app.see(".empty", "No contacts yet");
  await app.shot("02-empty");

  step("my card");
  await app.click("#me");
  await app.see("dialog .qr");
  await app.shot("03-card");
  const card = await app.eval(`document.querySelector("dialog textarea").value`);
  await app.click("dialog button", "Copy card");
  await app.see("#toast", "Copied");
  await app.press("Escape");
  await app.gone("dialog");

  step("add contacts");
  const [bob, eve] = [new Friend("Bob"), new Friend("Eve")];
  await app.click("#sidebar .icon-btn", "Add contact");
  await app.type("dialog textarea", "GL1:nonsense");
  await app.click("dialog button", "Add");
  await app.see("dialog .error", "invalid or damaged");
  await app.type("dialog textarea", await bob.card());
  await app.press("Tab");
  await app.click("dialog button[type=submit]");
  await app.see(".chat-header h1", "Bob");
  bob.say(`/add ${card}`);
  await app.see(".chat-header .online", "Online");
  await app.see(".pill", "not verified");

  step("chat in both directions");
  await app.type(".composer textarea", "Hello <b>Bob</b> & 你好");
  await app.press("Enter");
  await bob.expect("new message in Ann");
  await app.see(".mine .meta", "delivered");
  same(await app.eval(`document.querySelector(".composer textarea").value`), "", "composer after sending");
  same(await app.text(".mine .text"), "Hello <b>Bob</b> & 你好", "message");
  bob.say("/open 1");
  bob.say("Hi Ann! Did you get home all right?");
  await app.see(".theirs .text", "Hi Ann");
  await app.type(".composer textarea", "Line one");
  await app.press("Enter", 8);
  await app.send("Input.insertText", { text: "line two" });
  await app.press("Enter");
  await bob.expect("Line one");

  step("files");
  const picture = join(temp, "sunset.png");
  await makePicture(app, picture);
  bob.say(`/send ${picture}`);
  await app.see(".theirs .file .name", "sunset.png");
  await app.click(".theirs .file button", "View");
  await until("the picture is shown", () => app.eval(`document.querySelector("dialog img")?.naturalWidth === 320`));
  await app.shot("04-picture");
  await app.press("Escape");
  await app.gone("dialog");
  const fake = join(temp, "fake.png");
  writeFileSync(fake, "this is not a picture");
  bob.say(`/send ${fake}`);
  await app.see(".theirs .file .name", "fake.png");
  await app.click(".theirs .file button", "View");
  await app.see("#toast", "cannot be shown");
  await app.gone("dialog");

  step("verify");
  await app.click(".pill");
  await app.see("dialog .number");
  bob.say("/number 1");
  const theirs = (await bob.expect("Theirs:")).replace(/\D/g, "");
  same(await app.eval(`document.querySelectorAll("dialog .number")[1].textContent`), theirs, "safety number");
  await app.shot("05-verify");
  await app.click("dialog button", "They match");
  await app.see(".pill.ok");

  step("disappearing messages");
  await app.click(".chat-header .icon-btn", "Disappearing");
  await app.click(".option", "30 seconds");
  await app.see(".chat-header .icon-btn.active", "30s");
  await app.type(".composer textarea", "This will vanish");
  await app.click(".send");
  await app.see(".mine .text", "vanish");
  const sentAt = Date.now();
  await app.shot("06-chat");

  step("a group");
  await app.click("#sidebar .icon-btn", "Add contact");
  await app.type("dialog textarea", await eve.card());
  await app.click("dialog button[type=submit]");
  await app.see(".chat-header h1", "Eve");
  eve.say(`/add ${card}`);
  await app.see(".chat-header .online");
  await app.click(".pill");
  await app.click("dialog button", "They match");
  await app.see(".pill.ok");
  await app.click("#sidebar .icon-btn", "New group");
  await app.click("dialog .check input");
  same(await app.eval(`document.activeElement.type`), "checkbox", "focus after a click");
  await app.click("dialog .check input");
  await app.type("dialog .field input", "Weekend hikers");
  await app.click("dialog .check", "Bob");
  await app.click("dialog .check", "Eve");
  same(await app.eval(`document.querySelectorAll("dialog .check :checked").length`), 2, "ticked members");
  await app.shot("07-new-group");
  await app.click("dialog button", "Create group");
  await app.see(".chat-header h1", "Weekend hikers");
  for (const friend of [bob, eve]) {
    await friend.expect("group Weekend hikers changed");
    friend.say("/accept 1");
    friend.say("/join 1");
  }
  await app.see(".chat-header p", "3 members");
  // Members can write once the admin's confirmation has reached them.
  await sleep(1000);
  bob.say("Shall we go on Sunday?");
  await app.see(".theirs .text", "on Sunday");
  eve.say("Yes! 我帶點心");
  await app.see(".theirs .author", "Eve");
  await app.type(".composer textarea", "Great, 8:30 at the station.");
  await app.press("Enter");
  await app.see(".mine .meta", "delivered to 2 of 2");
  await app.shot("08-group");
  await app.click(".chat-header .icon-btn:last-child");
  await app.click("#menu button", "Members");
  await app.see(".people li", "Eve");
  await app.shot("09-members");
  await app.press("Escape");

  step("unread count and conversation list");
  bob.say("/open 1");
  bob.say("One more thing");
  bob.say("Bring water!");
  await app.see(".chat-row .unread", "2");
  same(await app.eval(`document.title`), "(2) Ghostline", "title");
  await app.type("#search", "hik");
  await until("the list is filtered", () => app.eval(`document.querySelectorAll(".chat-row").length === 1`));
  await app.eval(`(() => { const s = document.querySelector("#search"); s.value = ""; s.dispatchEvent(new Event("input")); })()`);
  await app.click(".chat-row", "Bob");
  await app.see(".note.new");
  await app.gone(".chat-row .unread");

  step("the message disappeared");
  await until("it is gone", () => app.eval(`!${App.find(".mine .text", "vanish")}`), 60);
  if (Date.now() - sentAt < 28_000) throw new Error("it disappeared too early");

  step("lock and unlock");
  await app.type(".composer textarea", "unsent secret");
  await app.press("l", 2);
  await app.see(".gate h1", "Locked");
  same(await app.eval(`/Bob|hikers|unsent/.test(document.documentElement.outerHTML)`), false, "names left in the page while locked");
  bob.say("Are you asleep?");
  await app.type(".gate input", "wrong passphrase");
  await app.press("Enter");
  await app.see(".gate .error", "Wrong passphrase");
  await app.shot("10-locked");
  await app.type(".gate input", "correct horse");
  await app.press("Enter");
  await app.see(".chat-row .preview", "asleep");

  step("settings and languages");
  await app.click("#sidebar .icon-btn", "Settings");
  await app.see("dialog h2", "Settings");
  await app.shot("11-settings");
  for (const [locale, title, empty] of [["zh-Hant", "設定", "請選擇對話"], ["zh-Hans", "设置", "请选择对话"], ["en", "Settings", "Select a conversation"]]) {
    await app.eval(`(() => { const s = document.querySelector("dialog select"); s.value = "${locale}"; s.dispatchEvent(new Event("change")); })()`);
    await app.see("dialog h2", title);
    if (locale === "zh-Hant") await app.shot("12-settings-zh");
    await app.see(".nothing h2", empty);
  }
  await app.click("dialog summary", "Bridges");
  await app.type("dialog details textarea", "obfs4 not\u0007valid");
  await app.click("dialog button", "Apply");
  await app.see("#toast", "bridges is not valid");
  await app.press("Escape");

  step("delete a message, leave a conversation");
  await app.click(".chat-row", "Bob");
  await app.click(".mine .bubble", "Line one", "right");
  await app.click("#menu button", "Delete for me");
  await app.click("dialog button.danger");
  await app.gone(".mine .text", "Line one");
  await app.click(".chat-row", "Eve", "right");
  await app.click("#menu button", "Delete contact");
  await app.click("dialog button.danger");
  await app.see("#toast", "Leave the group you share");

  step("a second copy with the same data");
  const second = spawn(join(bin, "ghostline.exe"), { env: { ...process.env, GHOSTLINE_DATA_DIR: join(temp, "Ann") }, stdio: "ignore" });
  running.push(second);
  await sleep(2500);
  same(await app.eval("1 + 1"), 2, "the first copy still works");
  second.kill();

  step("restart");
  await app.press("Escape");
  const exited = new Promise((done) => app.process.on("exit", done));
  await app.click(".win-btn.close");
  await Promise.race([exited, sleep(8000).then(() => Promise.reject(new Error("it does not close")))]);
  const after = await App.start("Ann", 9334);
  await after.type(".gate input", "correct horse");
  await after.press("Enter");
  await after.click(".chat-row", "Weekend hikers");
  await after.see(".theirs .text", "on Sunday");

  step("wipe");
  await after.press("w", 2 | 8);
  await after.see("dialog h2", "Destroy all data?");
  await after.shot("13-wipe");
  await after.click("dialog button", "Destroy everything");
  await after.see(".gate h1", "Welcome");

  for (const { name, errors } of [app, after]) {
    if (errors.length) throw new Error(`errors in ${name}'s console: ${JSON.stringify(errors, null, 1)}`);
  }
}

/** Let the web view paint a picture and store it. */
async function makePicture(app, path) {
  const url = await app.eval(`(() => {
    const c = Object.assign(document.createElement("canvas"), { width: 320, height: 200 });
    const g = c.getContext("2d");
    const sky = g.createLinearGradient(0, 0, 0, 200);
    sky.addColorStop(0, "#2b1055"); sky.addColorStop(1, "#ff6a00");
    g.fillStyle = sky; g.fillRect(0, 0, 320, 200);
    g.fillStyle = "#ffd27a"; g.beginPath(); g.arc(160, 150, 36, 0, 7); g.fill();
    return c.toDataURL("image/png");
  })()`);
  writeFileSync(path, Buffer.from(url.split(",")[1], "base64"));
}

let failed = false;
try {
  await test();
  console.log("everything works");
} catch (err) {
  failed = true;
  console.error(err);
  for (const { name, all } of friends) console.error(`${name} saw:`, all.slice(-12));
} finally {
  for (const process of running) process.kill();
  await sleep(1500);
  rmSync(temp, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
}
process.exit(failed ? 1 : 0);
