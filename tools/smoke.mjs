// Starts the portable version, checks that it comes up, and takes a picture of
// the screen as smoke.png. Used by the build machines.
//
//   node tools/smoke.mjs [folder]

import { spawn, spawnSync } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const root = resolve(import.meta.dirname, "..");
const folder = resolve(process.argv[2] ?? join(root, "dist", "Ghostline"));
const data = join(folder, "data");
const picture = join(root, "smoke.png");
if (existsSync(data)) throw new Error("there is data already; not touching it");

const env = { ...process.env, RUST_LOG: "info" };
let program = join(folder, process.platform === "win32" ? "Ghostline.exe" : "Ghostline");
if (process.platform === "linux" && !existsSync(program)) program = join(folder, "Ghostline-linux");
if (process.platform === "darwin") program = join(folder, "Ghostline.app/Contents/MacOS/ghostline");
if (process.platform === "linux") {
  env.DISPLAY = ":77";
  spawn("Xvfb", [":77", "-screen", "0", "1100x740x24"], { stdio: "ignore", detached: true }).unref();
  await sleep(2000);
}
const app = spawn(program, { env, stdio: "inherit" });
let ended = null;
app.on("exit", (code, signal) => (ended = code ?? signal));
app.on("error", (error) => (ended = error));
const started = Date.now();
// Without a desktop, GTK waits 25 seconds for a session manager.
while (!existsSync(join(data, "ghostline.sqlite3")) && ended === null && Date.now() - started < 90_000) await sleep(200);
console.log(`waited ${Math.round((Date.now() - started) / 100) / 10} s for the data folder`);
await sleep(10_000);

const shoot = {
  linux: ["import", ["-window", "root", picture]],
  darwin: ["screencapture", ["-x", picture]],
  win32: ["powershell", ["-NoProfile", "-Command", `Add-Type -AssemblyName System.Windows.Forms, System.Drawing; $b = [Windows.Forms.SystemInformation]::VirtualScreen; $i = New-Object Drawing.Bitmap $b.Width, $b.Height; [Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size); $i.Save('${picture}')`]],
}[process.platform];
spawnSync(...shoot, { env, stdio: "inherit" });

if (ended !== null) throw new Error(`Ghostline ended by itself: ${ended}`);
if (!existsSync(join(data, "ghostline.sqlite3"))) throw new Error("no data folder next to the program");
app.kill();
await sleep(3000);
rmSync(data, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 });
console.log("it starts and keeps its data next to the program");
process.exit(0);
