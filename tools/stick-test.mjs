// Checks that a folder for all systems works on this one: the terminal version
// is put into it for a moment, opens the "data" folder and connects to Tor.
//
//   node tools/stick-test.mjs <folder> <ghostline-cli> <file for the card>
//
// Without a "data" folder it makes an identity and writes its contact card to
// the file. With one, made on another system, it must find the same identity.

import { spawn } from "node:child_process";
import { chmodSync, cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const PASSPHRASE = "maple tractor violin kettle"; // only for this test
const [folder, cli, cardFile] = process.argv.slice(2).map((path) => resolve(path));
const program = join(folder, basename(cli));
const existing = existsSync(join(folder, "data"));

cpSync(cli, program);
chmodSync(program, 0o755);
const peer = spawn(program, ["--no-discovery", "--loopback"], { stdio: ["pipe", "pipe", "inherit"] });
let output = "";
let ended = false;
peer.stdout.on("data", (data) => {
  output += data;
  process.stdout.write(String(data).replace(/GL1:\S+/, "GL1:..."));
});
const exit = new Promise((done) => peer.on("close", done)).then(() => (ended = true));

async function expect(pattern, seconds) {
  for (let i = 0; i < seconds * 5; i++) {
    const found = output.match(pattern);
    if (found) return found[0];
    if (ended) break;
    await sleep(200);
  }
  throw new Error(`there was no ${pattern}`);
}

try {
  const lines = existing ? [PASSPHRASE] : ["Stick", PASSPHRASE, PASSPHRASE];
  peer.stdin.write([...lines, "/card", ""].join("\n"));
  await expect(/\* unlocked/, 60);
  const card = await expect(/GL1:\S+(?=\s)/, 10);
  if (!existing) writeFileSync(cardFile, card);
  else if (readFileSync(cardFile, "utf8") !== card) throw new Error("this is another identity");
  peer.stdin.write("/tor\n");
  await expect(/Tor is connected/, 240);
  peer.stdin.write("/quit\n");
  await Promise.race([exit, sleep(20_000)]);
  if (!ended) throw new Error("it did not end");
  console.log(existing ? "the data of another system works here" : "made an identity");
} finally {
  peer.kill();
  await sleep(500);
  rmSync(program, { force: true });
}
process.exit(0);
