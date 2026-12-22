// Checks that Ghostline reaches Tor through proxies, and not without them.
//
//   node tools/proxy-test.mjs <ghostline-cli> <tor>
//
// It runs small SOCKS5 and HTTP proxies that want a password, on this computer.

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const PASSPHRASE = "maple tractor violin kettle"; // only for this test
const USER = "ann";
const PASSWORD = 'p"a\\s#s: 密';
const [cli, tor] = process.argv.slice(2).map((path) => resolve(path));

/** Reads exact amounts from a socket. */
function reader(socket) {
  let buffer = Buffer.alloc(0);
  let wake = () => {};
  socket.on("data", (data) => ((buffer = Buffer.concat([buffer, data])), wake()));
  const until = async (length) => {
    let n;
    while ((n = length(buffer)) < 0 || buffer.length < n) await new Promise((done) => (wake = done));
    const part = buffer.subarray(0, n);
    buffer = buffer.subarray(n);
    return part;
  };
  const rest = () => (socket.removeAllListeners("data"), buffer);
  return { take: (n) => until(() => n), line: () => until((b) => b.indexOf("\r\n\r\n") + 4 - (b.includes("\r\n\r\n") ? 0 : 4)), rest };
}

async function socks5(socket, input) {
  const [, methods] = await input.take(2);
  if (!(await input.take(methods)).includes(2)) throw new Error("no password offered");
  socket.write(Buffer.from([5, 2]));
  const [, userLength] = await input.take(2);
  const user = String(await input.take(userLength));
  const password = String(await input.take((await input.take(1))[0]));
  if (user !== USER || password !== PASSWORD) throw new Error("wrong password");
  socket.write(Buffer.from([1, 0]));
  const type = (await input.take(4))[3];
  let host;
  if (type === 1) host = [...(await input.take(4))].join(".");
  else if (type === 3) host = String(await input.take((await input.take(1))[0]));
  else host = (await input.take(16)).toString("hex").match(/.{4}/g).join(":");
  const port = (await input.take(2)).readUInt16BE();
  return { host, port, yes: Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]) };
}

async function http(socket, input) {
  const head = String(await input.line());
  const [, host, port] = head.match(/^CONNECT \[?([^\]\s]+?)\]?:(\d+) HTTP/) ?? [];
  const given = head.match(/^Proxy-Authorization: Basic (\S+)/im)?.[1] ?? "";
  if (Buffer.from(given, "base64").toString() !== `${USER}:${PASSWORD}`) throw new Error("wrong password");
  return { host, port: Number(port), yes: "HTTP/1.1 200 OK\r\n\r\n" };
}

async function proxy(protocol) {
  const used = [];
  const errors = [];
  const sockets = new Set();
  const server = createServer(async (socket) => {
    sockets.add(socket);
    socket.on("error", () => {}).on("close", () => sockets.delete(socket));
    const input = reader(socket);
    try {
      const { host, port, yes } = await protocol(socket, input);
      used.push(port);
      const out = connect(port, host, () => {
        socket.write(yes);
        out.write(input.rest());
        socket.pipe(out).pipe(socket);
      });
      sockets.add(out);
      out.on("error", () => socket.destroy()).on("close", () => (sockets.delete(out), socket.destroy()));
      socket.on("close", () => out.destroy());
    } catch (error) {
      errors.push(error.message);
      socket.destroy();
    }
  });
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  const stop = () => (server.close(), sockets.forEach((socket) => socket.destroy()));
  return { port: server.address().port, used, errors, stop };
}

/** Addresses outside this computer the tor started by `parent` talks to. */
function direct(parent) {
  if (process.platform !== "win32") return [];
  const script = `$t = Get-CimInstance Win32_Process -Filter "ParentProcessId=${parent}" | Where-Object Name -eq 'tor.exe'; if (-not $t) { 'no tor' } else { Get-NetTCPConnection -OwningProcess $t.ProcessId -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notin '127.0.0.1','0.0.0.0','::','::1' } | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } }`;
  const { stdout } = spawnSync("powershell", ["-NoProfile", "-Command", script], { encoding: "utf8" });
  return stdout.split(/\s*\n/).filter(Boolean);
}

async function test(name, protocol) {
  const server = await proxy(protocol);
  const dir = mkdtempSync(join(tmpdir(), "ghostline-proxy-"));
  const peer = spawn(cli, ["--no-discovery", "--loopback", "--tor", tor, "--data-dir", join(dir, "data")], { stdio: ["pipe", "pipe", "inherit"] });
  const gone = new Promise((done) => peer.on("close", done));
  let output = "";
  peer.stdout.on("data", (data) => (output += data));
  const expect = async (text, seconds) => {
    for (let i = 0; i < seconds * 5; i++, await sleep(200)) if (output.includes(text)) return;
    throw new Error(`${name}: no "${text}" (${server.errors.slice(0, 3)}) in\n${output}`);
  };
  const check = (when) => {
    const found = direct(peer.pid);
    if (found.length) throw new Error(`${name}, ${when}: goes around the proxy: ${found}`);
  };
  try {
    // Tor starts with the identity, so turn it off until the proxy is set.
    peer.stdin.write(["Ann", PASSPHRASE, PASSPHRASE, "/tor off", ""].join("\n"));
    await expect("Tor is off", 60);
    output = "";
    peer.stdin.write(`/proxy ${name} 127.0.0.1 ${server.port} ${USER} ${PASSWORD}\n/webports on\n/tor on\n`);
    await expect("Tor is connected", 200);
    check("connected");
    if (!server.used.length) throw new Error(`${name}: the proxy was not used`);
    const ports = [...new Set(server.used)];
    if (ports.some((port) => port !== 80 && port !== 443)) throw new Error(`${name}: used the ports ${ports}`);
    console.log(`${name}: connected through the proxy, ${server.used.length} connections, ports ${ports}`);

    server.stop();
    await sleep(15_000);
    check("without the proxy");
    console.log(`${name}: nothing goes around the proxy after it stopped`);
  } finally {
    server.stop();
    peer.stdin.write("/quit\n");
    await Promise.race([gone, sleep(10_000)]);
    peer.kill();
    await sleep(500);
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  }
}

const results = await Promise.allSettled([test("socks5", socks5), test("http", http)]);
for (const { reason } of results) if (reason) console.error(reason.message);
process.exit(results.some(({ reason }) => reason) ? 1 : 0);
