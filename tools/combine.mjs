// Puts the portable versions for all systems into one folder, so that one USB
// stick works on Windows, Mac and Linux. They share one "data" folder.
//
//   node tools/combine.mjs [folder with the packages]
//
// It needs the four packages the other scripts make, by default in dist, and
// makes dist/all/Ghostline. It runs on any system.

import { spawnSync } from "node:child_process";
import { chmodSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { writeReadme } from "./readme.mjs";

// The names are also in crates/gl-net/src/tor.rs, which looks for tor there.
const SYSTEMS = ["windows", "macos-apple-silicon", "macos-intel", "linux"];

const root = resolve(import.meta.dirname, "..");
const packages = resolve(process.argv[2] ?? join(root, "dist"));
const out = join(root, "dist", "all", "Ghostline");
if (existsSync(join(out, "data"))) throw new Error(`there is data in ${out}; not touching it`);

const work = mkdtempSync(join(tmpdir(), "ghostline-combine-"));
try {
  combine();
} finally {
  rmSync(work, { recursive: true, force: true });
}
console.log(`ready: ${out}`);

function combine() {
  const from = Object.fromEntries(SYSTEMS.map((system) => [system, unpack(system)]));
  rmSync(out, { recursive: true, force: true });
  mkdirSync(join(out, "tor"), { recursive: true });
  mkdirSync(join(out, "licences"));

  cpSync(join(from.windows, "Ghostline.exe"), join(out, "Ghostline.exe"));
  cpSync(join(from.linux, "Ghostline"), join(out, "Ghostline-linux"));
  chmodSync(join(out, "Ghostline-linux"), 0o755);
  joinApps(from["macos-apple-silicon"], from["macos-intel"]);

  for (const system of SYSTEMS) {
    cpSync(join(from[system], "tor"), join(out, "tor", system), { recursive: true });
    const licences = join(from[system], "licences");
    for (const name of readdirSync(licences)) {
      const to = name === "libraries.txt" ? `libraries, ${system}.txt` : name;
      cpSync(join(licences, name), join(out, "licences", to));
    }
  }
  writeReadme(out, ["win32", "darwin", "linux"]);
}

function unpack(system) {
  const name = `Ghostline-${system}`;
  const file = [`${name}.tar.gz`, `${name}.zip`].find((file) => existsSync(join(packages, file)));
  if (!file) throw new Error(`there is no package ${name} in ${packages}`);
  const to = join(work, system);
  mkdirSync(to);
  // Relative names, because some versions of tar take "C:" for a computer.
  cpSync(join(packages, file), join(work, file));
  const unzip = file.endsWith(".zip") && process.platform === "linux";
  // Elsewhere tar can read zip files; on Windows only the one of the system.
  const tar = process.platform === "win32" ? join(process.env.SystemRoot, "System32", "tar.exe") : "tar";
  const [program, args] = unzip ? ["unzip", ["-q"]] : [tar, ["-xf"]];
  const { status, error } = spawnSync(program, [...args, join("..", file)], { cwd: to, stdio: "inherit" });
  if (status !== 0) throw error ?? new Error(`${program} failed for ${file}`);
  const folder = join(to, "Ghostline");
  if (existsSync(join(folder, "data"))) throw new Error(`${file} contains data`);
  return folder;
}

/**
 * Make one application for both kinds of Mac.
 *
 * Each program has its own signature inside, which also covers the rest of the
 * application. It stays valid because that is the same for both.
 */
function joinApps(...folders) {
  const apps = folders.map((folder) => join(folder, "Ghostline.app"));
  const program = "Contents/MacOS/ghostline";
  for (const file of ["Contents/Info.plist", "Contents/_CodeSignature/CodeResources", "Contents/Resources/icon.icns"]) {
    const [a, b] = apps.map((app) => readFileSync(join(app, file)));
    if (!a.equals(b)) throw new Error(`${file} is not the same for both kinds of Mac`);
  }
  const app = join(out, "Ghostline.app");
  cpSync(apps[0], app, { recursive: true });
  writeFileSync(join(app, program), universal(apps.map((app) => readFileSync(join(app, program)))));
  chmodSync(join(app, program), 0o755);
}

/** Apple's format for programs with several processors, as `lipo` makes it. */
function universal(programs) {
  const ALIGN = 14; // as a power of two
  const header = Buffer.alloc(8 + 20 * programs.length);
  header.writeUInt32BE(0xcafebabe, 0);
  header.writeUInt32BE(programs.length, 4);
  const parts = [header];
  let end = header.length;
  programs.forEach((program, i) => {
    if (program.readUInt32LE(0) !== 0xfeedfacf) throw new Error("not a program for one kind of Mac");
    const start = Math.ceil(end / 2 ** ALIGN) * 2 ** ALIGN;
    const entry = [program.readUInt32LE(4), program.readUInt32LE(8), start, program.length, ALIGN];
    entry.forEach((value, k) => header.writeUInt32BE(value, 8 + 20 * i + 4 * k));
    parts.push(Buffer.alloc(start - end), program);
    end = start + program.length;
  });
  return Buffer.concat(parts);
}
