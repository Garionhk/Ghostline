// Puts together the portable version: one folder that runs from anywhere.
//
//   node tools/portable.mjs [--no-tor] [--intel | --apple-silicon]
//
// It is made for the system this runs on. A Mac can make the version for either
// kind of Mac. An existing dist/Ghostline is updated and its "data" folder is
// left alone.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { writeReadme } from "./readme.mjs";

// Official packages of the Tor Project. The checksums are from its signed list,
// https://dist.torproject.org/torbrowser/<version>/sha256sums-signed-build.txt
const TOR_VERSION = "16.0.4";
const TOR = {
  "win32-x64": ["windows-x86_64", "a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9"],
  "darwin-arm64": ["macos-aarch64", "cad68d130daeaa24a10a6dd3c42174f5c20cbc0a91e84a9e0a88422fafebf0c8"],
  "darwin-x64": ["macos-x86_64", "ef8d2b4e251b4649816caccac4b1006c0b44aa1d61ee7f08f3e10bb7724a6fd0"],
  "linux-x64": ["linux-x86_64", "a5ac5838df392c793e98170ff86b4de01d85e9ac11a6471e5c8b6b60c83fc6c7"],
};

const root = resolve(import.meta.dirname, "..");
const windows = process.platform === "win32";
const mac = process.platform === "darwin";
const flag = (name) => process.argv.includes(name);
const other = flag("--intel") ? "x64" : flag("--apple-silicon") ? "arm64" : null;
if (other && !mac) throw new Error("versions for other processors can only be made on a Mac");
const arch = other ?? process.arch;
const out = join(root, "dist", ...(other ? [other === "x64" ? "mac-intel" : "mac-apple-silicon"] : []), "Ghostline");
const exe = windows ? ".exe" : "";

function run(program, args, cwd = root) {
  const { status, error } = spawnSync(program, args, { cwd, stdio: "inherit" });
  if (status !== 0) {
    console.error(`${program} failed`, error ?? "");
    process.exit(1);
  }
}

// ---- Ghostline ----

const triple = { x64: "x86_64-apple-darwin", arm64: "aarch64-apple-darwin" }[arch];
const target = mac ? ["--target", triple] : [];
if (mac) {
  run("rustup", ["target", "add", triple]);
  // The oldest macOS it should run on, also for the parts written in C.
  process.env.MACOSX_DEPLOYMENT_TARGET = "11.0";
}
run("cargo", ["build", "--release", "--locked", "-p", "gl-app", "-p", "gl-cli", ...target]);
const built = join(root, "target", mac ? triple : "", "release");
mkdirSync(out, { recursive: true });
cpSync(join(built, `ghostline-cli${exe}`), join(out, `ghostline-cli${exe}`));
if (mac) {
  // Finder starts only application bundles without opening a terminal.
  const app = join(out, "Ghostline.app");
  rmSync(app, { recursive: true, force: true });
  mkdirSync(join(app, "Contents/MacOS"), { recursive: true });
  mkdirSync(join(app, "Contents/Resources"));
  cpSync(join(built, "ghostline"), join(app, "Contents/MacOS/ghostline"));
  cpSync(join(root, "crates/gl-app/icons/icon.icns"), join(app, "Contents/Resources/icon.icns"));
  const { version } = JSON.parse(readFileSync(join(root, "crates/gl-app/tauri.conf.json"), "utf8"));
  const entries = {
    CFBundleName: "Ghostline",
    CFBundleDisplayName: "Ghostline",
    CFBundleIdentifier: "app.ghostline.desktop",
    CFBundleExecutable: "ghostline",
    CFBundleIconFile: "icon.icns",
    CFBundlePackageType: "APPL",
    CFBundleShortVersionString: version,
    CFBundleVersion: version,
    LSMinimumSystemVersion: "11.0",
    NSLocalNetworkUsageDescription: "Ghostline connects directly to your contacts on the same network.",
  };
  const plist = Object.entries(entries).map(([key, value]) => `  <key>${key}</key><string>${value}</string>`);
  writeFileSync(
    join(app, "Contents/Info.plist"),
    `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
${plist.join("\n")}
  <key>NSBonjourServices</key><array><string>_ghostline._tcp</string></array>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
`,
  );
  // Without a developer certificate this only makes the bundle consistent.
  run("codesign", ["--force", "--deep", "--sign", "-", app]);
} else {
  cpSync(join(built, `ghostline${exe}`), join(out, `Ghostline${exe}`));
}

// ---- Tor ----

async function addTor() {
  const wanted = TOR[`${process.platform}-${arch}`];
  if (!wanted) {
    console.warn("there is no Tor package for this system; only the local network will work");
    return;
  }
  const [name, checksum] = wanted;
  const cache = join(root, "target", "tor");
  const file = `tor-expert-bundle-${name}-${TOR_VERSION}.tar.gz`;
  mkdirSync(cache, { recursive: true });
  if (!existsSync(join(cache, file))) {
    const url = `https://dist.torproject.org/torbrowser/${TOR_VERSION}/${file}`;
    console.log(`downloading ${url}`);
    const response = await fetch(url);
    if (!response.ok) throw new Error(`download failed: ${response.status}`);
    writeFileSync(join(cache, file), Buffer.from(await response.arrayBuffer()));
  }
  const actual = createHash("sha256").update(readFileSync(join(cache, file))).digest("hex");
  if (actual !== checksum) {
    rmSync(join(cache, file));
    throw new Error(`wrong checksum for ${file}: ${actual}`);
  }
  const unpacked = join(cache, name);
  rmSync(unpacked, { recursive: true, force: true });
  mkdirSync(unpacked);
  // Relative names, because some versions of tar take "C:" for a computer.
  run("tar", ["-xzf", join("..", file)], unpacked);
  const unneeded = /tor-gencert|conjure-client|README\.CONJURE|pt_config/;
  rmSync(join(out, "tor"), { recursive: true, force: true });
  cpSync(join(unpacked, "tor"), join(out, "tor"), { recursive: true, filter: (path) => !unneeded.test(path) });
  // The licences of tor and its libraries.
  cpSync(join(unpacked, "docs"), join(out, "tor/docs"), { recursive: true, filter: (path) => !/conjure/.test(path) });
}

if (!flag("--no-tor")) await addTor();

// ---- licences ----

/** Collect the licence texts of the Rust libraries that are part of it. */
function licences() {
  const list = spawnSync(
    "cargo",
    ["metadata", "--format-version", "1", "--locked", "--filter-platform", mac ? triple : hostTriple()],
    { cwd: root, encoding: "utf8", maxBuffer: 1 << 28 },
  );
  if (list.status !== 0) throw new Error("cargo metadata failed");
  const { packages, resolve } = JSON.parse(list.stdout);
  const used = new Set(resolve.nodes.map((node) => node.id));
  const texts = new Map();
  const without = [];
  for (const pkg of packages.filter((p) => p.source && used.has(p.id))) {
    const dir = dirname(pkg.manifest_path);
    const files = readdirSync(dir).filter((name) => /^(licen[cs]e|copying|notice|unlicense)/i.test(name) && statSync(join(dir, name)).isFile());
    const label = `${pkg.name} ${pkg.version} (${pkg.license ?? "see text"})`;
    if (!files.length) without.push(`${label} ${pkg.repository ?? ""}`);
    for (const file of files) {
      const text = readFileSync(join(dir, file), "utf8").replaceAll("\r", "").trim();
      texts.set(text, [...(texts.get(text) ?? []), label]);
    }
  }
  const rule = "=".repeat(78);
  const parts = [...texts].map(([text, labels]) => `${rule}\n${[...new Set(labels)].join("\n")}\n${rule}\n\n${text}\n`);
  const intro = `Ghostline contains the following libraries by other people.\n\nThese came without a separate licence file; their licences are named here:\n${without.join("\n")}\n`;
  mkdirSync(join(out, "licences"), { recursive: true });
  writeFileSync(join(out, "licences/libraries.txt"), [intro, ...parts].join("\n"));
  cpSync(join(root, "LICENSE"), join(out, "licences/Ghostline.txt"));
  cpSync(join(root, "crates/gl-app/ui/OFL.txt"), join(out, "licences/Space Grotesk font.txt"));
}

function hostTriple() {
  const { stdout } = spawnSync("rustc", ["-vV"], { encoding: "utf8" });
  return stdout.match(/host: (\S+)/)[1];
}

licences();

// ---- explanation ----

writeReadme(out, [process.platform], mac ? "Ghostline.app" : `Ghostline${exe}`);
console.log(`ready: ${out}`);
