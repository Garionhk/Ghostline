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

const program = mac ? "Ghostline.app" : `Ghostline${exe}`;
const extra = {
  win32: ["", "", ""],
  darwin: [
    `
The first start on a Mac
  Ghostline has no Apple certificate, so macOS blocks it at first. Open Terminal, type
      xattr -dr com.apple.quarantine
  followed by a space, drag the Ghostline folder into the window and press Enter.
`,
    `
在 Mac 上首次執行
  Ghostline 沒有 Apple 憑證，因此 macOS 會先行阻擋。請開啟「終端機」，輸入
      xattr -dr com.apple.quarantine
  後加一個空格，再將 Ghostline 資料夾拖入視窗並按 Enter。
`,
    `
在 Mac 上首次运行
  Ghostline 没有 Apple 证书，因此 macOS 会先行阻止。请打开“终端”，输入
      xattr -dr com.apple.quarantine
  后加一个空格，再将 Ghostline 文件夹拖入窗口并按回车。
`,
  ],
  linux: [
    `
Linux needs WebKitGTK 4.1, which most desktops have. If Ghostline does not start:
      Ubuntu, Mint, Debian:  sudo apt install libwebkit2gtk-4.1-0
      Fedora:                sudo dnf install webkit2gtk4.1
      Arch, Manjaro:         sudo pacman -S webkit2gtk-4.1
`,
    `
Linux 需要 WebKitGTK 4.1，多數桌面環境已內建。若無法執行：
      Ubuntu, Mint, Debian:  sudo apt install libwebkit2gtk-4.1-0
      Fedora:                sudo dnf install webkit2gtk4.1
      Arch, Manjaro:         sudo pacman -S webkit2gtk-4.1
`,
    `
Linux 需要 WebKitGTK 4.1，大多数桌面环境已自带。如果无法运行：
      Ubuntu, Mint, Debian:  sudo apt install libwebkit2gtk-4.1-0
      Fedora:                sudo dnf install webkit2gtk4.1
      Arch, Manjaro:         sudo pacman -S webkit2gtk-4.1
`,
  ],
}[process.platform];

const readme = `Ghostline (portable)
====================

Start ${program}. Nothing is installed.

Everything is in this folder:
  data   your identity, contacts, messages and settings, encrypted with your
         passphrase. Created at the first start.
  tor    used to reach contacts over the internet.

Free for noncommercial use; selling it is not allowed. See the folder "licences".

To take Ghostline with you, copy or move this whole folder, for example to a
USB stick.

Important
  - Never use two copies of the "data" folder, and never go back to an older
    copy. Both weaken the encryption and messages will get lost. Move the
    folder instead of copying it once you have an identity.
  - Close Ghostline before you remove the USB stick.
  - Nobody can recover a forgotten passphrase.
  - Files you save from Ghostline are not encrypted any more.
${extra[0]}

Ghostline（免安裝版）
====================

執行 ${program} 即可，無須安裝。

所有內容都在此資料夾中：
  data   您的身分、聯絡人、訊息與設定，以您的通行密語加密。首次執行時建立。
  tor    用於透過網際網路聯絡對方。

可免費用於非商業用途，不得販售。詳見「licences」資料夾。

若要隨身攜帶，請將整個資料夾移至隨身碟等位置。

重要事項
  - 請勿同時使用兩份「data」資料夾，也不要還原舊的副本，否則會削弱加密並遺失
    訊息。建立身分之後，請移動資料夾，不要複製。
  - 拔除隨身碟之前，請先關閉 Ghostline。
  - 忘記通行密語將無法復原。
  - 從 Ghostline 另存的檔案不再受到加密保護。
${extra[1]}

Ghostline（便携版）
====================

运行 ${program} 即可，无需安装。

所有内容都在此文件夹中：
  data   您的身份、联系人、消息和设置，以您的口令加密。首次运行时创建。
  tor    用于通过互联网联系对方。

可免费用于非商业用途，不得出售。详见“licences”文件夹。

若要随身携带，请将整个文件夹移动到 U 盘等位置。

重要事项
  - 请勿同时使用两份“data”文件夹，也不要还原旧的副本，否则会削弱加密并丢失消息。
    创建身份之后，请移动文件夹，不要复制。
  - 拔出 U 盘之前，请先关闭 Ghostline。
  - 忘记口令将无法恢复。
  - 从 Ghostline 另存的文件不再受加密保护。
${extra[2]}`;
// The byte order mark lets old versions of Notepad show the Chinese text.
writeFileSync(join(out, "README.txt"), `\uFEFF${readme.replaceAll("\n", windows ? "\r\n" : "\n")}`);
console.log(`ready: ${out}`);
