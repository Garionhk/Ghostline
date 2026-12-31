# Ghostline

A serverless, end-to-end encrypted peer-to-peer messenger written in Rust, for
Windows, macOS and Linux. Peers connect directly over the LAN (mDNS) or the
internet (Tor v3 onion services); identities are exchanged out of band with
signed contact cards (string / file / QR).

Ghostline is a clean-slate Rust rewrite of the earlier Python "Umbellar" app.
It keeps the features but uses its own protocol and storage formats, and it does
not interoperate with Umbellar. See [PLAN.md](PLAN.md) for the roadmap.

## Download

These links always lead to the [latest release](https://github.com/Garionhk/Ghostline/releases/latest).

| Your computer | Download |
|---|---|
| **Windows, Mac and Linux in one folder**, for a USB stick | [Ghostline-all.zip](https://github.com/Garionhk/Ghostline/releases/latest/download/Ghostline-all.zip) |
| Windows 10 or 11 | [Ghostline-windows.zip](https://github.com/Garionhk/Ghostline/releases/latest/download/Ghostline-windows.zip) |
| Mac with an Apple chip (M1 or newer) | [Ghostline-macos-apple-silicon.tar.gz](https://github.com/Garionhk/Ghostline/releases/latest/download/Ghostline-macos-apple-silicon.tar.gz) |
| Mac with an Intel chip | [Ghostline-macos-intel.tar.gz](https://github.com/Garionhk/Ghostline/releases/latest/download/Ghostline-macos-intel.tar.gz) |
| Linux, 64-bit Intel or AMD | [Ghostline-linux.tar.gz](https://github.com/Garionhk/Ghostline/releases/latest/download/Ghostline-linux.tar.gz) |

Unpack it and start Ghostline; nothing is installed. Windows may warn you and a Mac blocks
the first start, because the programs are not signed. The
[release page](https://github.com/Garionhk/Ghostline/releases/latest) says what to do.
Linux needs [WebKitGTK 4.1](#portable-version).

[SHA256SUMS.txt](https://github.com/Garionhk/Ghostline/releases/latest/download/SHA256SUMS.txt)
lists the checksums of the files.

## How Ghostline connects you

**There is no Ghostline server.** Most messengers send your messages through a company's
computers. Ghostline connects your computer directly to your friend's through the Tor
network. There is no account, phone number or email.

**1. You exchange contact cards.**
Your card holds your private Ghostline address and the keys that prove it's you. You and
your friend add each other's cards, and strangers can't connect to you.

**2. Ghostline connects through Tor.**
Tor passes your encrypted traffic through several computers run by volunteers around the
world. You and your friend don't see each other's internet address (IP), and the
volunteers can't read your messages.

**3. You talk.**
Messages and files are locked on your computer and can only be unlocked on your friend's.

`You → Tor network → Your friend`

**What if my friend is offline?**
Your message waits, encrypted, on your own computer. It is sent when you are both online
with Ghostline open and unlocked.

**What about the same home or office?**
You can turn on "Local network" in Settings. Ghostline can then connect directly, which is
faster. Your messages are still encrypted, but devices on that network may notice that you
use Ghostline, and your friend's computer can see your local address.

**What can others see?**
Your internet provider can usually see that you use Tor, but not who you talk to or what
you say.

**Do I need to set anything up?**
No router settings are needed. If Tor is blocked where you are, you can add a Tor "bridge"
in Settings. If your network requires a proxy or allows only web traffic, see "Restricted
network" there.

## Status

| Phase | Scope | Status |
|---|---|---|
| 0 | Workspace, crate skeletons, Tauri shell, CI | ✅ |
| 1 | `gl-crypto` + `gl-proto` + [`docs/PROTOCOL.md`](docs/PROTOCOL.md) | ✅ |
| 2 | `gl-store` (encrypted SQLite storage, attachments, wipe) + [`docs/STORAGE.md`](docs/STORAGE.md) | ✅ |
| 3 | LAN transport + core pipeline + `ghostline-cli` | ✅ |
| 4 | Tor transport | ✅ |
| 5 | Desktop UI, portable | ✅ |
| 6 | Portable builds for Windows / macOS / Linux | ✅ |

## Layout

```
crates/
  gl-crypto   identity, key store, ratchet, padding, rosters (pure, no I/O)
  gl-proto    wire types + binary encoding
  gl-store    SQLite storage, attachments, secure delete
  gl-net      encrypted connections (Noise), LAN discovery (mDNS), Tor
  gl-core     UI-agnostic engine: sending, receiving, groups, locking
  gl-cli      ghostline-cli, a headless peer for testing
  gl-app      ghostline, the Tauri 2 desktop app (UI in crates/gl-app/ui)
tools/        interface test, portable packaging
```

## Build

Requirements: a stable Rust toolchain. On Linux the desktop app also needs the
webview packages:

```
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev
```

```
cargo run -p gl-app           # desktop app
cargo run -p gl-cli           # Ghostline in the terminal
cargo test --workspace
node tools/ui-test.mjs        # drives the real desktop app (Windows, needs Node.js)
```

## Portable version

```
node tools/portable.mjs
```

On a Mac, `sh tools/build-mac.sh` does this for both kinds of Mac and gets what is
needed first.

It puts everything into `dist/Ghostline`. That folder runs from anywhere, for example a USB
stick, includes the official Tor package, and keeps its data in `data` next to the program. Windows needs the WebView2
runtime, which is part of Windows 11 and most Windows 10 installations.

Linux needs a 64-bit Intel or AMD processor and WebKitGTK 4.1, which Ubuntu 22.04,
Linux Mint 21, Debian 12, Fedora 36 and later versions offer:

| System | Command |
|---|---|
| Ubuntu, Mint, Debian | `sudo apt install libwebkit2gtk-4.1-0` |
| Fedora | `sudo dnf install webkit2gtk4.1` |
| Arch, Manjaro | `sudo pacman -S webkit2gtk-4.1` |

`ghostline-cli` needs none of this.

### One USB stick for Windows, Mac and Linux

`Ghostline-all.zip` has the programs for all systems in one folder. They share the same
`data` folder, so your identity, contacts and messages go with you.

| Computer | Start |
|---|---|
| Windows | `Ghostline.exe` |
| Mac, Apple or Intel | `Ghostline.app` |
| Linux | `Ghostline-linux` |

1. Format the stick as **exFAT**, which all three can use. This erases everything on it.
   On FAT32, Linux usually refuses to start programs.
2. Unpack the zip file onto the stick.
3. Use it on one computer at a time, and close Ghostline before removing the stick.

A Mac may block Ghostline at first, because it has no Apple certificate; `README.txt` in
the folder says what to do. On Linux, if a double click does nothing, open a terminal in
the folder and run `./Ghostline-linux`.

To make this folder yourself, put the four packages (`Ghostline-windows.zip`,
`Ghostline-macos-apple-silicon.tar.gz`, `Ghostline-macos-intel.tar.gz` and
`Ghostline-linux.tar.gz`) into `dist` and run `node tools/combine.mjs`.

**Use only one copy of a `data` folder.** See [docs/STORAGE.md](docs/STORAGE.md).

Set `GHOSTLINE_DATA_DIR` or pass `--data-dir` to run several instances with separate
data folders.

## Tor

Ghostline needs the `tor` program to reach contacts outside the local network. It looks
for a folder named `tor` next to itself, then on the `PATH` and in Tor Browser, or
takes `--tor <program>`. For disguised bridges, `lyrebird` must be in the same folder
or in `pluggable_transports` below it. The Tor Expert Bundle from
<https://www.torproject.org/download/tor/> contains both.

Some networks need more, under "Restricted network" in the settings:

- **Proxy:** SOCKS5 or HTTP, with a password if needed. This also works with proxy apps
  on the same computer. If the proxy fails, Ghostline stays offline rather than
  connecting without it. Windows sign-in (NTLM, Kerberos) is not supported, and proxies
  that inspect encrypted traffic do not work.
- **Web ports only:** uses only ports 80 and 443. It does not hide that you use Tor.

`node tools/proxy-test.mjs <ghostline-cli> <tor>` tests both over the real Tor network.

`GHOSTLINE_TOR=<path of tor> cargo test -p gl-cli -- --ignored` tests over the real
Tor network.

## Security

[docs/SECURITY.md](docs/SECURITY.md) says what Ghostline protects against, what it does
not, and how to use it safely. **Nobody independent has reviewed it yet.**

## Try it on two computers

1. Make the portable version and copy `dist/Ghostline` to both computers, before starting
   it for the first time.
2. Start `Ghostline` on both, choose a name and a passphrase. If the firewall asks, allow
   private networks.
3. Click your name at the bottom left, copy the card and send it to the other computer.
   There, press **+** and paste it. Do this in both directions.
4. Both are shown as online within a minute or two. To connect directly on the same
   network, turn on "Local network" in the settings of both; it is off at first.

`ghostline-cli` does the same in a terminal; `/help` lists its commands, and
`/connect 1 <ip>:<port>` helps on networks where automatic discovery does not work
(`/lan` shows the port).

## License

[PolyForm Noncommercial 1.0.0](LICENSE): you may use, change and share Ghostline for any
noncommercial purpose. Selling it, or using it commercially, needs permission from the
author. The source is available, but this is not an "open source" licence.

The Space Grotesk font is under the SIL Open Font License (`crates/gl-app/ui/OFL.txt`).
Tor and the Rust libraries keep their own licences; the portable version includes them in
`licences` and `tor/docs`.

Contributions are welcome only with the agreement that the author may license them in any
way, including commercially. Please open an issue first.
