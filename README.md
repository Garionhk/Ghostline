# Ghostline

A serverless, end-to-end encrypted peer-to-peer messenger written in Rust, for
Windows, macOS and Linux. Peers connect directly over the LAN (mDNS) or the
internet (Tor v3 onion services); identities are exchanged out of band with
signed contact cards (string / file / QR).

Ghostline is a clean-slate Rust rewrite of the earlier Python "Umbellar" app.
It keeps the features but uses its own protocol and storage formats, and it does
not interoperate with Umbellar. See [PLAN.md](PLAN.md) for the roadmap.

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

**Use only one copy of a `data` folder.** See [docs/STORAGE.md](docs/STORAGE.md).

Set `GHOSTLINE_DATA_DIR` or pass `--data-dir` to run several instances with separate
data folders.

## Tor

Ghostline needs the `tor` program to reach contacts outside the local network. It looks
for a folder named `tor` next to itself, then on the `PATH` and in Tor Browser, or
takes `--tor <program>`. For disguised bridges, `lyrebird` must be in the same folder
or in `pluggable_transports` below it. The Tor Expert Bundle from
<https://www.torproject.org/download/tor/> contains both.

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
