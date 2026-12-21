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
| 4 | Tor transport | ⏳ next |
| 5 | Desktop UI | |
| 6 | Packaging for Windows / macOS / Linux | |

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
assets/       fonts, i18n catalogs
```

## Build

Requirements: a stable Rust toolchain. On Linux the desktop app also needs the
webview packages:

```
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libxdo-dev libssl-dev
```

```
cargo test                    # core crates (gl-app is not a default member)
cargo run -p gl-cli           # Ghostline in the terminal
cargo run -p gl-app           # desktop app
```

Set `GHOSTLINE_DATA_DIR` or pass `--data-dir` to run several instances with separate
data folders.

## Try it on two computers

1. Build with `cargo build --release -p gl-cli` and copy
   `target/release/ghostline-cli` (`.exe` on Windows) to both computers.
2. Start it on both, on the same network. Choose a name and a passphrase. If the
   firewall asks, allow access on private networks.
3. On each, run `/card` and send the text to the other computer. There, run
   `/add <text>`.
4. Both show "is online" within a few seconds. `/open 1`, then type.

If they do not find each other, one side can run `/connect 1 <ip>:<port>` with the
address of the other computer and the port it printed at the start.

## License

PolyForm Noncommercial 1.0.0, see LICENSE. Space Grotesk font: SIL Open Font License (`assets/fonts/OFL.txt`).
