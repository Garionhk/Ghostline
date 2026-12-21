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
| 3 | LAN transport + core pipeline + `ghostline-cli` | ⏳ next |
| 4 | Tor transport | |
| 5 | Desktop UI | |
| 6 | Packaging for Windows / macOS / Linux | |

## Layout

```
crates/
  gl-crypto   identity, key store, ratchet, padding, rosters (pure, no I/O)
  gl-proto    wire types + binary encoding
  gl-store    SQLite storage, attachments, secure delete
  gl-net      LAN (WebSocket + mDNS), Tor, outbox
  gl-core     UI-agnostic controller: Command API + Event stream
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
cargo run -p gl-cli -- info   # headless peer
cargo run -p gl-app           # desktop app
```

Set `GHOSTLINE_DATA_DIR` to run several instances with separate data folders.

## License

PolyForm Noncommercial 1.0.0, see LICENSE. Space Grotesk font: SIL Open Font License (`assets/fonts/OFL.txt`).
