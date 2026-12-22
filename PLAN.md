# Ghostline: Rust rewrite of Umbellar (GarionTalk), plan for review

Source: `F:\Programming\GarionTalk - Mac PC Android`. That project is the **Umbellar** messenger,
about 7k lines of Python (PySide6 + PyNaCl), plus an Android app that runs the same Python
core through Chaquopy. Target: a new native Rust app, **Ghostline**, for **Windows, macOS and
Linux**, built so the core can be reused on Android later.

Status: **approved 2026-12-21** with the recommendations: Tauri 2 UI, an external `tor`
binary (Arti later), an Android-ready core, and the clean-slate protocol in §2.

### Decisions so far
- **Name: Ghostline.** That covers the binary, window titles, data folder, mDNS service, card prefix and protocol labels.
- **No compatibility with the Python app.** Ghostline does not talk to Umbellar peers and does not read Umbellar data. That leaves us free to redesign the wire format, storage and crypto encoding cleanly. *Features* are kept; *formats* are not.

---

## 1. Feature inventory to carry over (from the Python app)

| Area | What Ghostline must do |
|---|---|
| Identity | Ed25519 signing + X25519 encryption identity. Stored in a passphrase-encrypted key store (Argon2id). Holds the display name and Tor onion key. |
| Contacts | Out-of-band contact cards (string / file / QR) and a safety-number fingerprint. Contacts can be marked verified; an "unverified" banner shows otherwise. Rename/delete contacts. |
| 1:1 messaging | Double Ratchet (forward secrecy + post-compromise security). Plaintext is padded to size buckets. Delivery receipts. Duplicate suppression. Reliable resend until acked. |
| Media | Images (inline + full view), audio (in-app player), any file (save-as). Chunked, hash-verified, 50 MB cap. Decrypted only in memory. |
| Groups | Admin-signed roster with epochs. Invite/accept/decline/leave/remove. Pairwise fan-out over the 1:1 ratchet. The admin acts as a zero-knowledge relay in a star topology, with store-and-forward. |
| At rest | Message bodies, names, onion addresses and attachments are encrypted with keys derived from the master key. Secure delete (SQLite `secure_delete`, column scrub, file shred, VACUUM). |
| Privacy features | Idle auto-lock (keys dropped; inbound frames buffered as ciphertext), per-chat disappearing timer, global auto-delete, panic wipe (Ctrl+Shift+W). |
| Transports | LAN: mDNS discovery + direct connection. Internet: Tor v3 onion service with a stable address, SOCKS dialing, bridges/obfs4. Presence probes. Outbox with backoff. |
| UI | Frameless black theme with neon green accent and Space Grotesk font. Sidebar for contacts and groups, chat pane, dialogs (unlock/create, identity+QR, add contact, verify, settings, groups). |
| i18n | English, 繁體中文 (default), 简体中文. The existing JSON catalogs are reused as content. |

## 2. Clean-slate protocol (possible now that compatibility is dropped)

The Python format had some baggage: JSON + base64 everywhere, NaCl SecretBox plus a separate
HMAC tag, a legacy v1 envelope, and canonical-JSON signing. Ghostline v1 simplifies all of this:

| Concern | Python (Umbellar) | Ghostline |
|---|---|---|
| Wire encoding | JSON text frames, base64 fields (+33% on media) | **Binary**: a `postcard` (serde) encoding with version + type tags, in WebSocket binary frames. Media chunks are sent as raw bytes. (Phase 3: plain TCP instead of WebSocket, which added nothing.) |
| Message AEAD | SecretBox + HMAC-SHA256/16 over the header | **XChaCha20-Poly1305** with the ratchet header as AEAD associated data. One primitive, one tag. |
| Ratchet KDFs | HKDF-SHA256 with "Umbellar_*" info strings | Same Signal construction, with domain labels `"Ghostline/v1/..."`. Ratchet state is stored in a binary encoding and encrypted at rest. |
| Session bootstrap | DH(static, static) root, with ad-hoc simultaneous-init reconciliation | **X3DH-style handshake without a server.** Each contact card carries a signed prekey. Messages sent before the first reply become forward-secret only once the recipient deletes that prekey (see `docs/PROTOCOL.md` §9). Simultaneous initiation is resolved deterministically (lower key wins), as before. |
| Signed roster | Canonical JSON (sorted keys) + Ed25519 | Ed25519 over the **postcard bytes** of a fixed struct. Deterministic by construction, with no canonicalization pitfalls. |
| Contact card | `DDM1:` + url-safe base64 JSON | `GL1:` + base64url of a binary card **signed by the identity key**, so an altered card is rejected. Safety numbers are still needed to detect a wholly substituted card. The QR code holds the same string. |
| Fingerprint | SHA-256(vk‖pk) shown as 60 digits | Same idea, domain-separated. The 60 digits come from a separate SHA-512 so that all of them are evenly distributed. |
| Padding | Length prefix + 256/1K/4K/16K buckets | Same buckets, kept. |
| At-rest KDF | BLAKE2b keyed, truncated | HKDF-SHA256 from a random data key kept inside the key store, with labels `"Ghostline/v1/atrest/{messages,files,sessions}"`. Changing the passphrase re-encrypts only the key store. |
| mDNS | `_ddm._tcp.local.` + TXT fp | `_ghostline._tcp.local.` The TXT record carries a **rotating blinded tag** instead of the raw fingerprint, so the LAN doesn't broadcast who you are; contacts recognize each other's tags. |
| Transport auth | None at the connection level; per-frame crypto only | Per-frame E2E crypto is kept. Connections use the Noise protocol (XK), which proves both identities and hides them from the network, so unknown peers are dropped before any frame is parsed. |

Protocol details go into `docs/PROTOCOL.md` in phase 1. It is a short, versioned spec.

## 3. Architecture

A Cargo workspace. The core has no UI dependency, so Android can use it later.

```
ghostline/
├─ crates/
│  ├─ gl-crypto/   identity, keystore, at-rest, card, fingerprint, X3DH-lite, ratchet, padding, roster  (pure, no I/O)
│  ├─ gl-proto/    wire types + postcard encoding + versioning
│  ├─ gl-store/    SQLite (rusqlite, bundled): schema/migrations, encrypted columns, outbox, attachments, shred, wipe
│  ├─ gl-net/      tokio: WebSocket server/client, mDNS, Tor manager, SOCKS dialer, outbox drainer, presence
│  ├─ gl-core/     the controller: contacts, send/receive pipeline, media, groups + relay, lock/unlock, purge.
│  │               Exposes an async Command API + an Event stream (no UI types)
│  ├─ gl-cli/      headless peer for testing & scripting (two peers on one machine)
│  └─ gl-app/      desktop GUI (toolkit = decision Q1)
├─ assets/         fonts, icons, i18n
└─ docs/           PROTOCOL.md, SECURITY.md (ported & updated)
```

**Threading model.** One tokio runtime runs networking and core logic. The UI sends
`Command`s over an mpsc channel and receives `Event`s back: `MessageReceived`,
`StatusChanged`, `PresenceChanged`, `TorStatus`, `GroupChanged`, and so on.

**Data location.** Portable, decided 2026-12-21: everything is in a folder `data` next to
the program, so Ghostline runs from a USB stick without installation and leaves nothing
in the user's profile. If that folder cannot be written to, Ghostline says so instead of
using another place. `GHOSTLINE_DATA_DIR` overrides it for tests.

## 4. Crate choices

| Need | Crate |
|---|---|
| Ed25519 / X25519 | `ed25519-dalek`, `x25519-dalek` |
| AEAD | `chacha20poly1305` (XChaCha20-Poly1305) |
| Argon2id / HKDF / SHA-256 | `argon2`, `hkdf`, `sha2` |
| Secret hygiene | `zeroize`. This delivers real memory wiping on lock, which the Python version could not. `memsec` (mlock key pages) is a phase 7 extra. |
| Encoding | `serde`, `postcard`, `serde_json` (settings only) |
| SQLite | `rusqlite` (`bundled`); `bundled-sqlcipher` is optional to also hide metadata |
| Async / networking | `tokio`, `snow` (Noise), `mdns-sd`, `tokio-socks` |
| Tor | decision Q2 |
| QR | `qrcode` (generate), `rqrr` + `image` (decode from file). Camera scan via `nokhwa` comes later. |
| Audio / images | `rodio` (plays from memory), `image` |
| Dialogs / paths / logs | `rfd`, `directories`, `tracing` |
| Packaging | `cargo-packager` (msi/exe, app/dmg, deb/AppImage) |

## 5. Decisions still open

**Q1: GUI toolkit**

| Option | Pros | Cons |
|---|---|---|
| **Tauri 2** *(recommended)* | The dark/orange design moves straight to CSS. Rich chat UI is easy. Small binary. **The same UI can later run on Android/iOS.** | Adds a small TS/JS frontend. Uses the OS webview (WebKitGTK on Linux renders slightly differently). |
| Slint | Pure Rust, declarative, has Android support | Less mature for chat-style lists/rich text. Licence terms need a check. |
| egui | Simplest, all Rust | Utilitarian look. Weaker CJK input (IME) and weaker on mobile. |

**Q2: Tor.** Since existing onion addresses no longer need to be preserved, the choice is now more open:

| Option | Pros | Cons |
|---|---|---|
| **A. External `tor` binary + control port** *(recommended for v1)* | Mature onion-service hosting. Bridges/obfs4 via lyrebird. Same approach as today. | We must ship a tor binary per OS (only Windows is in the old repo). macOS/Linux can fall back to brew or apt `tor`. |
| B. Embedded **Arti** | One self-contained binary, nothing to bundle, all Rust. | Onion-service *hosting* is still experimental in Arti, and pluggable-transport support is narrower. |

Plan: A in v1, behind a `TorBackend` trait so we can switch to Arti once it is ready.

**Q3: Android later.** Should the core be designed so the Android app later reuses it, with Tauri mobile or Kotlin + UniFFI? This plan assumes **yes**. Otherwise Android is out of scope for now.

**Q4: Protocol redesign depth.** Do you want the cleanups in §2 (binary wire, XChaCha AEAD, X3DH-lite bootstrap, signed cards, blinded mDNS tags)? The alternative is a literal port of the Python design with only the names changed. I recommend the cleanups; they cost little extra while the crypto is being written anyway.

## 6. Phases (each ends with a check-in, so you verify before I continue)

| # | Phase | Acceptance check |
|---|---|---|
| 0 | **Workspace & CI**: Cargo workspace, lint/format, a CI matrix for Windows/macOS/Linux (if you want GitHub Actions) | `cargo build` and `cargo test` are green on all three OSes |
| 1 | **gl-crypto + gl-proto + docs/PROTOCOL.md** | Unit tests against RFC/standard test vectors (X25519, Ed25519, XChaCha, HKDF), plus ratchet tests: out-of-order delivery, skipped keys, forward-secrecy and post-compromise scenarios, simultaneous initiation, tampering rejected. Property tests (`proptest`) on encode/decode. |
| 2 | **gl-store**: schema, encrypted columns, outbox, ratchet sessions, groups, attachments, secure delete, panic wipe | Tests, including a raw-bytes audit that no plaintext body, name or onion address appears in the DB or attachment files, and that wiped markers are gone. |
| 3 | **gl-net (LAN) + gl-core + gl-cli** | Two `gl-cli` peers on one machine exchange text, an image, receipts, disappearing messages and a 3-member group with relay. Locking buffers inbound frames and unlocking drains them. Then you run two real machines on your LAN. |
| 4 | **Tor transport**: process supervisor with no orphans, bootstrap %, stable onion address, SOCKS dial, presence, bridges | Two peers message over onion; the address is unchanged after a restart. |
| 5 | **Desktop UI**: full feature parity with the PySide6 GUI; i18n en/zh-Hant/zh-Hans; auto-lock; shortcuts; QR show + scan from image | You use it day to day on Windows. |
| 6 | **Packaging + macOS/Linux bring-up**: the portable folder on all systems (instead of installers), Tor on FAT-formatted sticks under Linux, per-OS tor bundling or detection, icons, signing/notarization notes | Install and message across all three OSes. |
| 7 | **Extras (optional)**: camera QR scan, SQLCipher whole-DB encryption, mlock for key pages, Arti backend, duress passphrase, Android | Separate approvals. |

Rough size: about 5–6k lines of Rust for the core, plus the UI. Phases 1–4 carry the risk.
Phase 5 is large but straightforward.

## 7. Security behaviour that stays the same

- Fail closed: unknown sender → drop; bad tag → drop; bad roster signature or stale epoch → reject.
- A tracked message stays queued until its receipt arrives. Chunks, receipts and relay frames are fire-and-forget. Delivery stops at the first failure to keep messages in order.
- Inbound frames are buffered as ciphertext while locked and drained on unlock.
- The group admin relays frames it cannot decrypt.
- `docs/SECURITY.md` is ported with honest limits (SSD/CoW deletion, live-memory attackers, the admin seeing group metadata).

## 8. Known risks

- **mDNS on Windows/macOS**: firewall prompts and multicast quirks. Tested early in phase 3, with manual "add address" as a fallback.
- **New crypto design** (X3DH-lite, blinded tags): kept small and documented in PROTOCOL.md, built only from standard primitives. A review pass is recommended before release.
- **Licence of bundled Tor**: current official builds of `tor` are covered by the GPL (version 3), unlike Ghostline. Shipping it as a separate program is common practice, but its licence texts and source offer must come with it. To settle in phase 6.
- **Tor bundling on macOS/Linux**: Gatekeeper quarantine on bundled binaries. Fallback is a system `tor` on PATH.
- **Copied data folders**: a portable folder invites copying. Two copies in use would reuse message keys, and Ghostline cannot detect it. Documented for users; worth a technical safeguard later.
- **Linux webview differences** (if Tauri is chosen): tested in phase 6.
