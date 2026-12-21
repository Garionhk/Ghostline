# Ghostline protocol, version 1

Status: the message format and cryptography below are implemented in `gl-proto`
and `gl-crypto`. Transport details marked *planned* arrive in phases 3 and 4.
**This design has not been independently reviewed.** It combines standard
constructions, but it should get an expert review before anyone relies on it.

## 1. Conventions

- Structures are encoded with [postcard](https://postcard.jamesmunro.com/) in
  field order. Decoders reject trailing bytes. Enum variants are numbered by
  position, so new ones are only ever appended.
- `‖` is concatenation. Integers inside authenticated data are big-endian.
- `label(x)` is the ASCII string `Ghostline/v1/x`. Every use of a key has its own.
- `HKDF(salt, ikm, x)` is HKDF-SHA256 with info `label(x)`.
- `DH` is X25519. An all-zero result is rejected.
- `AEAD` is XChaCha20-Poly1305. Signatures are Ed25519, verified strictly.

## 2. Identity

| Key | Type | Purpose |
|---|---|---|
| `verify_key` (VK) | Ed25519 | Signs documents. Identifies the user. |
| `dh_key` (IK) | X25519 | Authenticates session handshakes. |
| `prekey` (PK) with `prekey_id` | X25519 | Starts sessions. Can be rotated. |

- **Signed documents** are `{payload, sig}`, where `sig` signs
  `label(kind) ‖ 0x00 ‖ payload`. Kinds: `sign/bundle`, `sign/card`, `sign/roster`.
  The signature is checked on the received bytes, which are never re-encoded.
- **Key bundle**: `{VK, IK, prekey_id, PK}` signed by VK.
- **Contact card**: `{name, bundle, onion?}` signed by VK. Text form: `GL1:` plus
  unpadded base64url. The QR code holds the same text.
- **Fingerprint** (contact id): `SHA-256(label("fingerprint") ‖ VK ‖ IK)`.
- **Safety number**: `SHA-512(label("safety-number") ‖ VK ‖ IK)`. The first twelve
  5-byte big-endian chunks, each modulo 100000, give 60 digits.

A valid card proves its contents were not altered. It does **not** prove who made
it: someone who controls the channel can substitute a complete card of their own.
Only comparing safety numbers rules that out.

## 3. Sessions

### Handshake

X3DH without one-time prekeys, because there is no server to hand them out. A
starts a session with B using B's bundle and a fresh ephemeral key EK:

```
dh1 = DH(IK_A, PK_B)   dh2 = DH(EK_A, IK_B)   dh3 = DH(EK_A, PK_B)
session_id (16 bytes) ‖ shared (32 bytes)
    = HKDF("", 0xFF×32 ‖ dh1 ‖ dh2 ‖ dh3, "handshake")
```

A attaches `{EK, prekey_id}` to every message until B answers on that session, so
any of them can open it.

### Double Ratchet

As in [Signal's specification](https://signal.org/docs/specifications/doubleratchet/),
with `shared` as the first root key and PK_B as B's first ratchet key.

```
root', chain     = HKDF(root, DH(...), "ratchet/root")          32 + 32 bytes
message_key      = HMAC-SHA256(chain, 0x01)
chain'           = HMAC-SHA256(chain, 0x02)
cipher_key, nonce = HKDF("", message_key, "ratchet/message")    32 + 24 bytes
```

The nonce can be derived because each message key encrypts exactly one message.
At most 1000 messages may be skipped per chain, and 2000 skipped keys are stored
per session. State changes only after a message has authenticated.

### Frame

```
0x01 (version) ‖ Frame { from: VK, session_id, initial?: {EK, prekey_id},
                         header: {dh, pn, n}, ciphertext }
AAD = label("message") ‖ VK_from ‖ IK_from ‖ VK_to ‖ IK_to ‖ session_id
      ‖ dh ‖ pn ‖ n
```

The plaintext is `length (4 bytes) ‖ envelope ‖ zeros`, padded to 256, 1024, 4096
or 16384 bytes, then to multiples of 16384. A frame is at most 1 MiB.

### Several sessions

Each side keeps up to five sessions per peer and sends on the first. After
decrypting on another session it switches to that one, **unless** its current
session is one it started that is still unanswered and its own VK is the smaller
one. So if both start at once, neither loses messages and both settle on the
session of the peer with the smaller VK.

The EKs of the last 1000 accepted handshakes are remembered per peer, so a
recorded handshake cannot be replayed to revive an old session.

A frame for an unknown session without handshake data means the peer has state we
lost. We answer by starting a new session; unacknowledged messages are sent again.

## 4. Envelope

`{id (16 random bytes), ts, ttl?, group?, content}`, where `content` is one of:

| Content | Meaning |
|---|---|
| `Text` | A text message. |
| `Media` | Announces an attachment: kind, file name, MIME type, size, SHA-256. |
| `Chunk` | Up to 256 KiB of raw attachment bytes, with parent id and index. |
| `Receipt` | Confirms delivery of a message id. |
| `KeyUpdate` | The sender's new signed key bundle. VK and IK must not change. |
| `GroupInvite`, `GroupRoster` | A signed roster. |
| `GroupAccept`, `GroupDecline`, `GroupLeave` | Membership replies to the admin. |
| `GroupRelay` | Asks the admin to forward an encoded frame to another member. |

Attachments are limited to 50 MiB. File names containing path separators are
rejected.

## 5. Groups

A roster is `{group_id, name, admin VK, epoch, members}` signed by the admin. Each
member entry holds the bundle **signed by that member**, so the admin cannot alter
anyone's keys. The admin can still invent members. Rules: at most 30 members, no
duplicates, the admin is a member, and an update must have the same group and
admin and a higher epoch.

Group messages are encrypted separately for each member and relayed by the admin,
who cannot read them but does see who writes to whom, when, and roughly how much.
Rosters contain no addresses.

## 6. Stored data

- **Key store**: Argon2id (64 MiB, 3 passes, 4 lanes, 16-byte salt) turns the
  passphrase into a key that encrypts the private keys and a random *data key*.
  The cost settings are stored alongside and authenticated.
- **Everything else** is encrypted with keys derived from the data key:
  `HKDF("", data_key, "atrest/messages" | "atrest/files" | "atrest/sessions")`.
  Format: `0x01 ‖ nonce (24) ‖ ciphertext`. The authenticated data names where the
  value is stored, so encrypted values cannot be swapped around.

Changing the passphrase re-encrypts only the key store. Someone who has an old
copy of the key store *and* the old passphrase therefore still has the data key.

## 7. LAN discovery

Devices advertise `_ghostline._tcp.local.` with a tag instead of an identity:

```
key = HKDF("", VK ‖ IK, "discovery")
tag = first 16 bytes of HMAC-SHA256(key, floor(unix_time / 3600) as 8 bytes)
```

Receivers accept the previous and next hour too. Anyone who has the user's card or
shares a group with them can recognise the tag; others cannot link one hour's tag
to the next. *Planned:* the instance name, port and IP address can still link a
device over time, so phase 3 must randomise at least the first two.

## 8. Transport *(planned, phases 3 and 4)*

Frames travel as binary WebSocket messages, directly on the LAN or through a Tor
onion service on virtual port 8420. A connection handshake will identify the peer
before any frame is processed.

## 9. What this does and does not protect

| Situation | Result |
|---|---|
| Network observer | Cannot read or alter messages. On the LAN, sees sender keys, timing and padded sizes. |
| Device stolen while locked or off | Contents are as safe as the passphrase is strong. |
| Keys stolen while unlocked | Earlier messages whose text was deleted stay unreadable, **except opening messages** (next row). A passive thief is locked out after a full round trip. |
| **Opening messages** (sent before the first reply) | Safe if only the *sender's* keys leak. If the *recipient's* keys leak, they are readable until the recipient has deleted the prekey they used. |
| Prekey stolen | The thief can pose as any contact towards that user when starting a session, until the prekey is deleted. This is a known property of X3DH. |
| Malware on an unlocked device | No protection. |

The policy for how often to rotate prekeys and when to delete old ones is set in
phase 3; `Identity::rotate_prekey` is the mechanism.
