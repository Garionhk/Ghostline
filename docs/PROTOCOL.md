# Ghostline protocol, version 1

Status: implemented in `gl-proto`, `gl-crypto`, `gl-net` and `gl-core`.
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
| onion key | Ed25519 | Tor onion service (version 3). The user can replace it. |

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

A card does not prove either that its maker owns the IK in it. Callers are recognised
by their IK, so a card whose IK or onion address belongs to another contact is refused.
A roster member with such an IK is ignored.

Names, and file names in §4, may not contain control characters or characters that
change the direction of text. File names are cleaned instead of refused.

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

A session that is still unanswered is replaced if it was started with a prekey the
peer has since replaced.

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
| `GroupForward` | The admin passes on such a frame. |
| `MediaHold` | The recipient has not agreed to an attachment yet. The sender stops sending its chunks and offers it again after 7 days. |
| `MediaSend` | The recipient agreed to an attachment on hold. |
| `MediaDecline` | The recipient does not want an attachment. The sender drops it. |

The last three are sent only to peers that announced the feature (§8).

Attachments are limited to 50 MiB. File names containing path separators are
rejected.

An attachment waits for the user's consent if it is larger than 10 MiB, or if the
attachments kept from this contact would exceed 500 MiB; those accepted but not
complete count in full. Peers that do not know `MediaHold` are asked only beyond the
500 MiB. Nothing is stored of an attachment on hold.

Before sending, details about place, time, device and author are removed from JPEG,
PNG, WebP, GIF, HEIC, AVIF, MP4 and QuickTime files, without changing the picture. For
other formats known to carry such details the user is asked first.

### Delivery

Everything except a receipt is confirmed with a `Receipt` for its id and sent again
until then, first after 60 seconds, then at doubling intervals up to 5 minutes, and
at once when the peer reconnects. Repeated messages are recognised by their id.

- An attachment is confirmed when it is complete; each chunk is confirmed as well.
- At most 4 envelopes may be unconfirmed per peer. Receipts are exempt and sent
  first. Otherwise two peers with full windows would wait for each other forever.
- A message the recipient cannot decrypt is not confirmed. The recipient sends a
  `KeyUpdate`, which establishes a working session, and the sender tries again. The
  same happens if more than 1000 messages in a row were lost.
- `ttl` counts from arrival: for the recipient when the message is complete, for the
  author when the `Receipt` comes.

## 5. Groups

A roster is `{group_id, name, admin VK, epoch, members}` signed by the admin. Each
member entry holds the bundle **signed by that member**, so the admin cannot alter
anyone's keys. The admin can still invent members. Rules: at most 30 members, no
duplicates, the admin is a member, and an update must have the same group and
admin and a higher epoch.

Group messages are encrypted separately for each member. A member who is a
contact and connected gets them directly. Otherwise, or if that is not confirmed,
they go to the admin inside a `GroupRelay`; the admin confirms, stores and forwards
them. The author keeps each message until the recipient has confirmed it too and
otherwise sends it again every 6 hours, or at once when the recipient sends a
`KeyUpdate`. The admin keeps only the latest copy of each, and none if more than
256 MiB wait for that member; the author's next attempt then brings it.
The admin cannot read relayed messages but does see who writes to whom, when, and
roughly how much. Someone who joins does not get what was written before the author
knew about them.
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

Only while unlocked with the local network turned on, which it is not by default. At
other times Ghostline neither searches nor advertises, and its only open port accepts
connections from the same computer alone (Tor needs it).

Devices advertise `_ghostline._tcp.local.` with a tag instead of an identity:

```
key = HKDF("", VK ‖ IK, "discovery")
tag = first 16 bytes of HMAC-SHA256(key, floor(unix_time / 3600) as 8 bytes)
```

Receivers accept the previous and next hour too. Anyone who has the user's card or
shares a group with them can recognise the tag; others cannot link one hour's tag
to the next. The service and host names are random and change with the tag. A device can still
be followed by its IP address and, while the app runs, its port.

## 8. Connections

Connections are TCP, directly on the LAN or through a Tor onion service on virtual
port 8420. The LAN is tried first, and a connection through Tor is replaced when the
contact shows up on the LAN.

**Handshake:** [Noise](https://noiseprotocol.org/noise.html)
`Noise_XK_25519_ChaChaPoly_SHA256` with prologue `label("channel")` and the IK keys
as static keys. The caller must already know whom it is calling. Only that person
learns who the caller is. The answering side hangs up unless the caller is a contact
the user added, and otherwise sends an empty packet as a greeting.

Using IK in both Noise and the session handshake is acceptable because each derives
its keys with different, labelled functions, but a reviewer should confirm this.

**Post-quantum layer:** Noise alone could be broken later by a quantum computer if
someone recorded the traffic. After the handshake the caller sends
`0x10 ‖ ML-KEM-768 encapsulation key`, the other side answers with
`0x11 ‖ ciphertext`, both inside the Noise channel. From then on every record is
encrypted with XChaCha20-Poly1305, and then by Noise. Its key, one per direction, is
`HKDF(SHA-256(encapsulation key ‖ ciphertext), KEM secret, "channel/kem/caller" or
"channel/kem/answerer")` and its nonce is the number of the record. An attacker has to break both. This protects what is
recorded; it does not authenticate anybody against a quantum computer. With a
version 0.1.1 peer there is no such layer. An active attacker cannot remove it, because
both messages travel inside Noise. Message sessions (§3) are not post-quantum
themselves, so data an attacker obtains *beyond* a recorded connection, such as what a
group admin relays, has no such protection.

**Slots:** at most 32 callers may be in the handshake on the LAN, 4 per address, and 32
on Tor. When all are taken, a random one is dropped, so silent callers cannot keep
contacts out for long.

**Framing:** each Noise message is preceded by its length (2 bytes). The decrypted
stream consists of packets preceded by their length (4 bytes). An empty packet is
sent after 30 seconds of silence; 90 seconds without one end the connection.

**Packets:** `0x00 ‖ frame`, `0x02 ‖ signed contact card` or
`0x03 ‖ features`, a bit set (1: understands `MediaHold`). Unknown ones are ignored.
Both sides send their
current card whenever they connect and when it changes. Otherwise two people who had
not met for long could each hold only prekeys the other had deleted. The receiver
updates the keys and the onion address, never the name.

**While locked**, no new connections are made or accepted, because the identity key
is not in memory. Existing ones stay open. What arrives is stored, still encrypted,
up to 64 MiB, and processed after unlocking.

### Tor

Ghostline starts its own `tor` process and publishes the onion service through its
control connection. The process ends with Ghostline, even after a crash. Its settings
are passed through standard input, so bridges are not written to the disk or visible
in the process list. Contacts are called with separate SOCKS credentials, so Tor uses
separate circuits and relays cannot tell that they belong to one user.

Bridges with a disguise (obfs4 and others) need `lyrebird`. If it is missing, Tor
stays off; Ghostline never falls back to an undisguised connection.

A proxy (SOCKS5 or HTTP `CONNECT`) can be set for networks that require one. Tor then
makes all its connections through it, also those to bridges. If the proxy fails, Tor
stays offline; there is no direct attempt. The proxy sees that Tor is used, not with
whom or for what. "Web ports only" limits Tor to relays on ports 80 and 443; bridges are
always used as given. Neither affects connections on the local network.

The onion service admits only contacts (Tor's *client authorization*). The key pair for
each is derived from the static DH of both IKs, so nothing has to be exchanged. Anyone
else cannot even decrypt the service's descriptor, and so cannot tell whether it is
online. A removed contact's authorization ends at once, but a descriptor they already
hold stays usable until Tor replaces it; a new onion address ends that too. At most 300
contacts can be authorized. Version 0.1.1 does not present such a key and cannot call
newer versions over Tor; newer versions can call it.

Contacts learn a new onion address on the next connection. Two who change theirs while
apart have to exchange cards again.

While locked, the onion service is withdrawn. Tor itself keeps running so that open
connections survive.

## 9. What this does and does not protect

| Situation | Result |
|---|---|
| Network observer | Cannot read or alter messages, or see who is talking. Sees IP addresses, timing and padded sizes. |
| Your internet provider | Sees that you use Tor (unless you use bridges), not with whom or for what. |
| A contact you reach over Tor | Does not learn your IP address. On the LAN they do. |
| Someone who has your contact card | Learns nothing over Tor unless you added them. Can recognise your device on a LAN they share with it, if you turned the local network on. Cannot connect unless you added them. |
| Device stolen while locked or off | Contents are as safe as the passphrase is strong. |
| Keys stolen while unlocked | Earlier messages whose text was deleted stay unreadable, **except opening messages** (next row). A passive thief is locked out after a full round trip. |
| **Opening messages** (sent before the first reply) | Safe if only the *sender's* keys leak. If the *recipient's* keys leak, they are readable until the recipient has deleted the prekey they used. |
| Prekey stolen | The thief can pose as any contact towards that user when starting a session, until the prekey is deleted. This is a known property of X3DH. |
| Malware on an unlocked device | No protection. |

Prekeys are replaced every 7 days and the last 4 old ones are kept, so an opening
message is safe from a later theft of keys after about 5 weeks. Admins publish a
new roster when a member's prekey changes.
