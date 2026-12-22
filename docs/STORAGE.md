# Local storage

Implemented in `gl-store`. Encryption is described in [PROTOCOL.md](PROTOCOL.md) §6.

## Files

Everything is in the folder `data` next to the program, unless `GHOSTLINE_DATA_DIR`
says otherwise.

| Path in the data folder | Content |
|---|---|
| `ghostline.sqlite3` | Database |
| `ghostline.sqlite3-journal` | Empty except while a change is being written |
| `app.json` | Language and idle lock time, not encrypted |
| `webview/` | Working files of the window. Runs in private mode and is emptied at every start |
| `attachments/<random name>` | One encrypted attachment each |
| `tor/` | State of the `tor` program, such as the relays it uses to enter the network. Not encrypted, but holds nothing about you or your contacts |

Only one Ghostline can use a data folder at a time. This is a security rule: two
copies would reuse message keys. For the same reason, **do not restore an old copy
of the folder over a newer one and keep using it.** Conversations would continue
from old keys. This also applies to copying a portable folder to a second computer and
using both. On macOS and Linux the folder is readable by its owner only.

### On a USB stick

Closing the window writes everything, closes the database and stops `tor` before the
program ends. Pulling the stick out earlier can lose the last change but should not
damage the database. The computer may still remember that a program named Ghostline ran
and which files were opened or saved, for example in its list of recent files. Memory
that Windows moved to its page file can contain parts of messages.

## What someone with the disk can see

Encrypted: message text, names, addresses, identity keys, group names and
membership, file names, file contents, the sending queue, encryption sessions, and the
network settings with bridges and the password of a proxy.

**Visible** without the passphrase:

- how many contacts, groups and messages there are, and which messages belong to
  the same (nameless) conversation;
- for each message: direction, time, status, whether it was read, its approximate
  length, its random id, and when it will disappear;
- the size of each attachment, and how busy the sending queue is;
- the database layout, which identifies the file as Ghostline's;
- messages that arrived while the app was locked. Their content is still encrypted,
  but each names its sender's public key until the app is unlocked. Only contacts
  who were already connected can leave any.

Hiding these too would take whole-database encryption, which Ghostline does not have.
Turn on the computer's own disk encryption (BitLocker, FileVault, LUKS) or keep the
folder in an encrypted container. The same helps against the limits of deletion below.

## Transactions

`Store::atomic` keeps all changes or none. Two rules for callers:

1. **Receiving:** decrypt, store the message and save the session in one `atomic`
   call. If storing fails, the message can be received again.
2. **Sending:** send a frame only after the call that saved its session returned.

## Attachments

Files are split into the same 256 KiB chunks used on the network, each encrypted
separately and tied to its file and position. Chunks can arrive in any order, and a
transfer continues after a restart. When all have arrived, the SHA-256 is checked;
on a mismatch the whole file has to be sent again. Our own attachments are copied
into the store, so nothing depends on the original file.

Large attachments, and all once a contact uses 500 MiB, are stored only after the user
agrees (PROTOCOL.md §4).

A chunk that arrives before its announcement is refused and not confirmed, so the
sender repeats it.

## Deletion

- SQLite overwrites deleted rows with zeros (`secure_delete`).
- Attachments are overwritten with random data, then removed.
- Deleting a message also removes it from the sending queue.
- The random id of a deleted incoming message is kept for 30 days, so that a
  repeated delivery does not bring it back.
- Expired messages are deleted even while the app is locked. Expiry uses this
  device's clock, not the sender's.
- A message still on its way is never deleted automatically: neither ours while a
  recipient has not confirmed it, nor an attachment we have only partly. Its timer
  starts when it has arrived. The user can always delete it.

**Limits.** SSDs, snapshots, backups and SQLite's temporary journal can keep old
copies that cannot be overwritten. Those copies are encrypted, but someone who has
one *and* the passphrase can read it.

## Panic wipe

`Store::wipe` works while locked. It destroys the key store first, so the rest is
unreadable even if the process is stopped right after, then overwrites and removes
the database, attachments and Tor state. If a backup of the key store exists, someone who also
has the passphrase and a backup of the data can still read that backup.
