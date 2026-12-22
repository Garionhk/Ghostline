# Security

**Ghostline has not been reviewed by independent experts.** It uses well-known building
blocks, but do not rely on it where discovery could endanger someone. The details are in
[PROTOCOL.md](PROTOCOL.md) and [STORAGE.md](STORAGE.md).

## What it does

- Messages and files are encrypted end to end, with a new key for each message.
- There is no server. Contacts connect to each other through Tor, or directly on the
  local network if you turn that on.
- Connections between current versions are also protected against being recorded now and
  decrypted by a quantum computer later.
- Only your contacts can find out over Tor whether you are online.
- Place, time and device are removed from common photo and video formats before sending.
  Ghostline asks before sending files it cannot clean, such as PDF and Office documents.
- Large files, and all files from a contact who already uses 500 MiB, wait until you
  accept them.
- Everything stored is encrypted with your passphrase.

## What it does not do

| Risk | What you can do |
|---|---|
| Nobody independent has checked the design or the code. | Keep this in mind when deciding what to use it for. |
| A contact card does not prove who made it. | Compare safety numbers in person or by voice. |
| The database shows how many contacts and messages there are, their times and sizes, though not names or contents. | Turn on disk encryption (BitLocker, FileVault, LUKS). |
| SSDs, backups and snapshots may keep deleted data, and the system may write memory to its swap file. | The same. |
| Using two copies of `data`, or an old one, weakens the encryption. Ghostline cannot detect this. | Move the folder; never copy or restore it. |
| Contacts on your local network learn your IP address, and others there can see that you use Ghostline. | Leave "Local network" off, as it is by default. |
| What you type, and what is written *inside* a picture or document, is sent as it is. | Look before you send. |
| A saved file is no longer encrypted. | Save only what you need. |
| Group admins see who writes to whom, when, and how much. | Choose the admin with care. |
| Malware on the computer can read everything while Ghostline is unlocked. | Keep the system up to date. |
| The programs are not signed by Apple or Microsoft. | Compare the SHA-256 checksum with the one on the release page, or build Ghostline yourself. |
| There are no automatic updates, neither of Ghostline nor of the Tor in its folder. | Watch the release page. |

## Checking a download

```
Get-FileHash <file>          # Windows, PowerShell
shasum -a 256 <file>         # macOS
sha256sum <file>             # Linux
```

This shows that the file is the one published. It does not help if the release page
itself was changed.

## For maintainers

- The *Audit* job in the CI workflow compares all libraries with the RustSec list of
  known problems. Run it before each release.
- Look for a newer Tor Expert Bundle before each release. Its version and checksum are in
  `tools/portable.mjs`.

## Reporting a problem

Please do not describe an unfixed weakness in a public issue. Use *Security > Report a
vulnerability* on the GitHub page if it is offered, or open an issue that only asks for
a private way to get in touch.
