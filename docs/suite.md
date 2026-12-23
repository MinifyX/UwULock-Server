# The suite vault: UwUSSH and UwURDP on UwULock

UwUSSH and UwURDP keep their hosts, keys, snippets and connections on a UwULock Server: one
account, one master password, one place for backups. UwULock is their only sync backend; UwUSync
is discontinued. The records are sealed by the apps under a key the server never sees and merged
by the apps with their clocks, in the record model they had on UwUSync.
For developers: [uwu-api.md](uwu-api.md) §6.

They are **not** items of the vault: Bitwarden's apps would stumble over types they do not know,
so the records live beside the vault, in one *space* per app (`ssh` for UwUSSH, `rdp` for UwURDP;
`mail` and `generic` are kept free for other UwU apps).

## Using it

In UwUSSH or UwURDP: *Settings → Sync → UwULock*, then the server's address, the account's email
and master password (and the second step of the login, if the account has one — authenticator,
a code by mail, a YubiKey; "remember this device" works too).

- The app logs in **as an app of its own** (`client_id` `uwussh` or `uwurdp`, scope `uwu.suite`).
  Its session can do nothing but its space: not read the vault, not change the account, not
  reach the other app's space. The web vault lists it under *Settings → Devices* with the app's
  name, where it can be removed like any device.
- Every such login is a **security notice** (*Settings → Security*, and in the notice mail): the
  app got at its data.
- The first UwU app of an account makes the account's **extras key** (the web vault or UwULock
  may have made it already), and the first device of an app makes its space and the space's key.
  Every other device takes them. The space key is kept under the extras key, the extras key under
  the account's keys: the server holds nothing that opens any of it.
- The devices keep each other up to date through the **realtime channel**
  ([sync.md](sync.md)): a change on one device reaches the others within a moment.

**Moving from UwUSync:** a device that is still set up for UwUSync shows a notice in the apps'
sync settings with one button: the app logs in to UwULock (or leads to its setup first),
copies every record from UwUSync, sealed again for the UwULock space, reads the copy back and
compares it, and only then switches. If UwUSync is no longer reachable, the app moves the records
stored on the device instead. Local data is never deleted. Running it again, or on a second device, merges and copies
nothing twice. UwULock Server does not read UwUSync's database itself — the records there are
sealed with keys only the apps have.

The apps log in with the master password, so a **logout at the SSO provider** (back-channel
logout, [sso.md](sso.md)) leaves their sessions alone; it ends only the sessions that came through
SSO.

**When a device is lost**, remove it in the web vault (*Settings → Devices*): its session ends at
once, and its refresh token is gone. The server can also give a space a new key and id, with
every record sealed again (`POST /uwu/v1/suite/spaces/{space}/rekey`), after which every other
device has to log in again; the apps offer that once they have it.

## What the server keeps and checks

- A record is at most 256 KiB sealed; a push brings at most 500 records and 8 MiB; a pull pages
  through 500 at a time.
- Per account and across its spaces: at most **50,000 records** and **256 MiB** by default
  (*Admin portal → Vault & features → Storage & limits*, `suite.maxRecords` / `suite.maxMb`). The suite counts
  towards the account's storage limit as well. Over it, the push is refused as a whole.
- Deleted records stay as tombstones for 90 days, so that every device hears of the deletion.
- The suite vault is a feature switch (*Admin portal → Vault & features → Features*, [features.md](features.md)).
  Off, suite logins are refused and the spaces answer 404 `feature_off` (their data stays).
- Deleting a space is for the account itself — in the web vault, with the master password —
  never for an app. Starting the extras key over (*Settings → Security*) deletes every space with
  it.

## Where the space shows in the web vault

*Settings → Devices* shows the apps' devices with the app's name, and below them, under *Suite
vault*, the spaces with the number of records, their size and the last change; a space can be
deleted there (with the master password).

From server 0.7.0-beta.2 on, the sidebar has the sections **SSH (UwUSSH)** and **Remote Desktop
(UwURDP)** (while the suite vault is switched on): hosts by workspace and group, groups,
identities, keys, snippets, port forwards and known hosts, each with a search, details and an
editor — RDP hosts with all their settings (display, colour depth, audio, clipboard, console
session, NLA, wallpaper, graphics pipeline, gateway and its login, drives). Passwords are shown,
copied and changed with the generator; SSH keys are imported or made new (Ed25519, in the
browser, optionally with a passphrase), their public half shown and the private one shown or
downloaded. A host's command is copied, an RDP host downloaded as an `.rdp` file (no password, no
drives), and on a computer *In UwUSSH öffnen* / *In UwURDP öffnen* opens it in the app. Deleting
works as in the apps; an identity or a key that is still in use says where. When no app has
synced yet, the web vault can create the space. The rules are in [uwu-api.md](uwu-api.md) §6.7.
