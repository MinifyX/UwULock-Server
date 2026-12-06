# Honeypot

Attackers should give themselves away: with leaked credentials for a decoy account, with a login
on a trap address, or with a canary that a user put into their real vault. Every hit is written
down, the admins hear of it, the address is blocked for real accounts, and a canary's owner gets a
security notice. The API is in [uwu-api.md](uwu-api.md) §25, the decisions in
[plans/honeypot.md](plans/honeypot.md).

The switch `honeypot` (group *Sign-in*, [features.md](features.md)) is **off by default**. Off,
every honeypot endpoint and `/r/<token>` answer 404, decoy and trap addresses are unknown
accounts like any other, and the web vault and the admin portal hide it.

## The four kinds

| Kind | Made by | A hit is | The attacker sees |
| --- | --- | --- | --- |
| Decoy account | an admin | every password login on its address | a real login into a made-up vault |
| Trap address | an admin | every password login on it, whatever the password | the same as an unknown address |
| Canary link | any user | opening `/r/<token>`, sending its form | a plain sign-in page; after sending, "Wrong email or password" |
| Canary login | any user | every password login on the address the server made | the same as an unknown address |

## For admins

*Admin portal → Security & sign-in → Honeypot*:

- **Decoys.** Enter an address, a name and the decoy's password. The browser derives the keys,
  rolls a made-up vault (logins, notes, cards, identities, Wi-Fi, SSH, in folders; German or
  English) and encrypts it; the server only gets what a client sends at registration. A decoy
  lives in its own database, `<data>/honeypot/sandbox.db`: user lists, statistics, backups,
  families, SSO and SCIM never see it. With its password, Bitwarden's apps, the CLI, the web vault
  and UwULock log in to it like to a real account: its items, folders, Sends and attachments, its
  profile and its devices may be changed; organisations, emergency access and the other shared
  features answer as if switched off. A decoy's login meets the same IP blocks and login limits as
  any other. Changing the master password, the KDF, the address, two-step login, passkeys or the
  keys looks accepted, but right after the whole decoy is built again from its seed, and the
  session ends; deleting the account does the same. Limits per decoy: 1 000 items, 100 folders,
  50 Sends, 20 MiB of files (beyond, the real "storage full" answer); per decoy and address 600
  requests a minute, per address 1 200. Mails it would get look sent but are not. Every request to
  a decoy is in its action log (method, route, status, address, time). *Reset* sets the decoy back
  to the vault it started with.
- **Traps.** Addresses that are no account. A login on one answers exactly like an unknown
  address (same status, text, time and prelogin), and the hit is written after the answer.
- An address that is a decoy or trap cannot be invited or registered, and cannot be taken by an
  e-mail change, until the admin deletes it. A trap cannot be made on an address with an account
  or an open invitation.
- **Settings:** block addresses (on), for how many days (30), canaries per account (10), and the
  domain of the canary logins (empty: the host of the server's public address).
- **Hits:** time, kind, address with GeoIP, client, the entered user name (never a password),
  and whether the address was blocked or spared.

What a hit does:

1. It is written down.
2. With *block addresses* on, the address (IPv6: its /64) is blocked for `blockDays` days in the
   existing IP blocks ([failed-logins.md](failed-logins.md), reason `honeypot: …`), decoys
   included.
3. When unsure, it does not block: not for a decoy's hit, not for opening a canary link (anybody
   may be sent one), not for a form or login sent from another site, not for admin networks or
   private addresses, and not for an address a real account logged in from in the last 30 days (a
   canary's hit from its owner's address is marked *spared*). With forwarded addresses believed
   from every peer (no trusted proxy set), it never blocks and the overview warns about it.
4. The admin notification `honeypotHit` ([notifications.md](notifications.md)) is on while there
   were hits in the last hour. It says only how many.
5. A canary's owner gets the security notice *Canary triggered* (list in the web vault, and mail
   in the usual bundle).

## For users

*Web vault → Settings → Canaries* (only when the switch is on):

- **Link:** the server makes a link `https://<server>/r/<token>`. Put it into an item of your
  vault, for example as the website of a login called "Bank". Whoever opens it has your vault.
- **Login:** the server makes an address like `k3v9…@<domain>`. Put it into an item as the
  user name, with any password. Whoever tries to log in with it has your vault.

The server knows only the token or the address and whose it is, never the item. Each canary shows
its hits; deleting it ends it. The link's page is the same for every token of its form, with no
script and nothing from outside, in German or English after the browser's language; only a real
canary's token makes a hit, at most 30 a minute from one address.

## Limits

- The decoy sandbox is built on the first request that may be a decoy's, not at startup.
- Not routed to the sandbox: logins of a decoy with a passkey, SSO or another device, password
  hints and verification mails; they answer as for an unknown account. A decoy's public Sends,
  attachment downloads and realtime connection are served from the sandbox.
- A careful attacker can still tell a decoy by its limits, by features that answer as switched
  off, or by its password coming back after a change. See
  [security-review-0.9.md](security-review-0.9.md).
- A decoy's seed (its keys and password hash, encrypted vault) is kept in the main database, so it
  is in the backups and a restored server sets the decoys up again.
- An address that is already blocked gets 403 at a trap and makes no new hit.
