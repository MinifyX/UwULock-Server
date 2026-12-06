# Security review, 0.9 (December 2026)

Before 0.9.0-beta.1, the honeypot (branch `feat/honeypot`, PR #60, and UwULock-Client PR #66)
was reviewed by reading its code paths end to end: the dispatch in front of the real router, the
decoy sandbox, trap addresses, link and login canaries with the `/r/<token>` page, the hit flow
with IP blocks and notices, the admin portal and the web vault's canary settings. The client side
(canary items in the apps and the browser extension) was read at the same time.

Severity as in [security-review-0.7.md](security-review-0.7.md): **High** is a secret or the
whole database leaving the server, or a promise of the design broken for a normal user.
**Medium** needs a hostile server, an admin session that got away, or is resource exhaustion by
anybody. **Low** is defence in depth, a small leak of ids or metadata, or exhaustion that needs a
login or an admin. **Info** is worth knowing. For a honeypot, a way for an attacker to tell a
decoy from a real account counts as a broken promise of the design.

The count was C 0, H 2, M 6, L 7, I 5. What held: the sandbox is its own database with its own
token key, mailer, hub, realtime and uploads; a decoy's token reaches no real data, no push to
real devices and no mail. The seed is made in the browser, so the server never sees a decoy's
password or vault in clear text. `/r/<token>` is a static page under a strict CSP, and attacker
strings are only ever shown as text.

Both high findings, all server-side medium and low findings are fixed in branch `feat/honeypot`,
each with a test in `crates/uwulock-api` (module `honeypot`). M6, L6 and L4 belong to the clients
and the seed templates and are tracked there.

## Fixed

| Id | Severity | Finding | Fix | Commit |
| --- | --- | --- | --- | --- |
| H1 | High | Opening a canary link (`GET /r/<token>`) blocked the address for 30 days, so anybody could get a third party blocked by sending them the link or embedding it | Opening never blocks; the form blocks only when it comes from the page itself (`Sec-Fetch-Site`/`Origin`) | `a74249d` |
| H2 | High | A login with a canary or trap address could be sent from another site (CSRF on `/identity/connect/token`) and blocked the victim's address | A login with a foreign `Origin` or `Sec-Fetch-Site: cross-site` is recorded but never blocks | `a74249d` |
| M1 | Medium | The owner's exception compared the exact IP string, so an IPv6 privacy address or a new DSL address blocked the owner | No block for any address (IPv6: its /64) a real account logged in from in the last 30 days, for admin networks, private, loopback and link-local addresses; IPv6 blocks cover the /64 | `a74249d` |
| M2 | Medium | Decoy logins skipped the IP blocks and login limits, so a blocked or throttled address could tell a decoy at once | Decoy prelogin and password logins meet the real blocks (403 `ip_blocked`) and the real limits (429, same text); the hit is still recorded, without blocking | `caa9959` |
| M3 | Medium | Key rotation changed a decoy's password for good; a later restore from the seed broke its vault | Every security change (password, KDF, email, two-step, passkeys, keys, security stamp, API key, deletion) rebuilds the whole decoy from its seed afterwards; the session ends | `caa9959` |
| M4 | Medium | Hits had no cap, each block reloaded the whole block list, and the trap work ran before the login limits | Hits: 120 at once, then 2 a second, the rest dropped; at most 100 000 kept. A block is added in place. The trap hit is counted after the login limits. Canary notices at most once an hour per canary | `a74249d` |
| M5 | Medium | A sandbox token opened every route; the limits held only for some | An allow-list of what a decoy may change; everything else 404 `feature_off`. 100 folders (an import too), 50 Sends, 20 MiB of files checked on every upload path | `caa9959` |
| L1 | Low | With forwarded addresses believed from every peer, anybody could name the address to block | No honeypot block while `trustForwarded` has no proxy list; the overview shows `warning: "forwardingUnchecked"` | `a74249d` |
| L2 | Low | The sandbox answered differently: no mail server, 1 MiB files in error texts, 429 at 120 a minute | A mailer that answers like the real one and sends nothing; the server's real file limits shown, a full store answers the real 422 `quota` text; 600 a minute per decoy and address, 1 200 per address | `caa9959` |
| L3 | Low | Public Sends, attachment downloads and the realtime `auth` message of a decoy were not routed to the sandbox | The dispatch looks Send and attachment ids up in the sandbox, and takes a sandbox token in the realtime `auth` message | `caa9959` |
| L5 | Low | Names from attackers kept Unicode format characters (bidi overrides, zero-width) | `printable()` drops control and format (`Cf`) characters | `a74249d` |
| L7 | Low | HIBP, icons and masked-address servers were shared with the sandbox | No masked-address servers in the sandbox; HIBP (200 a second) and icons (20 every 3 seconds) have limits of their own | `caa9959` |

## Open, in the clients

| Id | Severity | Finding | Status |
| --- | --- | --- | --- |
| M6 | Medium | A login canary's item matched the own vault's login page in clients that know no canary list (Bitwarden, older builds), so picking it blocked the owner | Contract in docs/uwu-api.md §25.1 (`87bd220`): URI match "Never" and a hidden field `uwulock-canary`; to do in UwULock-Client |
| L6 | Low | The clients' exception hung on exact strings and a list kept only in memory | Done with M6 (the hidden field); UwULock-Client |
| L4 | Low | The made-up vault comes from templates in the public repository, so its content can be recognised | Open: templates from the data directory or uploaded by the admin, later |

## Info

| Id | Finding | Status |
| --- | --- | --- |
| I1 | A block tells the attacker afterwards that they walked into something | Not avoidable; M2 and the block exceptions keep it rare |
| I2 | After a security change, the new password fails at the next login | Documented (docs/plans/honeypot.md, "Grenzen") |
| I3 | With decoys, `dispatch` reads the body of every token and prelogin request and looks refresh tokens up in the sandbox | Accepted: small, and only while decoys exist |
| I4 | A canary's token is stored in clear text next to its hash, so it is in the backups | Accepted while backups are encrypted |
| I5 | The seed is in the main database and backups, the sandbox is not; a restore rebuilds the decoy from the seed | Consistent; no path shows the server a decoy's password or clear text |

## What still tells a decoy

These remain on purpose and are documented in docs/uwu-api.md §25.4 and docs/plans/honeypot.md:

- the limits themselves (1 000 items, 20 MiB of files, bodies up to 2 MiB) and the made-up "used"
  value in the storage-full text;
- features a decoy may not use answer `feature_off`, although `/api/config` offers them;
- after a security change the session ends and the seed's password works again; passkeys made in
  the decoy are gone;
- passkey, SSO and device logins, password hints and verification mails act as for an unknown
  account, and nothing is sent;
- a refresh token already handed out still works from a blocked address;
- the WebSocket push works only while the sandbox has been built.

The dependency audit (RUSTSEC-2026-0620) is outside this review.
