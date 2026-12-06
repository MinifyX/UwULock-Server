-- Honeypot (docs/honeypot.md): decoy accounts, trap addresses and canaries, and what hit them.
-- The decoys' accounts themselves live in a sandbox database of their own (<data>/honeypot/);
-- here is only the seed they are built from, so a backup can build them again.
CREATE TABLE honeypot_decoys (
    id      TEXT PRIMARY KEY NOT NULL,
    email   TEXT NOT NULL UNIQUE,
    note    TEXT NOT NULL DEFAULT '',
    -- JSON from the admin's browser: KDF, master password hash, keys, encrypted items. No
    -- password, nothing in clear.
    seed    TEXT NOT NULL,
    created TEXT NOT NULL,
    reset   TEXT
) STRICT, WITHOUT ROWID;

-- Addresses without an account where every login is a hit. A canary of the type `login` has one.
CREATE TABLE honeypot_traps (
    id      TEXT PRIMARY KEY NOT NULL,
    email   TEXT NOT NULL UNIQUE,
    note    TEXT,
    canary  TEXT REFERENCES honeypot_canaries (id) ON DELETE CASCADE,
    created TEXT NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX honeypot_traps_canary ON honeypot_traps (canary) WHERE canary IS NOT NULL;

-- A user's canaries. The vault item stays in the vault; here is only the token or the address.
CREATE TABLE honeypot_canaries (
    id         TEXT PRIMARY KEY NOT NULL,
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    type       TEXT NOT NULL,
    -- SHA-256 of the link's token, for type `link`.
    token_hash BLOB UNIQUE,
    -- The link itself, so its owner sees it again.
    token      TEXT,
    email      TEXT,
    created    TEXT NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX honeypot_canaries_user ON honeypot_canaries (user_id);

-- Every hit. `target` is the decoy's, trap's or canary's id; it stays after they are deleted.
-- Never a password.
CREATE TABLE honeypot_hits (
    id             INTEGER PRIMARY KEY,
    time           TEXT NOT NULL,
    kind           TEXT NOT NULL,
    event          TEXT NOT NULL,
    target         TEXT NOT NULL,
    target_email   TEXT,
    owner          TEXT,
    ip             TEXT,
    user_agent     TEXT,
    client_name    TEXT,
    client_version TEXT,
    device_name    TEXT,
    device_type    INTEGER,
    username       TEXT,
    blocked        INTEGER NOT NULL DEFAULT 0,
    spared         INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX honeypot_hits_target ON honeypot_hits (target);
CREATE INDEX honeypot_hits_time ON honeypot_hits (time);

-- What happened in a decoy's sandbox, request by request.
CREATE TABLE honeypot_actions (
    id         INTEGER PRIMARY KEY,
    time       TEXT NOT NULL,
    decoy      TEXT NOT NULL,
    ip         TEXT,
    method     TEXT NOT NULL,
    route      TEXT NOT NULL,
    status     INTEGER NOT NULL,
    user_agent TEXT
) STRICT;
CREATE INDEX honeypot_actions_decoy ON honeypot_actions (decoy, id);
