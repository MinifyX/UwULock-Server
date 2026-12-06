//! Honeypot (docs/honeypot.md): decoys, trap addresses, canaries, and what hit them.

use crate::accounts::normalize_email;
use crate::{Result, Store, clock};
use rusqlite::{OptionalExtension, params};

/// The most actions kept per decoy; the oldest go.
const MOST_ACTIONS: i64 = 10_000;
/// The hits kept: the newest 100 000 (§25.2); older ones go, a hundred at a time.
#[cfg(not(test))]
const MOST_HITS: i64 = 100_000;
#[cfg(test)]
const MOST_HITS: i64 = 150;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Decoy {
    pub id: String,
    pub email: String,
    pub note: String,
    pub seed: String,
    pub created: String,
    pub reset: Option<String>,
    pub hits: i64,
    pub last_hit: Option<String>,
    pub actions: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trap {
    pub id: String,
    pub email: String,
    pub note: Option<String>,
    /// The canary this address belongs to, for a canary of the type `login`.
    pub canary: Option<String>,
    pub created: String,
    pub hits: i64,
    pub last_hit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Canary {
    pub id: String,
    pub user_id: String,
    /// `link` or `login`.
    pub kind: String,
    pub token: Option<String>,
    pub email: Option<String>,
    pub created: String,
    pub hits: i64,
    pub last_hit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hit {
    pub id: i64,
    pub time: String,
    /// `decoy`, `trap` or `canary`.
    pub kind: String,
    /// `login`, `opened` or `submitted`.
    pub event: String,
    pub target: String,
    pub target_email: Option<String>,
    /// The canary's owner.
    pub owner: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub client_name: Option<String>,
    pub client_version: Option<String>,
    pub device_name: Option<String>,
    pub device_type: Option<i64>,
    /// What was typed as the user name. Never a password.
    pub username: Option<String>,
    pub blocked: bool,
    pub spared: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Action {
    pub id: i64,
    pub time: String,
    pub decoy: String,
    pub decoy_email: Option<String>,
    pub ip: Option<String>,
    pub method: String,
    pub route: String,
    pub status: i64,
    pub user_agent: Option<String>,
}

/// Counts for the admin portal's overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    pub decoys: i64,
    pub traps: i64,
    pub canaries: i64,
    pub hits: i64,
}

const DECOY: &str = "SELECT d.id, d.email, d.note, d.seed, d.created, d.reset, \
     (SELECT count(*) FROM honeypot_hits h WHERE h.target = d.id), \
     (SELECT max(time) FROM honeypot_hits h WHERE h.target = d.id), \
     (SELECT count(*) FROM honeypot_actions a WHERE a.decoy = d.id) FROM honeypot_decoys d";

fn decoy_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Decoy> {
    Ok(Decoy {
        id: row.get(0)?,
        email: row.get(1)?,
        note: row.get(2)?,
        seed: row.get(3)?,
        created: row.get(4)?,
        reset: row.get(5)?,
        hits: row.get(6)?,
        last_hit: row.get(7)?,
        actions: row.get(8)?,
    })
}

const TRAP: &str = "SELECT t.id, t.email, t.note, t.canary, t.created, \
     (SELECT count(*) FROM honeypot_hits h WHERE h.target = coalesce(t.canary, t.id)), \
     (SELECT max(time) FROM honeypot_hits h WHERE h.target = coalesce(t.canary, t.id)) FROM honeypot_traps t";

fn trap_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Trap> {
    Ok(Trap {
        id: row.get(0)?,
        email: row.get(1)?,
        note: row.get(2)?,
        canary: row.get(3)?,
        created: row.get(4)?,
        hits: row.get(5)?,
        last_hit: row.get(6)?,
    })
}

const CANARY: &str = "SELECT c.id, c.user_id, c.type, c.token, c.email, c.created, \
     (SELECT count(*) FROM honeypot_hits h WHERE h.target = c.id), \
     (SELECT max(time) FROM honeypot_hits h WHERE h.target = c.id) FROM honeypot_canaries c";

fn canary_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Canary> {
    Ok(Canary {
        id: row.get(0)?,
        user_id: row.get(1)?,
        kind: row.get(2)?,
        token: row.get(3)?,
        email: row.get(4)?,
        created: row.get(5)?,
        hits: row.get(6)?,
        last_hit: row.get(7)?,
    })
}

const HIT: &str = "SELECT id, time, kind, event, target, target_email, owner, ip, user_agent, client_name, \
     client_version, device_name, device_type, username, blocked, spared FROM honeypot_hits";

fn hit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Hit> {
    Ok(Hit {
        id: row.get(0)?,
        time: row.get(1)?,
        kind: row.get(2)?,
        event: row.get(3)?,
        target: row.get(4)?,
        target_email: row.get(5)?,
        owner: row.get(6)?,
        ip: row.get(7)?,
        user_agent: row.get(8)?,
        client_name: row.get(9)?,
        client_version: row.get(10)?,
        device_name: row.get(11)?,
        device_type: row.get(12)?,
        username: row.get(13)?,
        blocked: row.get(14)?,
        spared: row.get(15)?,
    })
}

impl Store {
    pub async fn honeypot_counts(&self, hits_since: &str) -> Result<Counts> {
        let since = hits_since.to_string();
        self.sqlite_read(move |conn| {
            conn.query_row(
                "SELECT (SELECT count(*) FROM honeypot_decoys), (SELECT count(*) FROM honeypot_traps WHERE canary IS NULL), \
                 (SELECT count(*) FROM honeypot_canaries), (SELECT count(*) FROM honeypot_hits WHERE time > ?1)",
                [since],
                |row| Ok(Counts { decoys: row.get(0)?, traps: row.get(1)?, canaries: row.get(2)?, hits: row.get(3)? }),
            )
        })
        .await
    }

    // ── Decoys ──

    pub async fn honeypot_decoys(&self) -> Result<Vec<Decoy>> {
        self.sqlite_read(|conn| {
            conn.prepare_cached(&format!("{DECOY} ORDER BY d.created DESC"))?.query_map([], decoy_row)?.collect()
        })
        .await
    }

    pub async fn honeypot_decoy(&self, id: &str) -> Result<Option<Decoy>> {
        let id = id.to_string();
        self.sqlite_read(move |conn| {
            conn.prepare_cached(&format!("{DECOY} WHERE d.id = ?1"))?.query_row([id], decoy_row).optional()
        })
        .await
    }

    /// Adds a decoy; false when the address is a decoy or trap already.
    pub async fn add_honeypot_decoy(&self, id: &str, email: &str, note: &str, seed: &str) -> Result<bool> {
        let (id, email, note, seed) = (id.to_string(), normalize_email(email), note.to_string(), seed.to_string());
        self.sqlite_write(move |tx| {
            if taken(tx, &email)? {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO honeypot_decoys (id, email, note, seed, created) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, email, note, seed, clock::now()],
            )?;
            Ok(true)
        })
        .await
    }

    pub async fn delete_honeypot_decoy(&self, id: &str) -> Result<Option<Decoy>> {
        let found = self.honeypot_decoy(id).await?;
        if found.is_some() {
            let id = id.to_string();
            self.sqlite_write(move |tx| tx.execute("DELETE FROM honeypot_decoys WHERE id = ?1", [id])).await?;
        }
        Ok(found)
    }

    pub async fn mark_honeypot_reset(&self, id: &str) -> Result<()> {
        let id = id.to_string();
        self.sqlite_write(move |tx| {
            tx.execute("UPDATE honeypot_decoys SET reset = ?2 WHERE id = ?1", params![id, clock::now()])
        })
        .await
        .map(drop)
    }

    // ── Traps ──

    pub async fn honeypot_traps(&self) -> Result<Vec<Trap>> {
        self.sqlite_read(|conn| {
            conn.prepare_cached(&format!("{TRAP} ORDER BY t.created DESC"))?.query_map([], trap_row)?.collect()
        })
        .await
    }

    pub async fn honeypot_trap_by_email(&self, email: &str) -> Result<Option<Trap>> {
        let email = normalize_email(email);
        self.sqlite_read(move |conn| {
            conn.prepare_cached(&format!("{TRAP} WHERE t.email = ?1"))?.query_row([email], trap_row).optional()
        })
        .await
    }

    /// Adds an admin's trap; false when the address is a decoy or trap already.
    pub async fn add_honeypot_trap(&self, id: &str, email: &str, note: &str) -> Result<bool> {
        let (id, email, note) = (id.to_string(), normalize_email(email), note.to_string());
        self.sqlite_write(move |tx| {
            if taken(tx, &email)? {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO honeypot_traps (id, email, note, created) VALUES (?1, ?2, ?3, ?4)",
                params![id, email, note, clock::now()],
            )?;
            Ok(true)
        })
        .await
    }

    /// Deletes an admin's trap (not a canary's); whether there was one.
    pub async fn delete_honeypot_trap(&self, id: &str) -> Result<bool> {
        let id = id.to_string();
        self.sqlite_write(move |tx| tx.execute("DELETE FROM honeypot_traps WHERE id = ?1 AND canary IS NULL", [id]))
            .await
            .map(|deleted| deleted > 0)
    }

    /// Whether `email` is a decoy's or a trap's address.
    pub async fn is_honeypot_address(&self, email: &str) -> Result<bool> {
        let email = normalize_email(email);
        self.sqlite_read(move |conn| taken(conn, &email)).await
    }

    // ── Canaries ──

    pub async fn honeypot_canaries(&self, user_id: &str) -> Result<Vec<Canary>> {
        let user_id = user_id.to_string();
        self.sqlite_read(move |conn| {
            conn.prepare_cached(&format!("{CANARY} WHERE c.user_id = ?1 ORDER BY c.created DESC, c.id"))?
                .query_map([user_id], canary_row)?
                .collect()
        })
        .await
    }

    pub async fn honeypot_canary(&self, id: &str) -> Result<Option<Canary>> {
        let id = id.to_string();
        self.sqlite_read(move |conn| {
            conn.prepare_cached(&format!("{CANARY} WHERE c.id = ?1"))?.query_row([id], canary_row).optional()
        })
        .await
    }

    pub async fn honeypot_canary_by_token(&self, token_hash: Vec<u8>) -> Result<Option<Canary>> {
        self.sqlite_read(move |conn| {
            conn.prepare_cached(&format!("{CANARY} WHERE c.token_hash = ?1"))?
                .query_row([token_hash], canary_row)
                .optional()
        })
        .await
    }

    /// Adds a canary if the account has fewer than `most`; a `login` one gets its trap address
    /// too. None when the account has `most`, or the address is taken (try another).
    pub async fn add_honeypot_canary(
        &self,
        canary: Canary,
        token_hash: Option<Vec<u8>>,
        most: i64,
    ) -> Result<Option<Canary>> {
        self.sqlite_write(move |tx| {
            let have: i64 =
                tx.query_row("SELECT count(*) FROM honeypot_canaries WHERE user_id = ?1", [&canary.user_id], |row| {
                    row.get(0)
                })?;
            if have >= most {
                return Ok(None);
            }
            let email = canary.email.as_deref().map(normalize_email);
            if let Some(email) = &email
                && (taken(tx, email)?
                    || tx.query_row("SELECT EXISTS (SELECT 1 FROM users WHERE email = ?1)", [email], |row| {
                        row.get::<_, bool>(0)
                    })?)
            {
                return Ok(None);
            }
            let created = clock::now();
            tx.execute(
                "INSERT INTO honeypot_canaries (id, user_id, type, token_hash, token, email, created) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![canary.id, canary.user_id, canary.kind, token_hash, canary.token, email, created],
            )?;
            if let Some(email) = &email {
                tx.execute(
                    "INSERT INTO honeypot_traps (id, email, canary, created) VALUES (?1, ?2, ?3, ?4)",
                    params![uuid::Uuid::new_v4().to_string(), email, canary.id, created],
                )?;
            }
            Ok(Some(Canary { email, created, ..canary }))
        })
        .await
    }

    /// Deletes the account's canary `id` (and its trap); whether there was one.
    pub async fn delete_honeypot_canary(&self, user_id: &str, id: &str) -> Result<bool> {
        let (user_id, id) = (user_id.to_string(), id.to_string());
        self.sqlite_write(move |tx| {
            tx.execute("DELETE FROM honeypot_canaries WHERE id = ?1 AND user_id = ?2", [id, user_id])
        })
        .await
        .map(|deleted| deleted > 0)
    }

    // ── Hits ──

    pub async fn add_honeypot_hit(&self, hit: Hit) -> Result<i64> {
        self.sqlite_write(move |tx| {
            let id: i64 = tx.query_row(
                "INSERT INTO honeypot_hits (time, kind, event, target, target_email, owner, ip, user_agent, client_name, \
                 client_version, device_name, device_type, username, blocked, spared) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) RETURNING id",
                params![
                    if hit.time.is_empty() { clock::now() } else { hit.time },
                    hit.kind,
                    hit.event,
                    hit.target,
                    hit.target_email,
                    hit.owner,
                    hit.ip,
                    hit.user_agent,
                    hit.client_name,
                    hit.client_version,
                    hit.device_name,
                    hit.device_type,
                    hit.username,
                    hit.blocked,
                    hit.spared
                ],
                |row| row.get(0),
            )?;
            if id % 100 == 0 {
                tx.execute(
                    "DELETE FROM honeypot_hits WHERE id <= coalesce((SELECT id FROM honeypot_hits \
                     ORDER BY id DESC LIMIT 1 OFFSET ?1), 0)",
                    [MOST_HITS],
                )?;
            }
            Ok(id)
        })
        .await
    }

    /// Hits, newest first, before `before`, of one kind and/or target.
    pub async fn honeypot_hits(
        &self,
        kind: Option<String>,
        target: Option<String>,
        before: Option<i64>,
        limit: i64,
    ) -> Result<Vec<Hit>> {
        self.sqlite_read(move |conn| {
            conn.prepare_cached(&format!(
                "{HIT} WHERE (?1 IS NULL OR kind = ?1) AND (?2 IS NULL OR target = ?2) AND (?3 IS NULL OR id < ?3) \
                 ORDER BY id DESC LIMIT ?4"
            ))?
            .query_map(params![kind, target, before, limit], hit_row)?
            .collect()
        })
        .await
    }

    pub async fn honeypot_hits_since(&self, since: &str) -> Result<i64> {
        let since = since.to_string();
        self.sqlite_read(move |conn| {
            conn.query_row("SELECT count(*) FROM honeypot_hits WHERE time > ?1", [since], |row| row.get(0))
        })
        .await
    }

    // ── Actions ──

    pub async fn add_honeypot_action(&self, action: Action) -> Result<()> {
        self.sqlite_write(move |tx| {
            let id: i64 = tx.query_row(
                "INSERT INTO honeypot_actions (time, decoy, ip, method, route, status, user_agent) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) RETURNING id",
                params![
                    clock::now(),
                    action.decoy,
                    action.ip,
                    action.method,
                    action.route,
                    action.status,
                    action.user_agent
                ],
                |row| row.get(0),
            )?;
            if id % 100 == 0 {
                tx.execute(
                    "DELETE FROM honeypot_actions WHERE decoy = ?1 AND id <= coalesce((SELECT id FROM honeypot_actions \
                     WHERE decoy = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2), 0)",
                    params![action.decoy, MOST_ACTIONS],
                )?;
            }
            Ok(())
        })
        .await
    }

    pub async fn honeypot_actions(
        &self,
        decoy: Option<String>,
        before: Option<i64>,
        limit: i64,
    ) -> Result<Vec<Action>> {
        self.sqlite_read(move |conn| {
            conn.prepare_cached(
                "SELECT a.id, a.time, a.decoy, d.email, a.ip, a.method, a.route, a.status, a.user_agent \
                 FROM honeypot_actions a LEFT JOIN honeypot_decoys d ON d.id = a.decoy \
                 WHERE (?1 IS NULL OR a.decoy = ?1) AND (?2 IS NULL OR a.id < ?2) ORDER BY a.id DESC LIMIT ?3",
            )?
            .query_map(params![decoy, before, limit], |row| {
                Ok(Action {
                    id: row.get(0)?,
                    time: row.get(1)?,
                    decoy: row.get(2)?,
                    decoy_email: row.get(3)?,
                    ip: row.get(4)?,
                    method: row.get(5)?,
                    route: row.get(6)?,
                    status: row.get(7)?,
                    user_agent: row.get(8)?,
                })
            })?
            .collect()
        })
        .await
    }

    // ── What a hit does ──

    /// The addresses real logins came from since `since` (only `user_id`'s, when given): login
    /// events and devices last seen there. A hit from one of them never blocks.
    pub async fn login_ips(&self, user_id: Option<&str>, since: &str) -> Result<Vec<String>> {
        let (user_id, since) = (user_id.map(str::to_string), since.to_string());
        self.sqlite_read(move |conn| {
            let mut statement = conn.prepare(
                "SELECT ip FROM events WHERE kind = 'login' AND time > ?2 AND ip IS NOT NULL \
                 AND (?1 IS NULL OR user_id = ?1) \
                 UNION SELECT last_ip FROM devices WHERE last_seen > ?2 AND last_ip IS NOT NULL \
                 AND (?1 IS NULL OR user_id = ?1)",
            )?;
            let rows = statement.query_map(params![user_id, since], |row| row.get(0))?;
            rows.collect()
        })
        .await
    }

    /// Whose device holds the refresh token with this hash: in the honeypot's sandbox, which
    /// requests belong there.
    pub async fn refresh_owner(&self, hash: Vec<u8>) -> Result<Option<String>> {
        self.sqlite_read(move |conn| {
            conn.query_row("SELECT user_id FROM devices WHERE refresh_hash = ?1", [hash], |row| row.get(0)).optional()
        })
        .await
    }

    /// Blocks `network` until `expires`, unless a block that lasts at least as long is there.
    /// Whether it is blocked now (by this or the one before).
    pub async fn honeypot_block(&self, network: &str, reason: &str, expires: &str) -> Result<bool> {
        let (network, reason, expires) = (network.to_string(), reason.to_string(), expires.to_string());
        self.sqlite_write(move |tx| {
            tx.execute(
                "INSERT INTO ip_blocks (network, reason, created, expires) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT (network) DO UPDATE SET expires = excluded.expires, reason = excluded.reason \
                 WHERE ip_blocks.expires IS NOT NULL AND ip_blocks.expires < excluded.expires",
                params![network, reason, clock::now(), expires],
            )?;
            Ok(true)
        })
        .await
    }
}

/// Whether `email` is a decoy's or a trap's.
fn taken(conn: &rusqlite::Connection, email: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM honeypot_decoys WHERE email = ?1) OR EXISTS (SELECT 1 FROM honeypot_traps WHERE email = ?1)",
        [email],
        |row| row.get(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_sqlite(&dir.path().join("db"), &crate::Options { readers: 1 }).unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn addresses_are_unique_across_decoys_and_traps() {
        let (_dir, store) = store();
        assert!(store.add_honeypot_decoy("d1", "Anna@Example.com", "", "{}").await.unwrap());
        assert!(!store.add_honeypot_trap("t1", "anna@example.com", "").await.unwrap());
        assert!(store.add_honeypot_trap("t2", "trap@example.com", "").await.unwrap());
        assert!(store.is_honeypot_address(" TRAP@example.com").await.unwrap());
        assert!(!store.is_honeypot_address("nobody@example.com").await.unwrap());
    }

    #[tokio::test]
    async fn a_block_is_never_shortened() {
        let (_dir, store) = store();
        let long = clock::in_seconds(90 * 86_400);
        store.block_ip("203.0.113.7", "admin", Some(long.clone()), None).await.unwrap();
        store.honeypot_block("203.0.113.7", "honeypot: trap", &clock::in_seconds(30 * 86_400)).await.unwrap();
        let blocks = store.ip_blocks().await.unwrap();
        assert_eq!(blocks[0].expires.as_deref(), Some(long.as_str()));
        assert_eq!(blocks[0].reason, "admin");
        store.honeypot_block("203.0.113.8", "honeypot: trap", &long).await.unwrap();
        assert_eq!(store.ip_blocks().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn actions_are_trimmed() {
        let (_dir, store) = store();
        for _ in 0..3 {
            store
                .add_honeypot_action(Action {
                    decoy: "d".into(),
                    method: "GET".into(),
                    route: "/api/sync".into(),
                    status: 200,
                    ..Action::default()
                })
                .await
                .unwrap();
        }
        assert_eq!(store.honeypot_actions(Some("d".into()), None, 10).await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn hits_are_capped() {
        let (_dir, store) = store();
        for _ in 0..200 {
            store.add_honeypot_hit(Hit { kind: "trap".into(), target: "t".into(), ..Hit::default() }).await.unwrap();
        }
        assert_eq!(store.honeypot_hits(None, None, None, 500).await.unwrap().len() as i64, MOST_HITS);
    }

    #[tokio::test]
    async fn login_ips_are_read() {
        let (_dir, store) = store();
        assert!(store.login_ips(None, &clock::in_seconds(-60)).await.unwrap().is_empty());
    }
}
