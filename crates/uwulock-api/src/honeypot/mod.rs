//! The honeypot (docs/honeypot.md, docs/uwu-api.md §25): decoy accounts in a sandbox of their
//! own, trap addresses, and canaries any user can make. What a hit does is in [`record_hit`].

mod page;
mod sandbox;

pub(crate) use page::{page, submitted};
pub(crate) use sandbox::dispatch;

use crate::auth::{Admin, Session};
use crate::errors::{ApiError, ApiResult};
use crate::identity::LoginClient;
use crate::limits::Limiter;
use crate::{AppState, Feature};
use axum::extract::{Path, Query, State};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::time::Duration;
use uwulock_store::User;
use uwulock_store::clock;
use uwulock_store::honeypot::{Canary, Hit, Trap};

/// The admin's settings (docs/uwu-api.md §25.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HoneypotSettings {
    /// Whether a hit blocks the address for real accounts.
    pub block_ips: bool,
    pub block_days: u32,
    pub canaries_per_user: u32,
    /// The domain of the canaries' login addresses; the public address's host when none.
    pub canary_domain: Option<String>,
}

impl Default for HoneypotSettings {
    fn default() -> Self {
        HoneypotSettings { block_ips: true, block_days: 30, canaries_per_user: 10, canary_domain: None }
    }
}

/// What the honeypot keeps beside the database.
pub struct Honeypot {
    /// Canaries made, per account: 20 an hour.
    creations: Limiter<String>,
    /// Decoy addresses → ids, read again after a change.
    decoys: sandbox::DecoyMap,
    sandbox: tokio::sync::OnceCell<sandbox::Sandbox>,
    /// Requests to one decoy from one address: 120 a minute.
    per_decoy: Limiter<String>,
    /// Requests to the decoys from one address: 300 a minute.
    per_ip: Limiter<IpAddr>,
    /// `/r/` pages from one address: 30 a minute.
    pages: Limiter<IpAddr>,
}

impl Default for Honeypot {
    fn default() -> Self {
        Honeypot {
            creations: Limiter::new(20, Duration::from_secs(180)),
            decoys: Default::default(),
            sandbox: Default::default(),
            per_decoy: Limiter::new(120, Duration::from_millis(500)),
            per_ip: Limiter::new(300, Duration::from_millis(200)),
            pages: Limiter::new(30, Duration::from_secs(2)),
        }
    }
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/uwu/v1/honeypot/canaries", get(canaries).post(create_canary))
        .route("/uwu/v1/honeypot/canaries/{id}", delete(delete_canary))
        .route("/uwu/v1/honeypot/canaries/{id}/hits", get(canary_hits))
        .route("/uwu/v1/admin/honeypot", get(overview))
        .route("/uwu/v1/admin/honeypot/settings", put(put_settings))
        .route("/uwu/v1/admin/honeypot/traps", get(traps).post(create_trap))
        .route("/uwu/v1/admin/honeypot/traps/{id}", delete(delete_trap))
        .route("/uwu/v1/admin/honeypot/hits", get(hits))
        .route("/uwu/v1/admin/honeypot/actions", get(actions))
        .route(
            "/uwu/v1/admin/honeypot/decoys",
            get(sandbox::decoys)
                .post(sandbox::create_decoy)
                .layer(axum::extract::DefaultBodyLimit::max(4 * 1024 * 1024)),
        )
        .route("/uwu/v1/admin/honeypot/decoys/{id}", delete(sandbox::delete_decoy))
        .route("/uwu/v1/admin/honeypot/decoys/{id}/reset", axum::routing::post(sandbox::reset_decoy))
}

fn invalid(message: &str) -> ApiError {
    ApiError::bad(message).code("invalid")
}

// ── Canaries ──────────────────────────────────────────────

fn canary_json(state: &AppState, canary: &Canary) -> Value {
    json!({
        "object": "canary",
        "id": canary.id,
        "type": canary.kind,
        "url": canary.token.as_ref().map(|token| format!("{}/r/{token}", state.config.public)),
        "email": canary.email,
        "created": canary.created,
        "hits": canary.hits,
        "lastHit": canary.last_hit,
    })
}

async fn canaries(State(state): State<AppState>, session: Session) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = state
        .store
        .honeypot_canaries(&session.user.id)
        .await?
        .iter()
        .map(|canary| canary_json(&state, canary))
        .collect();
    let limit = state.settings().honeypot.canaries_per_user;
    Ok(Json(json!({ "object": "list", "data": list, "continuationToken": null, "limit": limit })))
}

#[derive(Deserialize)]
struct NewCanary {
    #[serde(rename = "type")]
    kind: String,
}

async fn create_canary(
    State(state): State<AppState>,
    session: Session,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let kind = serde_json::from_value::<NewCanary>(body)
        .ok()
        .map(|new| new.kind)
        .filter(|kind| kind == "link" || kind == "login")
        .ok_or_else(|| invalid("A canary is a link or a login."))?;
    let user = &session.user;
    let settings = state.settings().honeypot;
    let most = i64::from(settings.canaries_per_user);
    if state.store.honeypot_canaries(&user.id).await?.len() as i64 >= most {
        return Err(ApiError::new(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "You have as many canaries as you may.",
        ));
    }
    if !state.honeypot.creations.take(user.id.clone()) {
        return Err(ApiError::too_many("Too many canaries at once. Wait a while and try again."));
    }
    let domain = settings.canary_domain.unwrap_or_else(|| host_without_port(state.host()).to_string());
    // A login address may be taken already (rarely): another one.
    for _ in 0..5 {
        let (token, email) = match kind.as_str() {
            "link" => (Some(crate::auth::random_token(24)), None),
            _ => (None, Some(format!("{}@{domain}", random_local(10)))),
        };
        let token_hash = token.as_deref().map(|token| crate::auth::sha256(token.as_bytes()));
        let canary = Canary {
            id: uuid::Uuid::new_v4().to_string(),
            user_id: user.id.clone(),
            kind: kind.clone(),
            token,
            email,
            ..Canary::default()
        };
        match state.store.add_honeypot_canary(canary, token_hash, most).await? {
            Some(canary) => {
                tracing::info!(user = %user.id, kind, "canary made");
                return Ok(Json(canary_json(&state, &canary)));
            }
            None if kind == "link" => break,
            None => {}
        }
    }
    // Only the quota (raced by another request) makes a link fail.
    Err(ApiError::new(axum::http::StatusCode::UNPROCESSABLE_ENTITY, "You have as many canaries as you may."))
}

fn host_without_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port)) if !name.ends_with(':') && port.chars().all(|char| char.is_ascii_digit()) => name,
        _ => host,
    }
}

/// `length` random characters `[a-z0-9]`.
fn random_local(length: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    // 252 is the largest multiple of 36 below 256: no character is likelier than another.
    let mut out = String::with_capacity(length);
    while out.len() < length {
        for byte in crate::auth::random_bytes(length * 2) {
            if byte < 252 && out.len() < length {
                out.push(CHARS[usize::from(byte % 36)] as char);
            }
        }
    }
    out
}

async fn delete_canary(State(state): State<AppState>, session: Session, Path(id): Path<String>) -> ApiResult<()> {
    if !state.store.delete_honeypot_canary(&session.user.id, &id).await? {
        return Err(ApiError::not_found("There is no such canary."));
    }
    Ok(())
}

#[derive(Deserialize, Default)]
struct Page {
    before: Option<String>,
    limit: Option<i64>,
    kind: Option<String>,
    target: Option<String>,
    decoy: Option<String>,
}

impl Page {
    fn before(&self) -> ApiResult<Option<i64>> {
        match self.before.as_deref().filter(|before| !before.is_empty()) {
            None => Ok(None),
            Some(before) => before.parse().map(Some).map_err(|_| invalid("That is not where a page starts.")),
        }
    }

    fn limit(&self, default: i64) -> i64 {
        self.limit.unwrap_or(default).clamp(1, 500)
    }
}

/// A list page: the next one starts before the last id, when this one is full.
fn page_json(data: Vec<Value>, last: Option<i64>, limit: i64) -> Value {
    let next = last.filter(|_| data.len() as i64 >= limit).map(|id| id.to_string());
    json!({ "object": "list", "data": data, "continuationToken": next })
}

async fn canary_hits(
    State(state): State<AppState>,
    session: Session,
    Path(id): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    let canary = state.store.honeypot_canary(&id).await?.filter(|canary| canary.user_id == session.user.id);
    let Some(canary) = canary else {
        return Err(ApiError::not_found("There is no such canary."));
    };
    let limit = page.limit(50);
    let found = state.store.honeypot_hits(Some("canary".into()), Some(canary.id), page.before()?, limit).await?;
    let language = &session.user.language;
    let data = found
        .iter()
        .map(|hit| {
            json!({
                "object": "canaryHit",
                "id": hit.id.to_string(),
                "date": hit.time,
                "event": hit.event,
                "ip": hit.ip,
                "place": place(&state, hit.ip.as_deref(), language),
                "userAgent": hit.user_agent,
                "username": hit.username,
                "blocked": hit.blocked,
                "spared": hit.spared,
            })
        })
        .collect();
    Ok(Json(page_json(data, found.last().map(|hit| hit.id), limit)))
}

/// Where `ip` is, as "City, CC", while GeoIP knows.
fn place(state: &AppState, ip: Option<&str>, language: &str) -> Option<String> {
    let place = crate::failed_logins::place(state, ip?.parse().ok()?, language)?;
    match (place.city, place.country) {
        (Some(city), Some(country)) => Some(format!("{city}, {country}")),
        (city, country) => country.or(city),
    }
}

// ── Admin ─────────────────────────────────────────────────

async fn overview_json(state: &AppState) -> ApiResult<Value> {
    let counts = state.store.honeypot_counts(&clock::in_seconds(-24 * 3600)).await?;
    Ok(json!({
        "object": "honeypot",
        "settings": state.settings().honeypot,
        "decoys": counts.decoys,
        "traps": counts.traps,
        "canaries": counts.canaries,
        "hits24h": counts.hits,
    }))
}

async fn overview(State(state): State<AppState>, _admin: Admin) -> ApiResult<Json<Value>> {
    Ok(Json(overview_json(&state).await?))
}

/// All four optional; read by hand, so a wrong value is 400 `invalid` rather than axum's 422.
async fn put_settings(State(state): State<AppState>, admin: Admin, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let wrong = || invalid("One of the honeypot settings has a wrong value.");
    let fields = body.as_object().ok_or_else(wrong)?;
    let mut new = state.settings().honeypot;
    for (key, value) in fields {
        match key.as_str() {
            "blockIps" => new.block_ips = value.as_bool().ok_or_else(wrong)?,
            "blockDays" => {
                new.block_days = value.as_u64().filter(|days| (1..=365).contains(days)).ok_or_else(wrong)? as u32
            }
            "canariesPerUser" => {
                new.canaries_per_user = value.as_u64().filter(|most| *most <= 100).ok_or_else(wrong)? as u32
            }
            "canaryDomain" => {
                new.canary_domain = match value {
                    Value::Null => None,
                    Value::String(host) => Some(checked_host(host).ok_or_else(wrong)?),
                    _ => return Err(wrong()),
                }
            }
            _ => {}
        }
    }
    let mut all = state.settings();
    if all.honeypot != new {
        all.honeypot = new;
        all.save(&state.store, &state.secret).await.map_err(ApiError::internal)?;
        state.apply_settings(all);
        crate::admin::record(&state, &admin, "honeypot settings changed".into()).await;
    }
    Ok(Json(overview_json(&state).await?))
}

/// A host name in lower case, or None.
fn checked_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let fine = host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|char| char.is_ascii_alphanumeric() || char == '-')
        });
    fine.then_some(host)
}

fn trap_json(trap: &Trap) -> Value {
    json!({
        "object": "trap",
        "id": trap.id,
        "email": trap.email,
        "note": trap.note,
        "canary": trap.canary,
        "created": trap.created,
        "hits": trap.hits,
        "lastHit": trap.last_hit,
    })
}

async fn traps(State(state): State<AppState>, _admin: Admin) -> ApiResult<Json<Value>> {
    let data: Vec<Value> = state.store.honeypot_traps().await?.iter().map(trap_json).collect();
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

/// The address for a new decoy or trap: 400 when malformed, 409 `exists` when an account, an
/// invitation, a decoy or a trap has it.
pub(crate) async fn free_address(state: &AppState, email: &str) -> ApiResult<String> {
    let email = crate::admin::checked_address(email).map_err(|_| invalid("That is not an email address."))?;
    if state.store.user_by_email(&email).await?.is_some()
        || state.store.invitation(&email).await?.is_some()
        || state.store.is_honeypot_address(&email).await?
    {
        return Err(exists());
    }
    Ok(email)
}

fn exists() -> ApiError {
    ApiError::new(axum::http::StatusCode::CONFLICT, "This address is taken already.").code("exists")
}

/// What an admin sends for a trap, or the note of a decoy: kept short.
pub(crate) fn note_of(value: &Value) -> ApiResult<String> {
    match value {
        Value::Null => Ok(String::new()),
        Value::String(note) if note.chars().count() <= 500 => Ok(note.trim().to_string()),
        _ => Err(invalid("A note is text of at most 500 characters.")),
    }
}

async fn create_trap(State(state): State<AppState>, admin: Admin, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let email = body["email"].as_str().ok_or_else(|| invalid("That is not an email address."))?;
    let email = free_address(&state, email).await?;
    let note = note_of(&body["note"])?;
    let id = uuid::Uuid::new_v4().to_string();
    if !state.store.add_honeypot_trap(&id, &email, &note).await? {
        return Err(exists());
    }
    crate::admin::record(&state, &admin, format!("honeypot trap {email} added")).await;
    let trap =
        state.store.honeypot_trap_by_email(&email).await?.ok_or_else(|| ApiError::internal("the trap is gone"))?;
    Ok(Json(trap_json(&trap)))
}

async fn delete_trap(State(state): State<AppState>, admin: Admin, Path(id): Path<String>) -> ApiResult<()> {
    if state.store.delete_honeypot_trap(&id).await? {
        crate::admin::record(&state, &admin, format!("honeypot trap {id} deleted")).await;
        return Ok(());
    }
    if state.store.honeypot_traps().await?.iter().any(|trap| trap.id == id) {
        return Err(invalid("This address belongs to a user's canary."));
    }
    Err(ApiError::not_found("There is no such trap."))
}

async fn hits(State(state): State<AppState>, admin: Admin, Query(page): Query<Page>) -> ApiResult<Json<Value>> {
    let limit = page.limit(100);
    let kind = page.kind.clone().filter(|kind| !kind.is_empty());
    let target = page.target.clone().filter(|target| !target.is_empty());
    let found = state.store.honeypot_hits(kind, target, page.before()?, limit).await?;
    let language = &admin.0.user.language;
    let data = found
        .iter()
        .map(|hit| {
            json!({
                "object": "hit",
                "id": hit.id.to_string(),
                "date": hit.time,
                "kind": hit.kind,
                "event": hit.event,
                "target": hit.target,
                "targetEmail": hit.target_email,
                "ip": hit.ip,
                "place": place(&state, hit.ip.as_deref(), language),
                "userAgent": hit.user_agent,
                "clientName": hit.client_name,
                "clientVersion": hit.client_version,
                "deviceName": hit.device_name,
                "deviceType": hit.device_type,
                "username": hit.username,
                "blocked": hit.blocked,
                "spared": hit.spared,
            })
        })
        .collect();
    Ok(Json(page_json(data, found.last().map(|hit| hit.id), limit)))
}

async fn actions(State(state): State<AppState>, admin: Admin, Query(page): Query<Page>) -> ApiResult<Json<Value>> {
    let limit = page.limit(100);
    let decoy = page.decoy.clone().filter(|decoy| !decoy.is_empty());
    let found = state.store.honeypot_actions(decoy, page.before()?, limit).await?;
    let language = &admin.0.user.language;
    let data = found
        .iter()
        .map(|action| {
            json!({
                "object": "action",
                "id": action.id.to_string(),
                "date": action.time,
                "decoy": action.decoy,
                "decoyEmail": action.decoy_email,
                "ip": action.ip,
                "place": place(&state, action.ip.as_deref(), language),
                "method": action.method,
                "route": action.route,
                "status": action.status,
                "userAgent": action.user_agent,
            })
        })
        .collect();
    Ok(Json(page_json(data, found.last().map(|action| action.id), limit)))
}

// ── Hits ──────────────────────────────────────────────────

/// A hit, without what [`record_hit`] works out.
pub(crate) fn hit(kind: &str, event: &str, target: &str, client: LoginClient, username: Option<String>) -> Hit {
    Hit {
        kind: kind.into(),
        event: event.into(),
        target: target.into(),
        user_agent: client.user_agent,
        client_name: client.name,
        client_version: client.version,
        device_name: client.device_name,
        username: username.map(|name| name.chars().filter(|char| !char.is_control()).take(256).collect()),
        ..Hit::default()
    }
}

/// What a hit does (§25.2): the address is blocked for real accounts (unless a canary's owner
/// logged in from it lately), the hit is kept, and a canary's owner gets a notice. Called after
/// the answer is made.
pub(crate) async fn record_hit(state: &AppState, mut hit: Hit, ip: IpAddr, owner: Option<&User>) {
    let settings = state.settings().honeypot;
    let address = ip.to_string();
    hit.ip = Some(address.clone());
    if let Some(owner) = owner {
        hit.owner = Some(owner.id.clone());
        // Unsure counts as spared: never lock the owner out by mistake.
        hit.spared =
            state.store.logged_in_from(&owner.id, &address, &clock::in_seconds(-30 * 24 * 3600)).await.unwrap_or(true);
    }
    if settings.block_ips && !hit.spared {
        let expires = clock::in_seconds(i64::from(settings.block_days) * 24 * 3600);
        match state.store.honeypot_block(&address, &format!("honeypot: {}", hit.kind), &expires).await {
            Ok(blocked) => {
                hit.blocked = blocked;
                state.blocks.reload(&state.store).await;
            }
            Err(error) => tracing::warn!(%error, "a honeypot block could not be written"),
        }
    }
    tracing::warn!(kind = hit.kind, event = hit.event, target = hit.target, %ip, "honeypot hit");
    if let Err(error) = state.store.add_honeypot_hit(hit.clone()).await {
        tracing::warn!(%error, "a honeypot hit could not be written");
    }
    if let Some(owner) = owner {
        let detail = json!({
            "canary": hit.target,
            "type": if hit.event == "login" { "login" } else { "link" },
            "event": hit.event,
            "username": hit.username,
        });
        crate::notices::record(state, owner, "canaryTriggered", &crate::notices::Context::ip(ip), detail).await;
    }
}

/// A canary's hit: with its owner, who gets the notice.
pub(crate) async fn canary_hit(state: &AppState, canary: &Canary, mut hit: Hit, ip: IpAddr) {
    hit.kind = "canary".into();
    hit.target = canary.id.clone();
    hit.target_email = canary.email.clone();
    match state.store.user(&canary.user_id).await {
        Ok(owner) => record_hit(state, hit, ip, owner.as_ref()).await,
        Err(error) => tracing::warn!(%error, "a canary's owner could not be read"),
    }
}

/// A password login on `username`: a hit when it is a trap address. The answer does not wait,
/// and stays that of an unknown address.
pub(crate) fn trap_attempt(state: &AppState, ip: IpAddr, username: &str, client: LoginClient, device_type: i64) {
    if !state.feature(Feature::Honeypot) {
        return;
    }
    let (state, username) = (state.clone(), username.to_string());
    tokio::spawn(async move {
        let trap = match state.store.honeypot_trap_by_email(&username).await {
            Ok(Some(trap)) => trap,
            Ok(None) => return,
            Err(error) => return tracing::warn!(%error, "the trap addresses could not be read"),
        };
        let mut found = hit("trap", "login", &trap.id, client, Some(username));
        found.device_type = Some(device_type);
        found.target_email = Some(trap.email.clone());
        match trap.canary {
            Some(canary) => match state.store.honeypot_canary(&canary).await {
                Ok(Some(canary)) => canary_hit(&state, &canary, found, ip).await,
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "a canary could not be read"),
            },
            None => record_hit(&state, found, ip, None).await,
        }
    });
}

#[cfg(test)]
mod tests;
