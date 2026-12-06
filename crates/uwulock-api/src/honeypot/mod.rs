//! The honeypot (docs/honeypot.md, docs/uwu-api.md §25): decoy accounts in a sandbox of their
//! own, trap addresses, and canaries any user can make. What a hit does is in [`record_hit`].

mod page;
pub(crate) mod sandbox;

pub(crate) use page::{page, submitted};
pub(crate) use sandbox::dispatch;

use crate::auth::{Admin, Session};
use crate::errors::{ApiError, ApiResult};
use crate::identity::LoginClient;
use crate::limits::Limiter;
use crate::networks::IpNetwork;
use crate::{AppState, Feature};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, header};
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
    /// Requests to one decoy from one address: 600, ten back a second — no lower than what a
    /// real session meets (L2).
    per_decoy: Limiter<String>,
    /// Requests to the decoys from one address: 1200, twenty back a second.
    per_ip: Limiter<IpAddr>,
    /// `/r/` pages from one address: 30 a minute.
    pages: Limiter<IpAddr>,
    /// Hits written, from everywhere: 120 at once, then 2 a second. More are dropped.
    hits: Limiter<u8>,
    /// Notices per canary: one an hour; the hits are all kept.
    notices: Limiter<String>,
}

impl Default for Honeypot {
    fn default() -> Self {
        Honeypot {
            creations: Limiter::new(20, Duration::from_secs(180)),
            decoys: Default::default(),
            sandbox: Default::default(),
            per_decoy: Limiter::new(600, Duration::from_millis(100)),
            per_ip: Limiter::new(1200, Duration::from_millis(50)),
            pages: Limiter::new(30, Duration::from_secs(2)),
            hits: Limiter::new(120, Duration::from_millis(500)),
            notices: Limiter::new(1, Duration::from_secs(3600)),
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
        // Hits block nothing while every peer may say where a request comes from (L1).
        "warning": forwarding_unchecked(state).then_some("forwardingUnchecked"),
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

/// `text` without control and invisible formatting characters (bidi overrides, zero widths),
/// at most `most` characters: what a hit keeps of what a client sent.
pub(crate) fn printable(text: &str, most: usize) -> String {
    let invisible = |char: char| matches!(char, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    text.chars().filter(|char| !char.is_control() && !invisible(*char)).take(most).collect()
}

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
        username: username.map(|name| printable(&name, 256)),
        ..Hit::default()
    }
}

/// Whether `headers` show a request a browser made for another site (H2): `Sec-Fetch-Site`
/// says so, or an `Origin` that is not this server's. Without both it is a client of its own.
pub(crate) fn from_elsewhere(state: &AppState, headers: &HeaderMap) -> bool {
    let site = headers.get("sec-fetch-site").and_then(|value| value.to_str().ok());
    if site.is_some_and(|site| site.eq_ignore_ascii_case("cross-site") || site.eq_ignore_ascii_case("same-site")) {
        return true;
    }
    let own = state.config.public.trim_end_matches('/');
    headers.get(header::ORIGIN).is_some_and(|origin| origin.to_str().map_or(true, |origin| origin != own))
}

/// Whether any client may say where a request comes from: forwarding is believed and no proxy
/// is listed (L1). A hit then blocks nothing, or anybody could have any address blocked.
fn forwarding_unchecked(state: &AppState) -> bool {
    state.config.trust_forwarded && state.config.trusted_proxies.is_empty()
}

/// An address on this network or this machine, never blocked by a hit.
fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Whether a real login (of `user_id`, or of anybody) came from `ip` in the last 30 days: from
/// the same IPv4 address, or the same IPv6 /64. Unsure counts as yes.
async fn logged_in_near(state: &AppState, user_id: Option<&str>, ip: IpAddr) -> bool {
    let since = clock::in_seconds(-30 * 24 * 3600);
    let network = crate::limits::network_of(ip.to_canonical());
    match state.store.login_ips(user_id, &since).await {
        Ok(ips) => ips
            .iter()
            .filter_map(|known| known.parse::<IpAddr>().ok())
            .any(|known| crate::limits::network_of(known.to_canonical()) == network),
        Err(error) => {
            tracing::warn!(%error, "the addresses of real logins could not be read");
            true
        }
    }
}

/// Whether a hit from `ip` may block it (§25.2): never with forwarding unchecked, never an
/// address of the admin networks (when there are any) or of the LAN, and never one a real
/// account logged in from in the last 30 days.
async fn may_block(state: &AppState, ip: IpAddr) -> bool {
    let admin_networks = state.settings().admin_networks;
    !forwarding_unchecked(state)
        && !is_local(ip)
        && !(admin_networks.iter().any(|entry| !entry.trim().is_empty())
            && crate::networks::allowed(&admin_networks, ip))
        && !logged_in_near(state, None, ip).await
}

/// What a blocked hit blocks: an IPv4 address, or the /64 of an IPv6 address.
fn block_network(ip: IpAddr) -> IpNetwork {
    let ip = ip.to_canonical();
    let prefix = if ip.is_ipv4() { 32 } else { 64 };
    IpNetwork::parse(&format!("{}/{prefix}", crate::limits::network_of(ip))).expect("an address with its prefix")
}

/// What a hit does (§25.2): the address is blocked for real accounts when `blockable` (a request
/// of the attacker's own, not one a browser made for another site) and [`may_block`] lets it
/// (and a canary's owner did not log in from its network lately), the hit is kept, and a
/// canary's owner gets a notice, at most one an hour per canary. Called after the answer is
/// made. Beyond 120 hits at once, more are dropped.
pub(crate) async fn record_hit(state: &AppState, mut hit: Hit, ip: IpAddr, owner: Option<&User>, blockable: bool) {
    if !state.honeypot.hits.take(0) {
        return tracing::warn!(kind = hit.kind, %ip, "a honeypot hit was dropped: too many at once");
    }
    let settings = state.settings().honeypot;
    hit.ip = Some(ip.to_string());
    if let Some(owner) = owner {
        hit.owner = Some(owner.id.clone());
        // Unsure counts as spared: never lock the owner out by mistake.
        hit.spared = logged_in_near(state, Some(&owner.id), ip).await;
    }
    if settings.block_ips && blockable && !hit.spared && may_block(state, ip).await {
        let network = block_network(ip);
        let seconds = i64::from(settings.block_days) * 24 * 3600;
        let reason = format!("honeypot: {}", hit.kind);
        match state.store.honeypot_block(&network.to_string(), &reason, &clock::in_seconds(seconds)).await {
            Ok(blocked) => {
                hit.blocked = blocked;
                state.blocks.add(network, crate::auth::now_seconds() + seconds);
            }
            Err(error) => tracing::warn!(%error, "a honeypot block could not be written"),
        }
    }
    tracing::warn!(kind = hit.kind, event = hit.event, target = hit.target, %ip, "honeypot hit");
    if let Err(error) = state.store.add_honeypot_hit(hit.clone()).await {
        tracing::warn!(%error, "a honeypot hit could not be written");
    }
    if let Some(owner) = owner.filter(|_| state.honeypot.notices.take(hit.target.clone())) {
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
pub(crate) async fn canary_hit(state: &AppState, canary: &Canary, mut hit: Hit, ip: IpAddr, blockable: bool) {
    hit.kind = "canary".into();
    hit.target = canary.id.clone();
    hit.target_email = canary.email.clone();
    match state.store.user(&canary.user_id).await {
        Ok(owner) => record_hit(state, hit, ip, owner.as_ref(), blockable).await,
        Err(error) => tracing::warn!(%error, "a canary's owner could not be read"),
    }
}

/// A password login on `username`: a hit when it is a trap address. The answer does not wait,
/// and stays that of an unknown address. Called after the login limits, so a flood of tries is
/// refused before it gets here (M4).
pub(crate) fn trap_attempt(
    state: &AppState,
    ip: IpAddr,
    headers: &HeaderMap,
    username: &str,
    client: LoginClient,
    device_type: i64,
) {
    if !state.feature(Feature::Honeypot) {
        return;
    }
    let blockable = !from_elsewhere(state, headers);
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
                Ok(Some(canary)) => canary_hit(&state, &canary, found, ip, blockable).await,
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "a canary could not be read"),
            },
            None => record_hit(&state, found, ip, None, blockable).await,
        }
    });
}

#[cfg(test)]
mod tests;
