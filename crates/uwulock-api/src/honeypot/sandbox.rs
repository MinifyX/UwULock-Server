//! The decoys' sandbox (docs/uwu-api.md §25.4): a second database under `<data>/honeypot/`, where
//! each decoy is a real account, served by the same handlers with state of its own. [`dispatch`]
//! sends a request there when it belongs to a decoy; nothing in it reaches real accounts.

use super::{Honeypot, exists, free_address, hit, invalid, note_of, record_hit};
use crate::auth::{Admin, sha256};
use crate::errors::{ApiError, ApiResult};
use crate::identity::{KdfData, LoginClient, TokenForm};
use crate::{AppState, Feature};
use axum::body::Body;
use axum::extract::{ConnectInfo, MatchedPath, Path, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use uwulock_store::honeypot::{Action, Decoy};
use uwulock_store::{NewUser, Store, normalize_email};

/// Bodies sent to the sandbox, and the tokens endpoint's form read on the way.
const BODY_LIMIT: usize = 2 * 1024 * 1024;

pub(crate) struct Sandbox {
    pub(crate) state: AppState,
    router: Router,
}

/// Decoy addresses → their ids; `None` until read again.
pub(super) type DecoyMap = RwLock<Option<Arc<HashMap<String, String>>>>;

impl Honeypot {
    /// The decoys changed: read them again on the next request.
    fn forget_decoys(&self) {
        *self.decoys.write() = None;
    }
}

async fn decoy_map(real: &AppState) -> ApiResult<Arc<HashMap<String, String>>> {
    if let Some(map) = real.honeypot.decoys.read().clone() {
        return Ok(map);
    }
    let map: HashMap<String, String> =
        real.store.honeypot_decoys().await?.into_iter().map(|decoy| (decoy.email, decoy.id)).collect();
    let map = Arc::new(map);
    *real.honeypot.decoys.write() = Some(map.clone());
    Ok(map)
}

/// The sandbox, built on first need.
// shortcut: built on the first request that may be a decoy's rather than at startup, so a restored
// backup's decoys come back on first use; build at startup if that first request is ever too slow.
pub(crate) async fn sandbox(real: &AppState) -> ApiResult<&Sandbox> {
    real.honeypot.sandbox.get_or_try_init(|| build(real)).await
}

/// The real settings, with what a decoy may not have: no mail, small files.
fn sandboxed(mut settings: crate::settings::Settings) -> crate::settings::Settings {
    settings.smtp = None;
    settings.max_file_mb = 1;
    settings.storage_per_user_mb = Some(20);
    settings
}

async fn build(real: &AppState) -> ApiResult<Sandbox> {
    let dir = real.config.data.join("honeypot");
    std::fs::create_dir_all(&dir).map_err(ApiError::internal)?;
    let store = Store::open_sqlite(&dir.join("sandbox.db"), &uwulock_store::Options { readers: 2 })
        .map_err(ApiError::internal)?;
    let mut config = (*real.config).clone();
    config.data = dir;
    // Everything that would reach real accounts or devices is its own; switches, branding and
    // the like are shared.
    let mut state = real.clone();
    state.tokens = Arc::new(crate::auth::Tokens::load(&store, &config.public).await.map_err(ApiError::internal)?);
    state.store = store;
    state.config = Arc::new(config);
    state.mailer = uwulock_mail::Mailer::new(None).map_err(ApiError::internal)?;
    state.settings = Arc::new(RwLock::new(sandboxed(real.settings())));
    state.limits =
        Arc::new(crate::Limits { items: 1000, ..crate::Limits::with_login_attempts(real.config.login_attempts) });
    state.challenges = Arc::default();
    state.unanswerable = Arc::default();
    state.uploads = Arc::default();
    state.hub = Arc::default();
    state.realtime = Arc::default();
    state.metrics = Arc::default();
    state.alerts = Arc::default();
    state.settings_changed = Arc::default();
    state.admin_reloaded = Arc::default();
    state.socket_tickets = Arc::default();
    state.realtime_waiting = Arc::default();
    state.oidc = Arc::default();
    state.send_codes = Arc::default();
    state.twofa = Arc::default();
    state.masked = Arc::default();
    state.blocks = Arc::default();
    state.notice_retries = Arc::default();
    state.honeypot = Arc::default();
    for decoy in real.store.honeypot_decoys().await? {
        if state.store.user_by_email(&decoy.email).await?.is_none()
            && let Err(error) = seed(&state, &decoy).await
        {
            tracing::warn!(decoy = decoy.id, ?error, "a decoy could not be built again");
        }
    }
    let router = crate::app(state.clone())
        .route_layer(axum::middleware::from_fn(keep_route))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(BODY_LIMIT));
    Ok(Sandbox { state, router })
}

/// The route's pattern, for the action log.
#[derive(Clone)]
struct Route(String);

async fn keep_route(request: Request, next: Next) -> Response {
    let route = request.extensions().get::<MatchedPath>().map(|path| path.as_str().to_string());
    let mut response = next.run(request).await;
    if let Some(route) = route {
        response.extensions_mut().insert(Route(route));
    }
    response
}

// ── Seeds ─────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Seed {
    email: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(flatten)]
    kdf: KdfData,
    master_password_hash: String,
    key: String,
    #[serde(default)]
    keys: Option<SeedKeys>,
    #[serde(default)]
    folders: Vec<SeedFolder>,
    #[serde(default)]
    ciphers: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeedKeys {
    public_key: String,
    encrypted_private_key: String,
}

#[derive(Deserialize)]
struct SeedFolder {
    id: String,
    name: String,
}

fn parse_seed(text: &str) -> ApiResult<Seed> {
    serde_json::from_str(text).map_err(|_| invalid("A value of the decoy has the wrong form."))
}

/// The decoy's account in the sandbox, built from its seed.
async fn seed(sandbox: &AppState, decoy: &Decoy) -> ApiResult<()> {
    let seed = parse_seed(&decoy.seed)?;
    let (private_key, public_key) = match seed.keys {
        Some(keys) => (Some(keys.encrypted_private_key), Some(keys.public_key)),
        None => (None, None),
    };
    let new = NewUser {
        email: decoy.email.clone(),
        name: seed.name.filter(|name| !name.trim().is_empty()),
        password_hash: crate::auth::hash_password(sandbox.config.hash_cost, &seed.master_password_hash).await?,
        password_hint: None,
        user_key: seed.key,
        private_key,
        public_key,
        kdf: seed.kdf.check()?,
        language: "en".into(),
        admin: false,
    };
    let user = sandbox.store.create_user(new).await?;
    // Items find their folder by the folder's place in the list, as in an import.
    let relationships: Vec<Value> = seed
        .ciphers
        .iter()
        .enumerate()
        .filter_map(|(index, cipher)| {
            let folder = cipher["folderId"].as_str()?;
            let place = seed.folders.iter().position(|known| known.id == folder)?;
            Some(json!({ "key": index, "value": place }))
        })
        .collect();
    let folders: Vec<Value> = seed.folders.iter().map(|folder| json!({ "name": folder.name })).collect();
    let import = json!({ "ciphers": seed.ciphers, "folders": folders, "folderRelationships": relationships });
    let result = match serde_json::from_value(import) {
        Ok(import) => crate::ciphers::import_into(sandbox, &user.id, import).await.map(|_| ()),
        Err(_) => Err(invalid("An item of the decoy has the wrong form.")),
    };
    if result.is_err() {
        sandbox.store.delete_user(&user.id).await?;
    }
    result
}

/// After a security change: the credentials from the seed again, or the whole account when it
/// was deleted. Key rotation is not undone.
async fn restore(real: &AppState, sandbox: &AppState, decoy_id: &str, user_id: &str) -> ApiResult<()> {
    let Some(decoy) = real.store.honeypot_decoy(decoy_id).await? else { return Ok(()) };
    if sandbox.store.user(user_id).await?.is_none() {
        return seed(sandbox, &decoy).await;
    }
    let seed = parse_seed(&decoy.seed)?;
    let hash = crate::auth::hash_password(sandbox.config.hash_cost, &seed.master_password_hash).await?;
    let kdf = seed.kdf.check()?;
    let (private_key, public_key) = match seed.keys {
        Some(keys) => (Some(keys.encrypted_private_key), Some(keys.public_key)),
        None => (None, None),
    };
    let (email, key) = (decoy.email.clone(), seed.key);
    sandbox
        .store
        .update_user(user_id, move |user| {
            user.email = email;
            user.password_hash = hash;
            user.password_hint = None;
            user.kdf = kdf;
            user.user_key = key;
            user.private_key = private_key;
            user.public_key = public_key;
        })
        .await?;
    sandbox.store.remove_two_factor(user_id, None).await?;
    Ok(())
}

/// What changes the credentials, two-step login, or deletes the account.
fn is_security(method: &Method, path: &str) -> bool {
    if method == Method::GET {
        return false;
    }
    (method == Method::DELETE && path == "/api/accounts")
        || path.starts_with("/api/two-factor/")
        || matches!(
            path,
            "/api/accounts/password" | "/api/accounts/kdf" | "/api/accounts/email" | "/api/accounts/delete"
        )
}

// ── Dispatch ──────────────────────────────────────────────

/// Who a request is, when it may be a decoy's.
enum Who {
    Email(String),
    User(String),
}

const PRELOGIN: [&str; 3] =
    ["/identity/accounts/prelogin", "/identity/accounts/prelogin/password", "/api/accounts/prelogin"];

/// In front of everything: a decoy's request goes to the sandbox, the rest on as before. Blocks
/// are not looked at here, so a blocked address still reaches the decoys.
pub(crate) async fn dispatch(State(real): State<AppState>, request: Request, next: Next) -> Response {
    if !real.feature(Feature::Honeypot) {
        return next.run(request).await;
    }
    let decoys = match decoy_map(&real).await {
        Ok(map) if !map.is_empty() => map,
        _ => return next.run(request).await,
    };
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().to_string();
    let token_endpoint = parts.method == Method::POST && path == "/identity/connect/token";
    let prelogin = parts.method == Method::POST && PRELOGIN.contains(&path.as_str());
    // The body is read only where it says who logs in.
    let (body, bytes) = if token_endpoint || prelogin {
        match axum::body::to_bytes(body, BODY_LIMIT).await {
            Ok(bytes) => (Body::from(bytes.clone()), bytes),
            Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        }
    } else {
        (body, Default::default())
    };
    let query_token = parts.uri.query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == "access_token").map(|(_, value)| value)
    });
    let bearer = Some(crate::auth::bearer(&parts)).filter(|token| !token.is_empty()).map(str::to_string);
    let mut login: Option<(String, TokenForm)> = None;
    let who = if let Some(token) = bearer.or(query_token.map(|token| token.into_owned())) {
        match sandbox(&real).await {
            Ok(sandbox) => sandbox.state.tokens.verify(&token).map(|claims| Who::User(claims.sub)),
            Err(_) => None,
        }
    } else if token_endpoint {
        let form = TokenForm::new(url::form_urlencoded::parse(&bytes).into_owned().collect());
        match form.get("granttype") {
            Some("password") => {
                form.get("username").map(normalize_email).filter(|email| decoys.contains_key(email)).map(|email| {
                    login = Some((email.clone(), form));
                    Who::Email(email)
                })
            }
            Some("refresh_token") => match (form.get("refreshtoken"), sandbox(&real).await) {
                (Some(refresh), Ok(sandbox)) => {
                    sandbox.state.store.refresh_owner(sha256(refresh.as_bytes())).await.ok().flatten().map(Who::User)
                }
                _ => None,
            },
            Some("client_credentials") => {
                match (form.get("clientid").and_then(|id| id.strip_prefix("user.")), sandbox(&real).await) {
                    (Some(id), Ok(sandbox)) => {
                        sandbox.state.store.user(id).await.ok().flatten().map(|user| Who::User(user.id))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    } else if prelogin {
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| value["email"].as_str().map(normalize_email))
            .filter(|email| decoys.contains_key(email))
            .map(Who::Email)
    } else {
        None
    };
    let request = Request::from_parts(parts, body);
    let Some(who) = who else { return next.run(request).await };
    let sandbox = match sandbox(&real).await {
        Ok(sandbox) => sandbox,
        Err(error) => return error.into_response(),
    };
    serve(&real, sandbox, &decoys, who, login, request).await
}

async fn serve(
    real: &AppState,
    sandbox: &Sandbox,
    decoys: &HashMap<String, String>,
    who: Who,
    login: Option<(String, TokenForm)>,
    request: Request,
) -> Response {
    let ip = {
        let (parts, body) = request.into_parts();
        let ip = crate::auth::client_ip(&parts, &real.config);
        (ip, Request::from_parts(parts, body))
    };
    let (ip, request) = ip;
    let store = &sandbox.state.store;
    let (user_id, email) = match who {
        Who::Email(email) => (None, email),
        Who::User(id) => match store.user(&id).await {
            Ok(Some(user)) => (Some(id), user.email),
            Ok(None) => (Some(id), String::new()),
            Err(error) => return ApiError::from(error).into_response(),
        },
    };
    let decoy = decoys.get(&email).cloned();
    let key = decoy.clone().unwrap_or_else(|| email.clone());
    let honeypot = &real.honeypot;
    if !honeypot.per_ip.check(ip) || !honeypot.per_decoy.take(format!("{key}|{ip}")) {
        return ApiError::too_many("Too many requests. Wait a minute and try again.").into_response();
    }
    let mut request = request;
    // The real router matched the request already (its path and parameters are in there); the
    // sandbox's router matches it again, with only the connection kept.
    let connection = request.extensions().get::<ConnectInfo<SocketAddr>>().cloned();
    *request.extensions_mut() = Default::default();
    if let Some(connection) = connection {
        request.extensions_mut().insert(connection);
    }
    let (method, path) = (request.method().clone(), request.uri().path().to_string());
    if let (Some(id), &Method::POST) = (&user_id, &method) {
        let full = if path == "/api/folders" {
            store.folders(id).await.map(|folders| folders.len() >= 100)
        } else if path.starts_with("/api/sends") {
            store.sends(id).await.map(|sends| sends.len() >= 50)
        } else {
            Ok(false)
        };
        if full.unwrap_or(true) {
            return ApiError::bad("This vault holds as many of these as it may.").into_response();
        }
    }
    // Admin changes to the settings reach the sandbox too.
    *sandbox.state.settings.write() = sandboxed(real.settings());
    let user_agent = request
        .headers()
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .map(|agent| agent.chars().take(256).collect());
    let client = login.as_ref().map(|(_, form)| {
        (LoginClient::new(request.headers(), form), form.get("devicetype").and_then(|kind| kind.parse().ok()))
    });
    let response = match tower::ServiceExt::oneshot(sandbox.router.clone(), request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let status = response.status();
    if let (Some(id), Some(decoy)) = (&user_id, &decoy)
        && status.is_success()
        && is_security(&method, &path)
        && let Err(error) = restore(real, &sandbox.state, decoy, id).await
    {
        tracing::warn!(decoy, ?error, "a decoy could not be put back");
    }
    let route = response.extensions().get::<Route>().map_or_else(|| "fallback".to_string(), |route| route.0.clone());
    if let Some(decoy) = decoy {
        let real = real.clone();
        tokio::spawn(async move {
            let action = Action {
                decoy: decoy.clone(),
                ip: Some(ip.to_string()),
                method: method.to_string(),
                route,
                status: i64::from(status.as_u16()),
                user_agent,
                ..Action::default()
            };
            if let Err(error) = real.store.add_honeypot_action(action).await {
                tracing::warn!(%error, "a decoy's action could not be written");
            }
            if let (Some((username, _)), Some((client, device_type))) = (login, client) {
                let mut found = hit("decoy", "login", &decoy, client, Some(username.clone()));
                found.target_email = Some(username);
                found.device_type = device_type;
                record_hit(&real, found, ip, None, false).await;
            }
        });
    }
    response
}

// ── Admin ─────────────────────────────────────────────────

fn decoy_json(decoy: &Decoy) -> Value {
    json!({
        "object": "decoy",
        "id": decoy.id,
        "email": decoy.email,
        "note": decoy.note,
        "created": decoy.created,
        "reset": decoy.reset,
        "hits": decoy.hits,
        "lastHit": decoy.last_hit,
        "actions": decoy.actions,
    })
}

pub(super) async fn decoys(State(state): State<AppState>, _admin: Admin) -> ApiResult<Json<Value>> {
    let data: Vec<Value> = state.store.honeypot_decoys().await?.iter().map(decoy_json).collect();
    Ok(Json(json!({ "object": "list", "data": data, "continuationToken": null })))
}

pub(super) async fn create_decoy(
    State(state): State<AppState>,
    admin: Admin,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let text = body.to_string();
    let seed = parse_seed(&text)?;
    seed.kdf.check().map_err(|_| invalid("The decoy's KDF is not one a client could use."))?;
    if seed.ciphers.len() > 500 || seed.folders.len() > 50 {
        return Err(invalid("A decoy has at most 500 items and 50 folders."));
    }
    let email = free_address(&state, &seed.email).await?;
    let note = note_of(&body["note"])?;
    let id = uuid::Uuid::new_v4().to_string();
    if !state.store.add_honeypot_decoy(&id, &email, &note, &text).await? {
        return Err(exists());
    }
    let built = async {
        let decoy = state.store.honeypot_decoy(&id).await?.ok_or_else(|| ApiError::internal("the decoy is gone"))?;
        seed_fresh(&state, &decoy).await?;
        Ok::<_, ApiError>(decoy)
    }
    .await;
    state.honeypot.forget_decoys();
    let decoy = match built {
        Ok(decoy) => decoy,
        Err(error) => {
            state.store.delete_honeypot_decoy(&id).await?;
            return Err(if error.status == StatusCode::BAD_REQUEST { error.code("invalid") } else { error });
        }
    };
    crate::admin::record(&state, &admin, format!("honeypot decoy {email} added")).await;
    Ok(Json(decoy_json(&decoy)))
}

/// The decoy's sandbox account, built anew: an old one with its address goes first.
async fn seed_fresh(real: &AppState, decoy: &Decoy) -> ApiResult<()> {
    let sandbox = &sandbox(real).await?.state;
    if let Some(old) = sandbox.store.user_by_email(&decoy.email).await? {
        sandbox.store.delete_user(&old.id).await?;
    }
    seed(sandbox, decoy).await
}

pub(super) async fn delete_decoy(State(state): State<AppState>, admin: Admin, Path(id): Path<String>) -> ApiResult<()> {
    let Some(decoy) = state.store.delete_honeypot_decoy(&id).await? else {
        return Err(ApiError::not_found("There is no such decoy."));
    };
    state.honeypot.forget_decoys();
    let sandbox = &sandbox(&state).await?.state;
    if let Some(user) = sandbox.store.user_by_email(&decoy.email).await? {
        sandbox.store.delete_user(&user.id).await?;
    }
    crate::admin::record(&state, &admin, format!("honeypot decoy {} deleted", decoy.email)).await;
    Ok(())
}

pub(super) async fn reset_decoy(
    State(state): State<AppState>,
    admin: Admin,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let Some(decoy) = state.store.honeypot_decoy(&id).await? else {
        return Err(ApiError::not_found("There is no such decoy."));
    };
    seed_fresh(&state, &decoy).await?;
    state.store.mark_honeypot_reset(&id).await?;
    crate::admin::record(&state, &admin, format!("honeypot decoy {} reset", decoy.email)).await;
    let decoy = state.store.honeypot_decoy(&id).await?.ok_or_else(|| ApiError::not_found("There is no such decoy."))?;
    Ok(Json(decoy_json(&decoy)))
}
