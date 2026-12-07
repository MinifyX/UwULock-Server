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

/// What a decoy's files may take in all, whatever the real limit shown is (L2).
const SANDBOX_STORAGE: i64 = 20 * 1024 * 1024;

/// What a decoy's vault may hold of these.
const MOST_FOLDERS: usize = 100;
const MOST_SENDS: usize = 50;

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

/// The real settings, with what a decoy may not have: no mail server and no masked-address
/// servers (L7). The file limits stay the real ones, as shown; [`SANDBOX_STORAGE`] holds them in.
fn sandboxed(mut settings: crate::settings::Settings) -> crate::settings::Settings {
    settings.smtp = None;
    settings.masked.servers.clear();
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
    // Mail answers as the real mailer would, and nothing is sent (L2).
    state.mailer = uwulock_mail::Mailer::pretending(&real.mailer);
    state.settings = Arc::new(RwLock::new(sandboxed(real.settings())));
    // The real limits, but small ones for what goes out to other servers in the server's name (L7).
    state.limits = Arc::new(crate::Limits {
        items: 1000,
        hibp: crate::limits::Limiter::new(200, std::time::Duration::from_secs(1)),
        icons: crate::limits::Limiter::new(20, std::time::Duration::from_secs(3)),
        ..crate::Limits::with_login_attempts(real.config.login_attempts)
    });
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

/// What changes the credentials, keys, two-step login or passkeys, or deletes the account: the
/// decoy is built anew from its seed afterwards (M3).
pub(super) fn is_security(method: &Method, path: &str) -> bool {
    if method == Method::GET || method == Method::HEAD {
        return false;
    }
    if let Some(rest) = path.strip_prefix("/api/two-factor/") {
        return !rest.starts_with("get-") && !rest.starts_with("send-email");
    }
    if path == "/api/webauthn" || path.starts_with("/api/webauthn/") {
        return !path.ends_with("-options");
    }
    (method == Method::DELETE && path == "/api/accounts")
        || matches!(
            path,
            "/api/accounts/password"
                | "/api/accounts/kdf"
                | "/api/accounts/email"
                | "/api/accounts/delete"
                | "/api/accounts/keys"
                | "/api/accounts/security-stamp"
                | "/api/accounts/rotate-api-key"
                | "/api/accounts/set-password"
                | "/api/accounts/key-management/rotate-user-account-keys"
                | "/uwu/v1/accounts/rotate-keys"
        )
        || under(path, "/uwu/v1/keys")
}

/// `path` is `base` or below it.
fn under(path: &str, base: &str) -> bool {
    path.strip_prefix(base).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// What a decoy's session may change (M5): its vault, folders, Sends, profile, credentials,
/// two-step login, passkeys and devices. Reading is open everywhere: it only reads the sandbox.
/// The rest — registration, organisations, invitations, emergency access, the suite, file
/// requests, masked addresses, travel mode, canaries — is answered as switched off.
pub(super) fn allowed(method: &Method, path: &str) -> bool {
    if method == Method::GET || method == Method::HEAD {
        return true;
    }
    path == "/identity/connect/token"
        || (method == Method::DELETE && path == "/api/accounts")
        || matches!(
            path,
            "/api/accounts/profile"
                | "/api/accounts/avatar"
                | "/api/accounts/password"
                | "/api/accounts/kdf"
                | "/api/accounts/email"
                | "/api/accounts/email-token"
                | "/api/accounts/delete"
                | "/api/accounts/verify-password"
                | "/api/accounts/verify-email"
                | "/api/accounts/keys"
                | "/api/accounts/security-stamp"
                | "/api/accounts/rotate-api-key"
                | "/api/accounts/api-key"
                | "/api/accounts/key-management/rotate-user-account-keys"
                // Bitwarden's clients (CLI 2026.9) post the user key's id right after logging in.
                | "/api/accounts/key-management/user-key-id"
                | "/uwu/v1/accounts/rotate-keys"
        )
        || [
            "/api/ciphers",
            "/api/folders",
            "/api/sends",
            "/api/two-factor",
            "/api/webauthn",
            "/api/devices",
            "/notifications",
            "/uwu/v1/realtime",
            "/uwu/v1/account",
            "/uwu/v1/keys",
            "/uwu/v1/devices",
            "/uwu/v1/security/notices",
            "/uwu/v1/reminders",
            "/uwu/v1/ciphers",
            "/uwu/v1/reports",
            "/uwu/v1/sends",
        ]
        .iter()
        .any(|base| under(path, base))
}

/// Uploads and their announcements, which take storage.
fn is_upload(method: &Method, path: &str) -> bool {
    if method != Method::POST {
        return false;
    }
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    matches!(
        parts.as_slice(),
        ["api", "ciphers", _, "attachment" | "attachment-admin", ..]
            | ["api", "sends", "file", ..]
            | ["api", "sends", _, "file", _]
    )
}

// ── Dispatch ──────────────────────────────────────────────

/// Who a request is, when it may be a decoy's.
enum Who {
    /// Logging in, or asking how to.
    Email(String),
    /// A decoy's session.
    User(String),
    /// Anybody opening what a decoy shared: a Send or a file link (L3). The owner, when known.
    Public(Option<String>),
}

const PRELOGIN: [&str; 3] =
    ["/identity/accounts/prelogin", "/identity/accounts/prelogin/password", "/api/accounts/prelogin"];

/// In front of everything: a decoy's request goes to the sandbox, the rest on as before. A decoy's
/// login meets the real blocks and throttles in [`serve`] (M2), and is still counted as a hit.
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
            Ok(sandbox) => match sandbox.state.tokens.verify(&token) {
                Some(claims) => Some(Who::User(claims.sub)),
                // A Send's own token, from the `send_access` grant.
                None => match sandbox.state.tokens.check_send_token(&token) {
                    Some(id) => send_owner(&sandbox.state, &id).await.map(|owner| Who::Public(Some(owner))),
                    None => None,
                },
            },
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
            Some("send_access") => match (form.get("sendid"), sandbox(&real).await) {
                (Some(access_id), Ok(sandbox)) => crate::sends::by_access_id(&sandbox.state, access_id)
                    .await
                    .ok()
                    .map(|send| Who::Public(Some(send.user_id))),
                _ => None,
            },
            _ => None,
        }
    } else if prelogin {
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| value["email"].as_str().map(normalize_email))
            .filter(|email| decoys.contains_key(email))
            .map(Who::Email)
    } else {
        match sandbox(&real).await {
            Ok(sandbox) => shared(&sandbox.state, &parts.method, &path, parts.uri.query()).await,
            Err(_) => None,
        }
    };
    let request = Request::from_parts(parts, body);
    let Some(who) = who else { return next.run(request).await };
    let sandbox = match sandbox(&real).await {
        Ok(sandbox) => sandbox,
        Err(error) => return error.into_response(),
    };
    serve(&real, sandbox, &decoys, who, login, request).await
}

/// The realtime channel's token comes in its first message, after the request was routed (L3): a
/// decoy's session is served from the sandbox's state.
pub(crate) fn realtime_state(real: &AppState, token: &str) -> Option<AppState> {
    if !real.feature(Feature::Honeypot) || real.tokens.verify(token).is_some() {
        return None;
    }
    let sandbox = real.honeypot.sandbox.get()?;
    sandbox.state.tokens.verify(token)?;
    Some(sandbox.state.clone())
}

async fn send_owner(sandbox: &AppState, id: &str) -> Option<String> {
    sandbox.store.send_by_id(id).await.ok().flatten().map(|send| send.user_id)
}

/// Links a decoy handed out that need no session: a Send's page and files, an attachment's
/// download link. Only what the sandbox knows goes there.
async fn shared(sandbox: &AppState, method: &Method, path: &str, query: Option<&str>) -> Option<Who> {
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let owner = match (method.as_str(), parts.as_slice()) {
        ("GET", ["attachments", id, attachment]) => {
            let token = url::form_urlencoded::parse(query?.as_bytes()).find(|(key, _)| key == "token")?.1;
            sandbox.tokens.file_token_viewer(&token, &format!("attachment:{id}/{attachment}"))?;
            None
        }
        ("GET", ["api", "sends", id, _]) | ("POST", ["api", "sends", id, "access", "file", _]) => {
            Some(send_owner(sandbox, id).await?)
        }
        ("POST", ["api", "sends", "access", access_id]) => {
            Some(crate::sends::by_access_id(sandbox, access_id).await.ok()?.user_id)
        }
        _ => return None,
    };
    Some(Who::Public(owner))
}

/// The answer a real login from this address gets before its password is looked at: blocked or
/// throttled (M2). A decoy's login is refused the same way, and still counted as a hit.
async fn refused_login(real: &AppState, ip: std::net::IpAddr, path: &str, password_grant: bool) -> Option<Response> {
    if let Some(refused) = crate::blocklist::refused(real, ip, path).await {
        return Some(refused);
    }
    if password_grant {
        if !real.limits.login.check(ip) || !real.limits.login_wide.check_wide(ip) {
            return Some(ApiError::too_many("Too many login requests. Wait a minute and try again.").into_response());
        }
    } else if !real.limits.anonymous.check(ip) {
        return Some(ApiError::too_many("Too many requests. Wait a minute and try again.").into_response());
    }
    None
}

/// What may not go in, though the handler would take it: more folders or Sends than a decoy may
/// hold, or files beyond [`SANDBOX_STORAGE`]. Reads the body where it must; gives it back.
#[allow(clippy::result_large_err)] // one Response per request; boxing buys nothing
async fn over_limits(sandbox: &AppState, user_id: &str, request: Request) -> Result<Request, Response> {
    let (method, path) = (request.method().clone(), request.uri().path().to_string());
    let store = &sandbox.store;
    let full = |what: Result<bool, uwulock_store::StoreError>| what.unwrap_or(true);
    let too_many = || ApiError::bad("This vault holds as many of these as it may.").into_response();
    if method == Method::POST
        && path == "/api/folders"
        && full(store.folders(user_id).await.map(|f| f.len() >= MOST_FOLDERS))
    {
        return Err(too_many());
    }
    if method == Method::POST
        && matches!(path.as_str(), "/api/sends" | "/api/sends/file" | "/api/sends/file/v2")
        && full(store.sends(user_id).await.map(|sends| sends.len() >= MOST_SENDS))
    {
        return Err(too_many());
    }
    let import = method == Method::POST && path == "/api/ciphers/import";
    let upload = is_upload(&method, &path);
    if !import && !upload {
        return Ok(request);
    }
    let length = request
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or(0);
    // Announcements say the file's size in JSON; the uploads themselves are measured by length.
    let announce = import || path.ends_with("/v2") || path == "/api/sends/file";
    let (parts, body) = request.into_parts();
    let (body, value) = if announce && length <= BODY_LIMIT as i64 {
        match axum::body::to_bytes(body, BODY_LIMIT).await {
            Ok(bytes) => (Body::from(bytes.clone()), serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null)),
            Err(_) => return Err(StatusCode::PAYLOAD_TOO_LARGE.into_response()),
        }
    } else {
        (body, Value::Null)
    };
    if import {
        let adding = value["folders"].as_array().map_or(0, Vec::len);
        if full(store.folders(user_id).await.map(|f| f.len() + adding > MOST_FOLDERS)) {
            return Err(too_many());
        }
    } else {
        let announced = ["fileSize", "fileLength"].iter().find_map(|key| value[*key].as_i64()).unwrap_or(0);
        let size = announced.max(length);
        let used = store.storage_used(user_id).await.unwrap_or(SANDBOX_STORAGE);
        if size > BODY_LIMIT as i64 || used.saturating_add(size) > SANDBOX_STORAGE {
            // The real answer, with the limit the decoy is shown.
            let limit = sandbox.settings().storage_limit().unwrap_or(SANDBOX_STORAGE);
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!(
                    "Your storage on this server is full ({} of {}).",
                    crate::files::size_name(used.max(limit - size.min(limit))),
                    crate::files::size_name(limit)
                ),
            )
            .code("quota")
            .into_response());
        }
    }
    Ok(Request::from_parts(parts, body))
}

async fn serve(
    real: &AppState,
    sandbox: &Sandbox,
    decoys: &HashMap<String, String>,
    who: Who,
    login: Option<(String, TokenForm)>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let ip = crate::auth::client_ip(&parts, &real.config);
    let mut request = Request::from_parts(parts, body);
    let store = &sandbox.state.store;
    let owner_email = |id: String| async move {
        match store.user(&id).await {
            Ok(Some(user)) => Ok(user.email),
            Ok(None) => Ok(String::new()),
            Err(error) => Err(ApiError::from(error).into_response()),
        }
    };
    let (user_id, email, logging_in) = match who {
        Who::Email(email) => (None, email, true),
        Who::User(id) => match owner_email(id.clone()).await {
            Ok(email) => (Some(id), email, false),
            Err(response) => return response,
        },
        Who::Public(owner) => match owner {
            Some(id) => match owner_email(id).await {
                Ok(email) => (None, email, false),
                Err(response) => return response,
            },
            None => (None, String::new(), false),
        },
    };
    let decoy = decoys.get(&email).cloned();
    let key = decoy.clone().unwrap_or_else(|| email.clone());
    let honeypot = &real.honeypot;
    if !honeypot.per_ip.check(ip) || !honeypot.per_decoy.take(format!("{key}|{ip}")) {
        return ApiError::too_many("Too many requests. Wait a minute and try again.").into_response();
    }
    // The real router matched the request already (its path and parameters are in there); the
    // sandbox's router matches it again, with only the connection kept.
    let connection = request.extensions().get::<ConnectInfo<SocketAddr>>().cloned();
    *request.extensions_mut() = Default::default();
    if let Some(connection) = connection {
        request.extensions_mut().insert(connection);
    }
    let (method, path) = (request.method().clone(), request.uri().path().to_string());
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
    let refused = if logging_in {
        refused_login(real, ip, &path, login.is_some()).await
    } else if let Some(id) = &user_id {
        if allowed(&method, &path) {
            match over_limits(&sandbox.state, id, request).await {
                Ok(checked) => {
                    request = checked;
                    None
                }
                Err(response) => return response,
            }
        } else {
            Some(ApiError::not_found("This is switched off on this server.").code("feature_off").into_response())
        }
    } else {
        None
    };
    let (response, route) = match refused {
        Some(response) => (response, path.clone()),
        None => {
            let response = match tower::ServiceExt::oneshot(sandbox.router.clone(), request).await {
                Ok(response) => response,
                Err(never) => match never {},
            };
            let route =
                response.extensions().get::<Route>().map_or_else(|| "fallback".to_string(), |route| route.0.clone());
            (response, route)
        }
    };
    let status = response.status();
    if let (Some(id), Some(decoy)) = (&user_id, &decoy)
        && status.is_success()
        && is_security(&method, &path)
        && let Err(error) = rebuild(real, &sandbox.state, decoy, id).await
    {
        tracing::warn!(decoy, ?error, "a decoy could not be built again");
    }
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

/// After a security change: the decoy as its seed has it, nothing of the change kept (M3). The
/// account the session belongs to goes first, whatever address it has now.
async fn rebuild(real: &AppState, sandbox: &AppState, decoy_id: &str, user_id: &str) -> ApiResult<()> {
    let Some(decoy) = real.store.honeypot_decoy(decoy_id).await? else { return Ok(()) };
    if sandbox.store.user(user_id).await?.is_some() {
        sandbox.store.delete_user(user_id).await?;
    }
    seed_fresh(real, &decoy).await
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
