//! `/api/sync` and `/api/ciphers`: the whole vault at once, and items one by one or many at a
//! time — new, changed, into the trash and out, archived, moved, imported, gone.
//!
//! A save that carries the revision the client last saw is refused when the server has a newer
//! one, so an older copy never overwrites a newer one written elsewhere.

use crate::accounts::check_password;
use crate::auth::{Session, client_version};
use crate::errors::{ApiError, ApiResult};
use crate::json::View;
use crate::{AppState, json as out, notify};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use std::collections::HashMap;
use uwulock_notify::Kind;
use uwulock_store::{Attachment, AttachmentKey, Bulk, Cipher, Folder, OrgCipher, clock};

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/sync", get(sync))
        .route("/api/ciphers", get(list).post(create).delete(bulk_delete))
        .route("/api/ciphers/create", post(create_wrapped))
        .route("/api/ciphers/admin", post(create_wrapped).delete(bulk_delete))
        .route("/api/ciphers/delete", post(bulk_delete).put(bulk_trash))
        .route("/api/ciphers/delete-admin", post(bulk_delete).put(bulk_trash))
        .route("/api/ciphers/restore", put(bulk_restore))
        .route("/api/ciphers/restore-admin", put(bulk_restore))
        .route("/api/ciphers/archive", put(bulk_archive))
        .route("/api/ciphers/unarchive", put(bulk_unarchive))
        .route("/api/ciphers/move", post(move_ciphers).put(move_ciphers))
        .route("/api/ciphers/purge", post(purge))
        .route("/api/ciphers/{id}", get(one).put(update).post(update).delete(hard_delete))
        .route("/api/ciphers/{id}/details", get(one))
        .route("/api/ciphers/{id}/admin", get(one).put(update).post(update).delete(hard_delete))
        .route("/api/ciphers/{id}/partial", put(partial).post(partial))
        .route("/api/ciphers/{id}/delete", put(trash).post(hard_delete))
        .route("/api/ciphers/{id}/delete-admin", put(trash).post(hard_delete))
        .route("/api/ciphers/{id}/restore", put(restore))
        .route("/api/ciphers/{id}/restore-admin", put(restore))
        .route("/api/ciphers/{id}/archive", put(archive))
        .route("/api/ciphers/{id}/unarchive", put(unarchive))
}

/// What brings a whole vault along, and may be large.
pub(crate) fn vault_routes() -> Router<AppState> {
    Router::new().route("/api/ciphers/import", post(import))
}

pub(crate) fn json_text(body: String) -> Response {
    ([(header::CONTENT_TYPE, "application/json; charset=utf-8")], body).into_response()
}

fn empty_as_none<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.filter(|text| !text.trim().is_empty()))
}

/// An item as the clients send it, for a new one, a change, an import or a key rotation.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CipherData {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default, deserialize_with = "empty_as_none")]
    folder_id: Option<String>,
    #[serde(default, alias = "organizationID", deserialize_with = "empty_as_none")]
    organization_id: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    encrypted_for: Option<String>,
    #[serde(rename = "type")]
    kind: i64,
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    fields: Option<Value>,
    #[serde(default)]
    login: Option<Value>,
    #[serde(default)]
    secure_note: Option<Value>,
    #[serde(default)]
    card: Option<Value>,
    #[serde(default)]
    identity: Option<Value>,
    #[serde(default)]
    ssh_key: Option<Value>,
    #[serde(default)]
    bank_account: Option<Value>,
    #[serde(default)]
    drivers_license: Option<Value>,
    #[serde(default)]
    passport: Option<Value>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    reprompt: Option<Value>,
    #[serde(default)]
    password_history: Option<Value>,
    #[serde(default)]
    last_known_revision_date: Option<String>,
    #[serde(default)]
    archived_date: Option<String>,
    /// New names and keys of the item's attachments, by attachment id.
    #[serde(default)]
    attachments2: Option<HashMap<String, AttachmentData>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AttachmentData {
    file_name: String,
    key: String,
}

impl CipherData {
    /// The organisation the client says the item is in.
    pub(crate) fn organization_id(&self) -> Option<String> {
        self.organization_id.clone()
    }

    /// What `attachments2` says, for the store.
    pub(crate) fn attachment_keys(&self) -> Vec<AttachmentKey> {
        self.attachments2
            .iter()
            .flatten()
            .map(|(id, data)| AttachmentKey {
                id: id.clone(),
                file_name: data.file_name.clone(),
                key: data.key.clone(),
            })
            .collect()
    }

    fn type_object(&mut self) -> Option<Value> {
        match self.kind {
            1 => self.login.take(),
            2 => self.secure_note.take(),
            3 => self.card.take(),
            4 => self.identity.take(),
            5 => self.ssh_key.take(),
            6 => self.bank_account.take(),
            7 => self.drivers_license.take(),
            8 => self.passport.take(),
            _ => None,
        }
    }
}

/// `data` over `into`: everything an item is, except its id, owner and times. `org` is the
/// organisation the item is in (or goes to); the data has to say the same.
pub(crate) fn apply(mut data: CipherData, mut into: Cipher, org: Option<&str>) -> ApiResult<Cipher> {
    if data.organization_id.as_deref() != org {
        return Err(ApiError::bad("The item's organization does not match."));
    }
    if out::type_key(data.kind).is_none() {
        return Err(ApiError::bad("Invalid type"));
    }
    if data.notes.as_ref().is_some_and(|notes| notes.len() > out::MAX_NOTE) {
        return Err(ApiError::bad("The field Notes exceeds the maximum encrypted value length of 10000 characters."));
    }
    let object = data.type_object();
    into.data = out::type_data(data.kind, object)?;
    into.kind = data.kind;
    into.name = data.name;
    into.notes = data.notes.filter(|notes| !notes.is_empty());
    into.key = data.key;
    into.fields = out::fields(data.fields);
    into.password_history = out::password_history(data.password_history);
    into.reprompt = match data.reprompt {
        Some(Value::Number(number)) if number.as_i64() == Some(1) => 1,
        Some(Value::String(text)) if text == "1" => 1,
        _ => 0,
    };
    into.folder_id = data.folder_id;
    if let Some(favorite) = data.favorite {
        into.favorite = favorite;
    }
    // Left out means not archived: Bitwarden's clients send what they have.
    into.archived = data.archived_date.as_deref().and_then(clock::parse).map(clock::format);
    Ok(into)
}

/// Checked before an import or a rotation writes anything: every item has to fit.
pub(crate) fn validate_batch(ciphers: &[CipherData]) -> ApiResult<()> {
    let mut errors = serde_json::Map::new();
    for (index, cipher) in ciphers.iter().enumerate() {
        if cipher.notes.as_ref().is_some_and(|notes| notes.len() > out::MAX_NOTE) {
            errors.insert(
                format!("Ciphers[{index}].Notes"),
                json!(["The field Notes exceeds the maximum encrypted value length of 10000 characters."]),
            );
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(ApiError::validation(errors)) }
}

fn new_cipher(user_id: &str) -> Cipher {
    let now = clock::now();
    Cipher {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: user_id.to_string(),
        organization_id: None,
        folder_id: None,
        kind: 1,
        name: String::new(),
        notes: None,
        key: None,
        data: "{}".into(),
        fields: None,
        password_history: None,
        favorite: false,
        reprompt: 0,
        created: now.clone(),
        revision: now,
        deleted: None,
        archived: None,
    }
}

/// The most ids one bulk request may name (R1-11): far more than anybody selects at once.
pub(crate) const MOST_IDS: usize = 5_000;
/// The most items of their own one account may have (R1-11), so that repeated imports or creates
/// cannot grow the database without end. An organisation (a family) may have as many (R5-4):
/// its members share it, and a vault that size is far past what any family keeps.
pub(crate) const MOST_ITEMS: i64 = 100_000;

pub(crate) fn check_ids(ids: &[String]) -> ApiResult<()> {
    if ids.len() > MOST_IDS {
        return Err(ApiError::bad(format!("At most {MOST_IDS} items at once.")).code("too_many_ids"));
    }
    Ok(())
}

/// Refused when `adding` more items would take the account past [`MOST_ITEMS`] (`Limits::items`).
pub(crate) async fn check_item_count(state: &AppState, user_id: &str, adding: usize) -> ApiResult<()> {
    let have = state.store.cipher_count(user_id).await?;
    let most = state.limits.items;
    if have.saturating_add(adding as i64) > most {
        return Err(ApiError::bad(format!("A vault holds at most {most} items of its own.")).code("too_many_items"));
    }
    Ok(())
}

/// Refused when `adding` more items would take the organisation past [`MOST_ITEMS`] (R5-4).
pub(crate) async fn check_org_item_count(state: &AppState, org_id: &str, adding: usize) -> ApiResult<()> {
    let have = state.store.org_cipher_count(org_id).await?;
    let most = state.limits.items;
    if have.saturating_add(adding as i64) > most {
        return Err(ApiError::bad(format!("An organisation holds at most {most} items.")).code("too_many_items"));
    }
    Ok(())
}

async fn save(state: &AppState, cipher: Cipher) -> ApiResult<Cipher> {
    state.store.save_cipher(cipher).await?.ok_or_else(|| ApiError::bad("Invalid folder"))
}

/// An item as the clients read it, with its attachments.
pub(crate) async fn cipher_json(state: &AppState, cipher: &Cipher) -> ApiResult<String> {
    let attachments = state.store.attachments(&cipher.id).await?;
    let rendered = (!attachments.is_empty())
        .then(|| crate::attachments::render(state, &attachments, crate::files::SYNC_LINK_SECONDS, None).to_string());
    Ok(out::cipher(cipher, &View::own(rendered.as_deref())))
}

/// The attachments of all of a user's items, as JSON by item id: one query, for a list.
pub(crate) async fn attachments_by_cipher(state: &AppState, user_id: &str) -> ApiResult<HashMap<String, String>> {
    let mut grouped: HashMap<String, Vec<Attachment>> = HashMap::new();
    for attachment in state.store.attachments_of_user(user_id).await? {
        grouped.entry(attachment.cipher_id.clone()).or_default().push(attachment);
    }
    Ok(grouped
        .into_iter()
        .map(|(id, list)| {
            (id, crate::attachments::render(state, &list, crate::files::SYNC_LINK_SECONDS, None).to_string())
        })
        .collect())
}

/// The user's items and the organisations' they see, as a JSON list, `keep` choosing which.
async fn list_json(state: &AppState, user_id: &str, keep: impl Fn(&str) -> bool) -> ApiResult<Response> {
    let (own, orgs) = tokio::try_join!(state.store.ciphers(user_id), state.store.org_vault(user_id))?;
    let attachments = attachments_by_cipher(state, user_id).await?;
    let org_attachments = crate::organizations::attachments_of(state, &orgs.ciphers).await?;
    let mut body = String::from("{\"object\":\"list\",\"continuationToken\":null,\"data\":[");
    let mut first = true;
    for cipher in own.iter().filter(|cipher| keep(&cipher.id)) {
        if !first {
            body.push(',');
        }
        first = false;
        out::write_cipher(&mut body, cipher, &View::own(attachments.get(&cipher.id).map(String::as_str)));
    }
    for item in orgs.ciphers.iter().filter(|item| keep(&item.cipher.id)) {
        if !first {
            body.push(',');
        }
        first = false;
        let view = View {
            attachments: org_attachments.get(&item.cipher.id).map(String::as_str),
            collection_ids: &item.collection_ids,
            access: item.access,
        };
        out::write_cipher(&mut body, &item.cipher, &view);
    }
    body.push_str("]}");
    Ok(json_text(body))
}

/// An item the user may see: their own, or an organisation's.
pub(crate) enum Found {
    Own(Cipher),
    Org(OrgCipher),
}

pub(crate) async fn find(state: &AppState, session: &Session, id: &str) -> ApiResult<Found> {
    if let Some(cipher) = state.store.cipher(&session.user.id, id).await? {
        return Ok(Found::Own(cipher));
    }
    match state.store.org_cipher(&session.user.id, id).await? {
        Some(item) => Ok(Found::Org(item)),
        None => Err(ApiError::bad("Cipher doesn't exist")),
    }
}

/// 404 `not_found`: the answer under `/uwu/v1` for an item the account does not see — somebody
/// else's, hidden by travel mode, or none at all.
pub(crate) fn not_visible() -> ApiError {
    ApiError::not_found("There is no such item.").code("not_found")
}

/// [`find`], answered the way `/uwu/v1` answers: 404 when the account does not see the item.
pub(crate) async fn visible(state: &AppState, session: &Session, id: &str) -> ApiResult<Found> {
    if let Some(cipher) = state.store.cipher(&session.user.id, id).await? {
        return Ok(Found::Own(cipher));
    }
    state.store.org_cipher(&session.user.id, id).await?.map(Found::Org).ok_or_else(not_visible)
}

pub(crate) async fn found_json(state: &AppState, found: &Found) -> ApiResult<String> {
    match found {
        Found::Own(cipher) => cipher_json(state, cipher).await,
        Found::Org(item) => crate::organizations::org_cipher_json(state, item).await,
    }
}

/// An organisation's item the user may change; refused when they may only look.
fn writable(item: OrgCipher) -> ApiResult<OrgCipher> {
    if item.access.read_only {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "You don't have permission to change this item."));
    }
    Ok(item)
}

// ── The whole vault ───────────────────────────────────────

#[derive(Deserialize)]
struct SyncQuery {
    #[serde(default, rename = "excludeDomains")]
    exclude_domains: Option<String>,
}

/// Everything, as one JSON: profile, folders, items (the trashed ones too), the organisations'
/// collections, policies and items, Sends, domains, and how the user key is unlocked. Built as
/// text, most of it copied from the database as it is.
async fn sync(
    State(state): State<AppState>,
    session: Session,
    headers: HeaderMap,
    Query(query): Query<SyncQuery>,
) -> ApiResult<Response> {
    let exclude_domains = query
        .exclude_domains
        .is_some_and(|value| matches!(value.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"));
    let mut parts = vault_parts(&state, &session.user, &headers, exclude_domains).await?;
    if session.setup_only {
        // Only what unlocking needs, while two-step login has to be set up first (§20).
        for part in
            [&mut parts.folders, &mut parts.collections, &mut parts.policies, &mut parts.sends, &mut parts.ciphers]
        {
            *part = "[]".into();
        }
    }
    let mut body = String::with_capacity(4096 + parts.ciphers.len());
    body.push_str("{\"object\":\"sync\",\"profile\":");
    body.push_str(&parts.profile);
    body.push_str(",\"folders\":");
    body.push_str(&parts.folders);
    body.push_str(",\"collections\":");
    body.push_str(&parts.collections);
    body.push_str(",\"policies\":");
    body.push_str(&parts.policies);
    body.push_str(",\"policiesNew\":");
    body.push_str(&parts.policies);
    body.push_str(",\"sends\":");
    body.push_str(&parts.sends);
    body.push_str(",\"ciphers\":");
    body.push_str(&parts.ciphers);
    body.push_str(",\"domains\":");
    body.push_str(&parts.domains);
    body.push_str(",\"userDecryption\":");
    body.push_str(&parts.user_decryption);
    body.push('}');
    Ok(json_text(body))
}

/// A whole vault as `/api/sync` hands it out, each part as its JSON text: for Bitwarden's sync,
/// and for a full delta sync (docs/uwu-api.md §4.4), which gives the same objects.
pub(crate) struct VaultParts {
    pub profile: String,
    pub folders: String,
    pub collections: String,
    pub policies: String,
    pub sends: String,
    pub ciphers: String,
    pub domains: String,
    pub user_decryption: String,
    /// The ids of every item in it, own and shared.
    pub cipher_ids: Vec<String>,
}

/// Whether the client knows SSH keys; older ones break on them.
pub(crate) fn knows_ssh_keys(headers: &HeaderMap) -> bool {
    client_version(headers).is_some_and(|version| version >= (2024, 12, 0))
}

pub(crate) async fn vault_parts(
    state: &AppState,
    user: &uwulock_store::User,
    headers: &HeaderMap,
    exclude_domains: bool,
) -> ApiResult<VaultParts> {
    let (vault, sends, orgs) =
        tokio::try_join!(state.store.vault(&user.id), state.store.sends(&user.id), state.store.org_vault(&user.id))?;
    let attachments = attachments_by_cipher(state, &user.id).await?;
    let org_attachments = crate::organizations::attachments_of(state, &orgs.ciphers).await?;
    let ssh = knows_ssh_keys(headers);
    let mut ciphers = String::with_capacity((vault.ciphers.len() + orgs.ciphers.len()) * 1200 + 2);
    ciphers.push('[');
    let mut first = true;
    for cipher in vault.ciphers.iter().filter(|cipher| ssh || cipher.kind != 5) {
        if !first {
            ciphers.push(',');
        }
        first = false;
        out::write_cipher(&mut ciphers, cipher, &View::own(attachments.get(&cipher.id).map(String::as_str)));
    }
    for item in orgs.ciphers.iter().filter(|item| ssh || item.cipher.kind != 5) {
        if !first {
            ciphers.push(',');
        }
        first = false;
        let view = View {
            attachments: org_attachments.get(&item.cipher.id).map(String::as_str),
            collection_ids: &item.collection_ids,
            access: item.access,
        };
        out::write_cipher(&mut ciphers, &item.cipher, &view);
    }
    ciphers.push(']');
    let cipher_ids = vault
        .ciphers
        .iter()
        .map(|cipher| cipher.id.clone())
        .chain(orgs.ciphers.iter().map(|item| item.cipher.id.clone()))
        .collect();
    Ok(VaultParts {
        profile: profile_json(state, user, &orgs.memberships).await?.to_string(),
        folders: Value::Array(vault.folders.iter().map(out::folder).collect()).to_string(),
        collections: Value::Array(
            orgs.collections
                .iter()
                .map(|(collection, access)| crate::organizations::collection_json(collection, access))
                .collect(),
        )
        .to_string(),
        policies: Value::Array(orgs.policies.iter().map(crate::organizations::policy_json).collect()).to_string(),
        sends: Value::Array(sends.iter().map(crate::sends::render).collect()).to_string(),
        ciphers,
        domains: if exclude_domains { Value::Null } else { crate::meta::domains(user, false) }.to_string(),
        user_decryption: user_decryption(user).to_string(),
        cipher_ids,
    })
}

/// The profile as the sync shows it, with the account's organisations.
pub(crate) async fn profile_json(
    state: &AppState,
    user: &uwulock_store::User,
    memberships: &[(uwulock_store::organizations::Organization, uwulock_store::organizations::Member)],
) -> ApiResult<Value> {
    let two_factor = state.store.two_factors(&user.id).await?;
    let memberships: Vec<Value> =
        memberships.iter().map(|(org, member)| crate::families::profile_organization(state, org, member)).collect();
    Ok(out::profile(user, two_factor.iter().any(|factor| factor.enabled), memberships))
}

pub(crate) fn user_decryption(user: &uwulock_store::User) -> Value {
    json!({
        "masterPasswordUnlock": {
            "kdf": out::kdf(user),
            "masterKeyEncryptedUserKey": user.user_key,
            "masterKeyWrappedUserKey": user.user_key,
            "salt": user.email,
        },
        "userKeyId": user.user_key_id,
    })
}

async fn list(State(state): State<AppState>, session: Session) -> ApiResult<Response> {
    list_json(&state, &session.user.id, |_| true).await
}

async fn one(State(state): State<AppState>, session: Session, Path(id): Path<String>) -> ApiResult<Response> {
    let found = find(&state, &session, &id).await?;
    Ok(json_text(found_json(&state, &found).await?))
}

// ── New and changed items ─────────────────────────────────

fn check_encrypted_for(session: &Session, data: &CipherData) -> ApiResult<()> {
    match &data.encrypted_for {
        Some(owner) if owner != &session.user.id => {
            Err(ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "Invalid user cipher"))
        }
        _ => Ok(()),
    }
}

async fn create(State(state): State<AppState>, session: Session, Json(data): Json<CipherData>) -> ApiResult<Response> {
    check_encrypted_for(&session, &data)?;
    if data.organization_id.is_some() {
        return Err(ApiError::bad("An item of an organisation needs its collections: use /ciphers/create."));
    }
    check_item_count(&state, &session.user.id, 1).await?;
    let cipher = save(&state, apply(data, new_cipher(&session.user.id), None)?).await?;
    notify::cipher(&state, &session, Kind::CipherCreate, &cipher);
    Ok(json_text(cipher_json(&state, &cipher).await?))
}

#[derive(Deserialize)]
struct Wrapped {
    #[serde(alias = "Cipher")]
    cipher: CipherData,
    #[serde(default, rename = "collectionIds", alias = "CollectionIds")]
    collection_ids: Vec<String>,
}

/// A new item that could belong to an organisation — and a copy of an item, which the clients
/// send this way too.
async fn create_wrapped(
    State(state): State<AppState>,
    session: Session,
    Json(data): Json<Wrapped>,
) -> ApiResult<Response> {
    check_encrypted_for(&session, &data.cipher)?;
    let Some(org) = data.cipher.organization_id() else {
        if !data.collection_ids.is_empty() {
            return Err(ApiError::bad("Collections are for an organisation's items."));
        }
        check_item_count(&state, &session.user.id, 1).await?;
        let cipher = save(&state, apply(data.cipher, new_cipher(&session.user.id), None)?).await?;
        notify::cipher(&state, &session, Kind::CipherCreate, &cipher);
        return Ok(json_text(cipher_json(&state, &cipher).await?));
    };
    crate::organizations::check_collections(&state, &session, &org, &data.collection_ids).await?;
    check_org_item_count(&state, &org, 1).await?;
    let mut cipher = apply(data.cipher, new_cipher(""), Some(&org))?;
    cipher.organization_id = Some(org);
    let (saved, users) =
        state.store.save_org_cipher(&session.user.id, cipher, Some(data.collection_ids.clone()), Vec::new()).await?;
    crate::organizations::notify(&state, &session, Kind::CipherCreate, &saved, &data.collection_ids, &users).await;
    let item = state
        .store
        .org_cipher(&session.user.id, &saved.id)
        .await?
        .ok_or_else(|| ApiError::bad("Cipher doesn't exist"))?;
    Ok(json_text(crate::organizations::org_cipher_json(&state, &item).await?))
}

fn check_revision(data: &CipherData, current: &Cipher) -> ApiResult<()> {
    if let Some(known) = data.last_known_revision_date.as_deref().and_then(clock::parse)
        && let Some(stored) = clock::parse(&current.revision)
        && (stored - known).whole_seconds() > 1
    {
        return Err(ApiError::bad("The client copy of this cipher is out of date. Resync the client and try again."));
    }
    Ok(())
}

async fn update(
    State(state): State<AppState>,
    session: Session,
    Path(id): Path<String>,
    Json(data): Json<CipherData>,
) -> ApiResult<Response> {
    match find(&state, &session, &id).await? {
        Found::Own(current) => {
            check_revision(&data, &current)?;
            let keys = data.attachment_keys();
            let cipher = apply(data, current, None)?;
            let saved =
                state.store.save_cipher_with(cipher, keys).await?.ok_or_else(|| ApiError::bad("Invalid folder"))?;
            notify::cipher(&state, &session, Kind::CipherUpdate, &saved);
            Ok(json_text(cipher_json(&state, &saved).await?))
        }
        Found::Org(item) => {
            let item = writable(item)?;
            check_revision(&data, &item.cipher)?;
            let keys = data.attachment_keys();
            let org = item.cipher.organization_id.clone();
            let cipher = apply(data, item.cipher, org.as_deref())?;
            let (saved, users) = state.store.save_org_cipher(&session.user.id, cipher, None, keys).await?;
            crate::organizations::notify(&state, &session, Kind::CipherUpdate, &saved, &item.collection_ids, &users)
                .await;
            let item = state
                .store
                .org_cipher(&session.user.id, &id)
                .await?
                .ok_or_else(|| ApiError::bad("Cipher doesn't exist"))?;
            Ok(json_text(crate::organizations::org_cipher_json(&state, &item).await?))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Partial {
    #[serde(default, deserialize_with = "empty_as_none")]
    folder_id: Option<String>,
    favorite: bool,
}

/// Only the folder and the favourite star, which are the user's and not encrypted — also for
/// an organisation's item, where they are the user's alone.
async fn partial(
    State(state): State<AppState>,
    session: Session,
    Path(id): Path<String>,
    Json(data): Json<Partial>,
) -> ApiResult<Response> {
    match find(&state, &session, &id).await? {
        Found::Own(mut cipher) => {
            cipher.folder_id = data.folder_id;
            cipher.favorite = data.favorite;
            let saved = save(&state, cipher).await?;
            notify::cipher(&state, &session, Kind::CipherUpdate, &saved);
            Ok(json_text(cipher_json(&state, &saved).await?))
        }
        Found::Org(item) => {
            state.store.set_org_preference(&session.user.id, &id, data.folder_id, data.favorite).await?;
            notify::cipher(&state, &session, Kind::CipherUpdate, &item.cipher);
            let item = state
                .store
                .org_cipher(&session.user.id, &id)
                .await?
                .ok_or_else(|| ApiError::bad("Cipher doesn't exist"))?;
            Ok(json_text(crate::organizations::org_cipher_json(&state, &item).await?))
        }
    }
}

#[derive(Deserialize)]
struct Relationship {
    key: usize,
    value: usize,
}

#[derive(Deserialize)]
struct ImportFolder {
    name: String,
    #[serde(default, deserialize_with = "empty_as_none")]
    id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Import {
    ciphers: Vec<CipherData>,
    folders: Vec<ImportFolder>,
    folder_relationships: Vec<Relationship>,
}

/// A whole export at once: new folders, and items in them. All of it, or — if one item does not
/// fit — none.
async fn import(State(state): State<AppState>, session: Session, Json(data): Json<Import>) -> ApiResult<StatusCode> {
    let user = &session.user;
    let count = import_into(&state, &user.id, data).await?;
    notify::user(&state, &user.id, Some(&session), Kind::Vault);
    tracing::info!(user = %user.id, items = count, "vault imported");
    Ok(StatusCode::OK)
}

/// The import itself, also how a honeypot decoy gets its vault. How many items it brought.
pub(crate) async fn import_into(state: &AppState, user_id: &str, data: Import) -> ApiResult<usize> {
    validate_batch(&data.ciphers)?;
    check_item_count(state, user_id, data.ciphers.len()).await?;
    let existing: Vec<String> = state.store.folders(user_id).await?.into_iter().map(|folder| folder.id).collect();
    let now = clock::now();
    let mut new_folders = Vec::new();
    let folder_ids: Vec<String> = data
        .folders
        .into_iter()
        .map(|folder| match folder.id.filter(|id| existing.contains(id)) {
            Some(id) => id,
            None => {
                let id = uuid::Uuid::new_v4().to_string();
                new_folders.push(Folder {
                    id: id.clone(),
                    user_id: user_id.to_string(),
                    name: folder.name,
                    created: now.clone(),
                    revision: now.clone(),
                });
                id
            }
        })
        .collect();
    let in_folder: HashMap<usize, usize> =
        data.folder_relationships.into_iter().map(|link| (link.key, link.value)).collect();
    let mut ciphers = Vec::with_capacity(data.ciphers.len());
    for (index, item) in data.ciphers.into_iter().enumerate() {
        let mut cipher = apply(item, new_cipher(user_id), None)?;
        cipher.folder_id = in_folder.get(&index).and_then(|folder| folder_ids.get(*folder)).cloned();
        ciphers.push(cipher);
    }
    let count = ciphers.len();
    state.store.import(user_id, new_folders, ciphers).await?;
    Ok(count)
}

// ── Trash, archive, delete, move ──────────────────────────

#[derive(Deserialize)]
struct Ids {
    ids: Vec<String>,
}

fn kind_of(what: Bulk) -> Kind {
    match what {
        Bulk::Delete => Kind::CipherDelete,
        _ => Kind::CipherUpdate,
    }
}

/// Do `what` to those of `ids` the user may: their own, and organisations' they may change.
/// The ids it was done to.
async fn apply_bulk(state: &AppState, session: &Session, ids: Vec<String>, what: Bulk) -> ApiResult<Vec<String>> {
    check_ids(&ids)?;
    let mut done = state.store.bulk(&session.user.id, ids.clone(), what).await?;
    if !done.is_empty() {
        notify::user(state, &session.user.id, Some(session), Kind::Ciphers);
    }
    let rest: Vec<String> = ids.into_iter().filter(|id| !done.contains(id)).collect();
    let mut reach = crate::organizations::Reach::default();
    for id in rest {
        let Some(item) = state.store.org_cipher(&session.user.id, &id).await? else { continue };
        if item.access.read_only {
            continue;
        }
        let org = item.cipher.organization_id.clone().unwrap_or_default();
        let users = state.store.org_bulk(&org, &id, what).await?;
        if !users.is_empty() {
            let (kind, collections) = (kind_of(what), &item.collection_ids);
            crate::organizations::notify_in(&mut reach, state, session, kind, &item.cipher, collections, &users).await;
            done.push(id);
        }
    }
    Ok(done)
}

async fn single(state: &AppState, session: &Session, id: String, what: Bulk) -> ApiResult<()> {
    match find(state, session, &id).await? {
        Found::Own(cipher) => {
            state.store.bulk(&session.user.id, vec![id], what).await?;
            let mut cipher = cipher;
            cipher.revision = clock::now();
            notify::cipher(state, session, kind_of(what), &cipher);
        }
        Found::Org(item) => {
            let item = writable(item)?;
            let org = item.cipher.organization_id.clone().unwrap_or_default();
            let users = state.store.org_bulk(&org, &id, what).await?;
            crate::organizations::notify(state, session, kind_of(what), &item.cipher, &item.collection_ids, &users)
                .await;
        }
    }
    Ok(())
}

async fn after(state: &AppState, session: &Session, id: &str) -> ApiResult<Response> {
    let found = find(state, session, id).await?;
    Ok(json_text(found_json(state, &found).await?))
}

async fn trash(State(state): State<AppState>, session: Session, Path(id): Path<String>) -> ApiResult<StatusCode> {
    single(&state, &session, id, Bulk::Trash).await.map(|()| StatusCode::OK)
}

async fn hard_delete(State(state): State<AppState>, session: Session, Path(id): Path<String>) -> ApiResult<StatusCode> {
    single(&state, &session, id, Bulk::Delete).await.map(|()| StatusCode::OK)
}

async fn restore(State(state): State<AppState>, session: Session, Path(id): Path<String>) -> ApiResult<Response> {
    single(&state, &session, id.clone(), Bulk::Restore).await?;
    after(&state, &session, &id).await
}

async fn archive(State(state): State<AppState>, session: Session, Path(id): Path<String>) -> ApiResult<Response> {
    single(&state, &session, id.clone(), Bulk::Archive).await?;
    after(&state, &session, &id).await
}

async fn unarchive(State(state): State<AppState>, session: Session, Path(id): Path<String>) -> ApiResult<Response> {
    single(&state, &session, id.clone(), Bulk::Unarchive).await?;
    after(&state, &session, &id).await
}

async fn bulk_trash(State(state): State<AppState>, session: Session, Json(data): Json<Ids>) -> ApiResult<StatusCode> {
    apply_bulk(&state, &session, data.ids, Bulk::Trash).await?;
    Ok(StatusCode::OK)
}

async fn bulk_delete(State(state): State<AppState>, session: Session, Json(data): Json<Ids>) -> ApiResult<StatusCode> {
    apply_bulk(&state, &session, data.ids, Bulk::Delete).await?;
    Ok(StatusCode::OK)
}

/// Several at once, answered with the items as they are afterwards.
async fn bulk_listed(state: &AppState, session: &Session, ids: Vec<String>, what: Bulk) -> ApiResult<Response> {
    let done = apply_bulk(state, session, ids, what).await?;
    list_json(state, &session.user.id, |id| done.iter().any(|done| done == id)).await
}

async fn bulk_restore(State(state): State<AppState>, session: Session, Json(data): Json<Ids>) -> ApiResult<Response> {
    bulk_listed(&state, &session, data.ids, Bulk::Restore).await
}

async fn bulk_archive(State(state): State<AppState>, session: Session, Json(data): Json<Ids>) -> ApiResult<Response> {
    bulk_listed(&state, &session, data.ids, Bulk::Archive).await
}

async fn bulk_unarchive(State(state): State<AppState>, session: Session, Json(data): Json<Ids>) -> ApiResult<Response> {
    bulk_listed(&state, &session, data.ids, Bulk::Unarchive).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Move {
    #[serde(default, deserialize_with = "empty_as_none")]
    folder_id: Option<String>,
    ids: Vec<String>,
}

/// Into a folder of the user's, or out of any: their own items, and organisations' items as
/// far as the user files them.
async fn move_ciphers(
    State(state): State<AppState>,
    session: Session,
    Json(data): Json<Move>,
) -> ApiResult<StatusCode> {
    check_ids(&data.ids)?;
    let wanted = data.ids.len();
    let own: Vec<String> = {
        let mine: std::collections::HashSet<String> =
            state.store.ciphers(&session.user.id).await?.into_iter().map(|cipher| cipher.id).collect();
        data.ids.iter().filter(|id| mine.contains(*id)).cloned().collect()
    };
    let own_set: std::collections::HashSet<&String> = own.iter().collect();
    let mut moved = state
        .store
        .move_ciphers(&session.user.id, own.clone(), data.folder_id.clone())
        .await?
        .ok_or_else(|| ApiError::bad("Invalid folder"))?;
    for id in data.ids.iter().filter(|id| !own_set.contains(id)) {
        if let Some(item) = state.store.org_cipher(&session.user.id, id).await? {
            state.store.set_org_preference(&session.user.id, id, data.folder_id.clone(), item.cipher.favorite).await?;
            moved += 1;
        }
    }
    if moved < wanted {
        return Err(ApiError::bad(format!("Not all ciphers are moved! {moved} of the selected {wanted} were moved.")));
    }
    notify::user(&state, &session.user.id, Some(&session), Kind::Ciphers);
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Purge {
    #[serde(default)]
    master_password_hash: Option<String>,
}

#[derive(Deserialize)]
struct PurgeQuery {
    #[serde(default, rename = "organizationId")]
    organization_id: Option<String>,
}

/// Every item and folder gone, after the master password.
async fn purge(
    State(state): State<AppState>,
    session: Session,
    Query(query): Query<PurgeQuery>,
    Json(data): Json<Purge>,
) -> ApiResult<StatusCode> {
    if query.organization_id.is_some() {
        return Err(ApiError::bad("Emptying an organisation's vault is not available on this server."));
    }
    check_password(&state, &session.user, data.master_password_hash.as_deref()).await?;
    crate::travel::not_while_travelling(&state, &session.user.id).await?;
    state.store.purge_vault(&session.user.id).await?;
    notify::user(&state, &session.user.id, Some(&session), Kind::Vault);
    tracing::info!(user = %session.user.id, "vault emptied");
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests {
    use super::{MOST_IDS, MOST_ITEMS, check_item_count};
    use crate::test_support::*;
    use axum::http::StatusCode;
    use serde_json::{Value, json};

    fn login_item(name: &str) -> Value {
        json!({
            "type": 1,
            "name": name,
            "notes": null,
            "favorite": false,
            "reprompt": 0,
            "folderId": null,
            "organizationId": null,
            "login": {"username": "2.u|u|u", "password": "2.p|p|p", "uris": [{"uri": "2.https|x|x", "match": null}], "totp": null},
            "fields": [{"name": "2.f|f|f", "value": "2.v|v|v", "type": 1}],
            "passwordHistory": null,
        })
    }

    async fn sync(server: &TestServer, token: &str) -> Value {
        let request = axum::http::Request::get("/api/sync")
            .header("authorization", format!("Bearer {token}"))
            .header("bitwarden-client-version", "2026.9.0")
            .body(axum::body::Body::empty())
            .unwrap();
        let response = server.send(request).await;
        assert_eq!(response.status(), StatusCode::OK);
        json(response).await
    }

    #[tokio::test]
    async fn bulk_lists_and_vaults_have_a_ceiling() {
        let server = TestServer::new().await;
        let account = server.account("nyu@example.com").await;
        let ids: Vec<String> = (0..=MOST_IDS).map(|n| format!("id-{n}")).collect();
        for (method, path) in
            [("PUT", "/api/ciphers/move"), ("PUT", "/api/ciphers/delete"), ("POST", "/api/ciphers/delete")]
        {
            let response = server.call(method, path, Some(&account.token), json!({ "ids": ids })).await;
            assert_eq!(json(response).await["code"], "too_many_ids", "{method} {path} (R1-11)");
        }
        // Past the most items an account may have, nothing more goes in.
        let have = server.state.store.cipher_count(&account.id).await.unwrap();
        assert!(check_item_count(&server.state, &account.id, (MOST_ITEMS - have) as usize).await.is_ok());
        assert!(check_item_count(&server.state, &account.id, (MOST_ITEMS - have + 1) as usize).await.is_err());
    }

    /// R5-4: `/api/ciphers/create` counts too, and so do an organisation's items.
    #[tokio::test]
    async fn every_way_in_counts_against_the_ceiling() {
        let server = TestServer::new().await;
        let nyu = server.account("nyu@example.com").await;
        let mio = server.account("mio@example.com").await;
        let (org, collection) = family_with(&server, &nyu, &mio).await;
        let server = server.with_limits(crate::Limits { items: 2, ..crate::Limits::generous() });
        let own = json!({ "cipher": login_item("2.own|a|b"), "collectionIds": [] });
        for n in 0..3 {
            let response = server.call("POST", "/api/ciphers/create", Some(&mio.token), own.clone()).await;
            if n < 2 {
                assert_eq!(response.status(), StatusCode::OK, "{}", text(response).await);
            } else {
                assert_eq!(json(response).await["code"], "too_many_items", "own items through /create");
            }
        }
        let item = || json!({"type": 2, "name": "2.n|n|n", "secureNote": {"type": 0}, "organizationId": org});
        let body = json!({ "cipher": item(), "collectionIds": [collection] });
        for who in [&nyu, &mio] {
            let response = server.call("POST", "/api/ciphers/create", Some(&who.token), body.clone()).await;
            assert_eq!(response.status(), StatusCode::OK, "{}", text(response).await);
        }
        let full = server.call("POST", "/api/ciphers/create", Some(&mio.token), body).await;
        assert_eq!(json(full).await["code"], "too_many_items", "the family's items, whoever made them");
        // Moving one of their own in counts as well, one or many.
        let created = json(server.call("POST", "/api/ciphers", Some(&nyu.token), login_item("2.mine|a|b")).await).await;
        let mut shared = created.clone();
        shared["organizationId"] = org.clone().into();
        let id = created["id"].as_str().unwrap();
        let body = json!({ "cipher": shared, "collectionIds": [collection] });
        let refused = server.call("PUT", &format!("/api/ciphers/{id}/share"), Some(&nyu.token), body).await;
        assert_eq!(json(refused).await["code"], "too_many_items");
        let body = json!({ "ciphers": [shared], "collectionIds": [collection] });
        let refused = server.call("PUT", "/api/ciphers/share", Some(&nyu.token), body).await;
        assert_eq!(json(refused).await["code"], "too_many_items");
    }

    #[tokio::test]
    async fn an_item_from_creation_to_the_trash_and_back() {
        let server = TestServer::new().await;
        let account = server.account("nyu@example.com").await;
        let created = server.call("POST", "/api/ciphers", Some(&account.token), login_item("2.first|a|b")).await;
        assert_eq!(created.status(), StatusCode::OK, "{}", text(created).await);
        let created = json(created).await;
        let id = created["id"].as_str().unwrap().to_string();
        assert_eq!(created["login"]["uri"], "2.https|x|x");
        assert_eq!(created["fields"][0]["type"], 1);

        let vault = sync(&server, &account.token).await;
        assert_eq!(vault["object"], "sync");
        assert_eq!(vault["profile"]["email"], "nyu@example.com");
        assert_eq!(vault["ciphers"].as_array().unwrap().len(), 1);
        assert_eq!(vault["userDecryption"]["masterPasswordUnlock"]["salt"], "nyu@example.com");
        assert!(vault["domains"]["globalEquivalentDomains"].as_array().unwrap().len() > 50);

        let mut changed = login_item("2.second|a|b");
        changed["lastKnownRevisionDate"] = created["revisionDate"].clone();
        let response = server.call("PUT", &format!("/api/ciphers/{id}"), Some(&account.token), changed).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json(response).await["name"], "2.second|a|b");

        let mut stale = login_item("2.third|a|b");
        stale["lastKnownRevisionDate"] = json!("2020-01-01T00:00:00.000Z");
        let response = server.call("PUT", &format!("/api/ciphers/{id}"), Some(&account.token), stale).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "an old copy does not win");

        let response = server.call("PUT", &format!("/api/ciphers/{id}/delete"), Some(&account.token), json!({})).await;
        assert_eq!(response.status(), StatusCode::OK);
        let vault = sync(&server, &account.token).await;
        assert!(vault["ciphers"][0]["deletedDate"].is_string(), "the trash is in the sync");
        let restored =
            json(server.call("PUT", &format!("/api/ciphers/{id}/restore"), Some(&account.token), json!({})).await)
                .await;
        assert!(restored["deletedDate"].is_null());

        let archived =
            json(server.call("PUT", &format!("/api/ciphers/{id}/archive"), Some(&account.token), json!({})).await)
                .await;
        assert!(archived["archivedDate"].is_string());

        let response = server.call("POST", &format!("/api/ciphers/{id}/delete"), Some(&account.token), json!({})).await;
        assert_eq!(response.status(), StatusCode::OK, "POST is for good");
        assert!(sync(&server, &account.token).await["ciphers"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn items_of_somebody_else_stay_theirs() {
        let server = TestServer::new().await;
        let nyu = server.account("nyu@example.com").await;
        let other = server.account("other@example.com").await;
        let id = json(server.call("POST", "/api/ciphers", Some(&nyu.token), login_item("2.n|a|b")).await).await["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(server.get_as(&other.token, &format!("/api/ciphers/{id}")).await.status(), StatusCode::BAD_REQUEST);
        let response =
            server.call("PUT", &format!("/api/ciphers/{id}"), Some(&other.token), login_item("2.x|x|x")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let response = server.call("DELETE", "/api/ciphers", Some(&other.token), json!({"ids": [id]})).await;
        assert_eq!(response.status(), StatusCode::OK, "nothing of theirs to delete");
        assert_eq!(sync(&server, &nyu.token).await["ciphers"].as_array().unwrap().len(), 1);
        let mut foreign = login_item("2.x|x|x");
        foreign["encryptedFor"] = json!(nyu.id);
        let response = server.call("POST", "/api/ciphers", Some(&other.token), foreign).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn an_import_brings_folders_along_or_nothing() {
        let server = TestServer::new().await;
        let account = server.account("nyu@example.com").await;
        let mut too_long = login_item("2.b|a|b");
        too_long["notes"] = json!("x".repeat(10_001));
        let bad = json!({"ciphers": [login_item("2.a|a|b"), too_long], "folders": [], "folderRelationships": []});
        let response = server.call("POST", "/api/ciphers/import", Some(&account.token), bad).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(json(response).await["validationErrors"]["Ciphers[1].Notes"].is_array());
        assert!(sync(&server, &account.token).await["ciphers"].as_array().unwrap().is_empty());

        let good = json!({
            "ciphers": [login_item("2.a|a|b"), login_item("2.b|a|b"), {"type": 2, "name": "2.note|a|b", "secureNote": {"type": 0}}],
            "folders": [{"name": "2.work|a|b"}],
            "folderRelationships": [{"key": 1, "value": 0}],
        });
        let response = server.call("POST", "/api/ciphers/import", Some(&account.token), good).await;
        assert_eq!(response.status(), StatusCode::OK, "{}", text(response).await);
        let vault = sync(&server, &account.token).await;
        let folder = vault["folders"][0]["id"].as_str().unwrap();
        let in_folder = vault["ciphers"].as_array().unwrap().iter().filter(|c| c["folderId"] == folder).count();
        assert_eq!((vault["ciphers"].as_array().unwrap().len(), in_folder), (3, 1));
    }

    #[tokio::test]
    async fn moving_and_purging() {
        let server = TestServer::new().await;
        let account = server.account("nyu@example.com").await;
        let folder =
            json(server.call("POST", "/api/folders", Some(&account.token), json!({"name": "2.f|f|f"})).await).await;
        let folder = folder["id"].as_str().unwrap();
        let mut ids = Vec::new();
        for name in ["2.a|a|a", "2.b|b|b"] {
            ids.push(
                json(server.call("POST", "/api/ciphers", Some(&account.token), login_item(name)).await).await["id"]
                    .clone(),
            );
        }
        let response = server
            .call("POST", "/api/ciphers/move", Some(&account.token), json!({"folderId": folder, "ids": ids}))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let vault = sync(&server, &account.token).await;
        assert!(vault["ciphers"].as_array().unwrap().iter().all(|c| c["folderId"] == folder));

        let wrong = json!({"masterPasswordHash": "wrong"});
        assert_eq!(
            server.call("POST", "/api/ciphers/purge", Some(&account.token), wrong).await.status(),
            StatusCode::BAD_REQUEST
        );
        let right = json!({"masterPasswordHash": password_hash("nyu@example.com")});
        assert_eq!(
            server.call("POST", "/api/ciphers/purge", Some(&account.token), right).await.status(),
            StatusCode::OK
        );
        let vault = sync(&server, &account.token).await;
        assert!(vault["ciphers"].as_array().unwrap().is_empty() && vault["folders"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn older_clients_do_not_get_ssh_keys() {
        let server = TestServer::new().await;
        let account = server.account("nyu@example.com").await;
        let ssh = json!({"type": 5, "name": "2.k|k|k", "sshKey": {"privateKey": "2.a|a|a", "publicKey": "2.b|b|b", "keyFingerprint": "2.c|c|c"}});
        assert_eq!(server.call("POST", "/api/ciphers", Some(&account.token), ssh).await.status(), StatusCode::OK);
        assert_eq!(sync(&server, &account.token).await["ciphers"].as_array().unwrap().len(), 1);
        let old = json(server.get_as(&account.token, "/api/sync").await).await;
        assert!(old["ciphers"].as_array().unwrap().is_empty(), "no version header, no SSH keys");
    }

    #[tokio::test]
    async fn an_organisation_s_item_needs_its_collections() {
        let server = TestServer::new().await;
        let account = server.account("nyu@example.com").await;
        let mut item = login_item("2.a|a|a");
        item["organizationId"] = json!("5f7c2a1e-0000-4000-8000-000000000000");
        assert_eq!(
            server.call("POST", "/api/ciphers", Some(&account.token), item.clone()).await.status(),
            StatusCode::BAD_REQUEST
        );
        let wrapped = json!({"cipher": item, "collectionIds": ["5f7c2a1e-0000-4000-8000-000000000001"]});
        assert_eq!(
            server.call("POST", "/api/ciphers/create", Some(&account.token), wrapped).await.status(),
            StatusCode::BAD_REQUEST,
            "not a member"
        );
    }
}
