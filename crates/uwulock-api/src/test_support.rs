//! A whole API in memory, for tests: a database in a temporary directory, a mailer that keeps
//! what it sends, cheap hashing and limits nobody runs into. Requests go straight into the
//! router, without a socket.

use crate::auth::HashCost;
use crate::{ApiConfig, AppState, LogBuffer, Settings, router};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use base64::Engine as _;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use uwulock_mail::Mailer;
use uwulock_store::Store;

pub(crate) struct TestServer {
    pub router: Router,
    pub state: AppState,
    _dir: tempfile::TempDir,
}

/// A logged-in account.
pub(crate) struct Account {
    pub id: String,
    pub email: String,
    pub token: String,
    pub refresh: String,
    pub device: String,
}

impl TestServer {
    pub(crate) async fn new() -> Self {
        Self::with_settings(Settings::default()).await
    }

    /// With Have I Been Pwned at `url`.
    pub(crate) async fn with_hibp(url: &str) -> Self {
        Self::build(Settings::default(), url).await
    }

    pub(crate) async fn with_settings(settings: Settings) -> Self {
        Self::build(settings, "http://127.0.0.1:9").await
    }

    async fn build(settings: Settings, hibp_url: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open_sqlite(&dir.path().join("uwulock.db"), &uwulock_store::Options { readers: 2 }).unwrap();
        let config = ApiConfig {
            public: "https://vault.example.com".into(),
            trust_forwarded: false,
            trusted_proxies: Vec::new(),
            real_ip_header: false,
            hash_cost: HashCost::cheap(),
            backups: dir.path().join("backups"),
            data: dir.path().to_path_buf(),
            hibp_url: hibp_url.into(),
            geoip_url: "http://127.0.0.1:9".into(),
            login_attempts: 10,
            start_settings: settings,
            // The tests of each feature need it on; tests of the switches turn them off.
            start_features: Some(crate::Features::all()),
            certificate_probe: None,
            time_sources: Vec::new(),
        };
        let mut state = AppState::new(store, config, "0.0.0-test", LogBuffer::new(100)).await.unwrap();
        state.mailer = Mailer::capturing();
        state.limits = Arc::new(crate::Limits::generous());
        Self { router: router(state.clone()), state, _dir: dir }
    }

    /// An admin account, `admin@example.com`, logged in.
    pub(crate) async fn admin(&self) -> Account {
        let token = self.invite("admin@example.com", true).await;
        let response = self
            .call("POST", "/identity/accounts/register/finish", None, register_body("admin@example.com", &token))
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        self.login("admin@example.com", "admin-device").await
    }

    /// `feature` switched on or off, as the admin portal would (without the event).
    pub(crate) fn switch(&self, feature: crate::Feature, on: bool) {
        self.state.apply_features(self.state.features().with(feature, on));
    }

    /// With `limits` instead of ones nobody runs into, for tests of the limits themselves.
    pub(crate) fn with_limits(mut self, limits: crate::Limits) -> Self {
        self.state.limits = Arc::new(limits);
        self.router = router(self.state.clone());
        self
    }

    /// Fetching icons from `upstream` (fake websites on this machine) instead of the internet.
    pub(crate) fn with_upstream(mut self, upstream: crate::icon_fetch::Upstream) -> Self {
        self.state.icons = Arc::new(crate::icons::Icons::new(&self.state.config.data, upstream));
        self.router = router(self.state.clone());
        self
    }

    /// With the breach sources' state `breaches`: other limits for the check of addresses.
    pub(crate) fn with_breaches(mut self, breaches: crate::breaches::Breaches) -> Self {
        self.state.breaches = Arc::new(breaches);
        self.router = router(self.state.clone());
        self
    }

    /// With these icon databases instead of none, fetching icons from `upstream`.
    pub(crate) fn with_icon_databases(
        mut self,
        upstream: crate::icon_fetch::Upstream,
        databases: crate::icon_db::Databases,
    ) -> Self {
        let icons = crate::icons::Icons::new(&self.state.config.data, upstream).with_databases(databases);
        self.state.icons = Arc::new(icons);
        self.router = router(self.state.clone());
        self
    }

    /// Behind a proxy it trusts: `X-Forwarded-For` says where a request comes from.
    pub(crate) fn behind_proxy(mut self) -> Self {
        let mut config = (*self.state.config).clone();
        config.trust_forwarded = true;
        self.state.config = Arc::new(config);
        self.router = router(self.state.clone());
        self
    }

    /// Believing forwarding headers only from `proxies` (`UWULOCK_TRUSTED_PROXIES`).
    pub(crate) fn with_trusted_proxies(mut self, proxies: &[&str]) -> Self {
        let mut config = (*self.state.config).clone();
        let list: Vec<String> = proxies.iter().map(|proxy| proxy.to_string()).collect();
        config.trusted_proxies = crate::networks::IpNetwork::parse_list(&list).unwrap();
        self.state.config = Arc::new(config);
        self.router = router(self.state.clone());
        self
    }

    /// Behind the listed proxy 192.0.2.1, which every request comes through. Call it last: the
    /// other builders make a new router without the peer.
    pub(crate) fn behind_listed_proxy(self) -> Self {
        let mut server = self.behind_proxy().with_trusted_proxies(&["192.0.2.1"]);
        let peer = axum::extract::ConnectInfo(std::net::SocketAddr::from(([192, 0, 2, 1], 443)));
        server.router = server.router.layer(axum::Extension(peer));
        server
    }

    /// `method` with a JSON body and a token, from `ip` (behind a proxy it trusts).
    pub(crate) async fn call_from(
        &self,
        ip: &str,
        method: &str,
        path: &str,
        token: &str,
        body: Value,
    ) -> Response<Body> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("x-forwarded-for", ip)
            .body(Body::from(body.to_string()))
            .unwrap();
        self.send(request).await
    }

    pub(crate) async fn send(&self, request: Request<Body>) -> Response<Body> {
        self.router.clone().oneshot(request).await.unwrap()
    }

    pub(crate) async fn get(&self, path: &str) -> Response<Body> {
        self.send(Request::get(path).body(Body::empty()).unwrap()).await
    }

    pub(crate) async fn get_as(&self, token: &str, path: &str) -> Response<Body> {
        self.send(Request::get(path).header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap())
            .await
    }

    /// `method` with a JSON body, and a token if there is one.
    pub(crate) async fn call(&self, method: &str, path: &str, token: Option<&str>, body: Value) -> Response<Body> {
        let mut request = Request::builder().method(method).uri(path).header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        self.send(request.body(Body::from(body.to_string())).unwrap()).await
    }

    pub(crate) async fn form(&self, path: &str, fields: &[(&str, &str)]) -> Response<Body> {
        self.send(form_request(path).body(Body::from(form_body(fields))).unwrap()).await
    }

    /// [`TestServer::form`] from `ip` (behind a proxy it trusts).
    pub(crate) async fn form_from(&self, ip: &str, path: &str, fields: &[(&str, &str)]) -> Response<Body> {
        let request = form_request(path).header("x-forwarded-for", ip);
        self.send(request.body(Body::from(form_body(fields))).unwrap()).await
    }

    /// Invite `email`, register it with the invitation, and log in on a new device.
    pub(crate) async fn account(&self, email: &str) -> Account {
        let token = self.invite(email, false).await;
        let response =
            self.call("POST", "/identity/accounts/register/finish", None, register_body(email, &token)).await;
        assert_eq!(response.status(), StatusCode::OK, "{}", text(response).await);
        self.login(email, "device-1").await
    }

    /// An invitation for `email`; the token from its link.
    pub(crate) async fn invite(&self, email: &str, admin: bool) -> String {
        crate::admin::invite(&self.state, email, admin, None).await.unwrap().token
    }

    pub(crate) async fn login(&self, email: &str, device: &str) -> Account {
        let response = self.form("/identity/connect/token", &login_form(email, device)).await;
        assert_eq!(response.status(), StatusCode::OK, "{}", text(response).await);
        let body = json(response).await;
        let user = self.state.store.user_by_email(email).await.unwrap().unwrap();
        Account {
            id: user.id,
            email: email.into(),
            token: body["access_token"].as_str().unwrap().into(),
            refresh: body["refresh_token"].as_str().unwrap().into(),
            device: device.into(),
        }
    }

    /// Log in with a master password hash other than the one [`password_hash`] makes; the
    /// access token.
    pub(crate) async fn login_with(&self, email: &str, hash: &str, device: &str) -> String {
        let mut form = login_form(email, device);
        form[2].1 = hash;
        let response = self.form("/identity/connect/token", &form).await;
        assert_eq!(response.status(), StatusCode::OK, "{}", text(response).await);
        json(response).await["access_token"].as_str().unwrap().to_string()
    }

    /// The first mail `matches` takes, once one was sent. Mails that go out on the side are
    /// sent by a task of their own, which gets its turn here.
    pub(crate) async fn wait_for_mail(&self, matches: impl Fn(&uwulock_mail::Sent) -> bool) -> uwulock_mail::Sent {
        for _ in 0..200 {
            if let Some(mail) = self.mails().into_iter().find(|mail| matches(mail)) {
                return mail;
            }
            tokio::task::yield_now().await;
        }
        panic!("no such mail among {:?}", self.mails());
    }

    pub(crate) fn mails(&self) -> Vec<uwulock_mail::Sent> {
        self.state.mailer.sent()
    }
}

fn form_request(path: &str) -> axum::http::request::Builder {
    Request::post(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("bitwarden-client-version", "2026.9.0")
}

fn form_body(fields: &[(&str, &str)]) -> String {
    fields.iter().map(|(key, value)| format!("{key}={}", urlencode(value))).collect::<Vec<_>>().join("&")
}

/// What a client sends in place of the master password: here just a fixed string per address.
pub(crate) fn password_hash(email: &str) -> String {
    // Clients salt with the address trimmed and in lower case, so the hash is the same however
    // it was typed.
    base64::engine::general_purpose::STANDARD.encode(format!("hash of {}", email.trim().to_lowercase()))
}

pub(crate) fn register_body(email: &str, token: &str) -> Value {
    json!({
        "email": email,
        "name": "Nyu",
        "masterPasswordHash": password_hash(email),
        "masterPasswordHint": "the cat",
        "key": "2.userkey|userkey|userkey",
        "kdf": 0,
        "kdfIterations": 600000,
        "keys": { "encryptedPrivateKey": "2.private|private|private", "publicKey": "MIIBpublic" },
        "emailVerificationToken": token,
    })
}

pub(crate) fn login_form<'a>(email: &'a str, device: &'a str) -> Vec<(&'static str, &'a str)> {
    vec![
        ("grant_type", "password"),
        ("username", email),
        ("password", Box::leak(password_hash(email).into_boxed_str())),
        ("scope", "api offline_access"),
        ("client_id", "browser"),
        ("deviceType", "3"),
        ("deviceIdentifier", device),
        ("deviceName", "firefox"),
    ]
}

pub(crate) async fn json(response: Response<Body>) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("not JSON: {}", String::from_utf8_lossy(&bytes)))
}

pub(crate) async fn text(response: Response<Body>) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8_lossy(&bytes).into_owned()
}

pub(crate) fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (byte as char).to_string(),
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// An EncString of type 2 with nothing in it, the right form for the server's checks.
pub(crate) fn type2() -> String {
    use base64::Engine as _;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    format!("2.{}|{}|{}", b64(&[1; 16]), b64(&[2; 32]), b64(&[3; 32]))
}

/// An EncString of type 4, as an RSA-2048 wrap looks.
pub(crate) fn type4() -> String {
    use base64::Engine as _;
    format!("4.{}", base64::engine::general_purpose::STANDARD.encode([4; 256]))
}

/// A family of `owner`'s with `member` in it (confirmed, writing to its first collection): its
/// id and that collection's.
pub(crate) async fn family_with(server: &TestServer, owner: &Account, member: &Account) -> (String, String) {
    let public = base64::engine::general_purpose::STANDARD.encode([1u8; 294]);
    let body = json!({
        "name": "Katzen", "billingEmail": owner.email, "planType": 22, "key": type4(),
        "keys": { "publicKey": public, "encryptedPrivateKey": type2() }, "collectionName": type2(),
    });
    let org = json(server.call("POST", "/api/organizations", Some(&owner.token), body).await).await;
    let org = org["id"].as_str().unwrap().to_string();
    let collections = json(server.get_as(&owner.token, &format!("/api/organizations/{org}/collections")).await).await;
    let collection = collections["data"][0]["id"].as_str().unwrap().to_string();
    let invite =
        json!({ "emails": [member.email], "type": 2, "collections": [{ "id": collection, "readOnly": false }] });
    server.call("POST", &format!("/api/organizations/{org}/users/invite"), Some(&owner.token), invite).await;
    let mail = server.wait_for_mail(|mail| mail.to == member.email && mail.text.contains("accept-organization")).await;
    let link = mail.text.split_whitespace().find(|word| word.contains("accept-organization")).unwrap().to_string();
    let id = link.split("organizationUserId=").nth(1).unwrap().split('&').next().unwrap().to_string();
    let token = link.split("token=").nth(1).unwrap().split('&').next().unwrap();
    let token = url::form_urlencoded::parse(format!("t={token}").as_bytes()).next().unwrap().1.into_owned();
    let path = format!("/api/organizations/{org}/users/{id}/accept");
    assert_eq!(
        server.call("POST", &path, Some(&member.token), json!({ "token": token })).await.status(),
        StatusCode::OK
    );
    let path = format!("/api/organizations/{org}/users/{id}/confirm");
    assert_eq!(
        server.call("POST", &path, Some(&owner.token), json!({ "key": type4() })).await.status(),
        StatusCode::OK
    );
    (org, collection)
}
