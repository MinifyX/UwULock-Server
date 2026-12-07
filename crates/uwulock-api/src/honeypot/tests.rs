use super::*;
use crate::test_support::*;
use axum::http::StatusCode;
use serde_json::json;

const CANARIES: &str = "/uwu/v1/honeypot/canaries";
const ADMIN: &str = "/uwu/v1/admin/honeypot";

async fn canary(server: &TestServer, token: &str, kind: &str) -> Value {
    let response = server.call("POST", CANARIES, Some(token), json!({ "type": kind })).await;
    assert_eq!(response.status(), StatusCode::OK);
    json(response).await
}

#[test]
fn hosts() {
    assert_eq!(host_without_port("vault.example.com:8443"), "vault.example.com");
    assert_eq!(host_without_port("vault.example.com"), "vault.example.com");
    assert_eq!(host_without_port("[2001:db8::1]"), "[2001:db8::1]");
    assert_eq!(checked_host("Canary.Example.COM.").as_deref(), Some("canary.example.com"));
    for wrong in ["example", "a..example.com", "-a.example.com", "a b.example.com", "a@example.com"] {
        assert_eq!(checked_host(wrong), None, "{wrong}");
    }
    let local = random_local(10);
    assert!(local.len() == 10 && local.chars().all(|char| char.is_ascii_lowercase() || char.is_ascii_digit()));
}

#[tokio::test]
async fn canaries_are_made_listed_and_deleted() {
    let server = TestServer::new().await;
    let alice = server.account("alice@example.com").await;
    let bob = server.account("bob@example.com").await;

    let link = canary(&server, &alice.token, "link").await;
    assert_eq!(link["object"], "canary");
    assert!(link["url"].as_str().unwrap().starts_with("https://vault.example.com/r/"));
    assert_eq!(link["email"], Value::Null);
    let login = canary(&server, &alice.token, "login").await;
    let email = login["email"].as_str().unwrap();
    assert!(email.ends_with("@vault.example.com") && email.len() == 10 + "@vault.example.com".len());
    assert_eq!(login["url"], Value::Null);

    let list = json(server.call("GET", CANARIES, Some(&alice.token), json!(null)).await).await;
    assert_eq!(list["limit"], 10);
    assert_eq!(list["data"].as_array().unwrap().len(), 2);
    assert_eq!(list["data"][0]["id"], login["id"], "newest first");
    let none = json(server.call("GET", CANARIES, Some(&bob.token), json!(null)).await).await;
    assert_eq!(none["data"], json!([]));

    let wrong = server.call("POST", CANARIES, Some(&alice.token), json!({ "type": "mail" })).await;
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(wrong).await["code"], "invalid");

    // The login address is a trap now: an admin cannot hand it out again, nor delete the trap.
    let admin = server.admin().await;
    let taken = server.call("POST", &format!("{ADMIN}/traps"), Some(&admin.token), json!({ "email": email })).await;
    assert_eq!(taken.status(), StatusCode::CONFLICT);
    let traps = json(server.call("GET", &format!("{ADMIN}/traps"), Some(&admin.token), json!(null)).await).await;
    let trap = traps["data"].as_array().unwrap().iter().find(|trap| trap["email"] == email).unwrap().clone();
    assert_eq!(trap["canary"], login["id"]);
    let path = format!("{ADMIN}/traps/{}", trap["id"].as_str().unwrap());
    assert_eq!(server.call("DELETE", &path, Some(&admin.token), json!(null)).await.status(), StatusCode::BAD_REQUEST);

    let hits = format!("{CANARIES}/{}/hits", login["id"].as_str().unwrap());
    let page = json(server.call("GET", &hits, Some(&alice.token), json!(null)).await).await;
    assert_eq!(page, json!({ "object": "list", "data": [], "continuationToken": null }));
    assert_eq!(server.call("GET", &hits, Some(&bob.token), json!(null)).await.status(), StatusCode::NOT_FOUND);

    let delete = format!("{CANARIES}/{}", login["id"].as_str().unwrap());
    assert_eq!(server.call("DELETE", &delete, Some(&bob.token), json!(null)).await.status(), StatusCode::NOT_FOUND);
    assert_eq!(server.call("DELETE", &delete, Some(&alice.token), json!(null)).await.status(), StatusCode::OK);
    let traps = json(server.call("GET", &format!("{ADMIN}/traps"), Some(&admin.token), json!(null)).await).await;
    assert!(traps["data"].as_array().unwrap().iter().all(|trap| trap["email"] != email), "the trap goes too");
}

#[tokio::test]
async fn the_quota_holds() {
    let server = TestServer::new().await;
    let admin = server.admin().await;
    let put =
        server.call("PUT", &format!("{ADMIN}/settings"), Some(&admin.token), json!({ "canariesPerUser": 1 })).await;
    assert_eq!(put.status(), StatusCode::OK);
    let alice = server.account("alice@example.com").await;
    canary(&server, &alice.token, "link").await;
    let more = server.call("POST", CANARIES, Some(&alice.token), json!({ "type": "login" })).await;
    assert_eq!(more.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn admin_settings_are_checked() {
    let server = TestServer::new().await;
    let admin = server.admin().await;
    let alice = server.account("alice@example.com").await;
    let path = format!("{ADMIN}/settings");
    assert_eq!(server.call("GET", ADMIN, Some(&alice.token), json!(null)).await.status(), StatusCode::FORBIDDEN);

    let overview = json(server.call("GET", ADMIN, Some(&admin.token), json!(null)).await).await;
    assert_eq!(
        overview["settings"],
        json!({ "blockIps": true, "blockDays": 30, "canariesPerUser": 10, "canaryDomain": null })
    );
    assert_eq!(overview["hits24h"], 0);

    for wrong in [
        json!({ "blockDays": 0 }),
        json!({ "blockDays": 366 }),
        json!({ "canariesPerUser": 101 }),
        json!({ "blockIps": "yes" }),
        json!({ "canaryDomain": "not a host" }),
        json!([]),
    ] {
        let response = server.call("PUT", &path, Some(&admin.token), wrong.clone()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{wrong}");
        assert_eq!(json(response).await["code"], "invalid");
    }
    let changed = server
        .call("PUT", &path, Some(&admin.token), json!({ "blockIps": false, "canaryDomain": "Canary.Example.NET" }))
        .await;
    let changed = json(changed).await;
    assert_eq!(changed["settings"]["blockIps"], false);
    assert_eq!(changed["settings"]["blockDays"], 30);
    assert_eq!(changed["settings"]["canaryDomain"], "canary.example.net");
    let login = canary(&server, &alice.token, "login").await;
    assert!(login["email"].as_str().unwrap().ends_with("@canary.example.net"));
}

#[tokio::test]
async fn traps_are_kept() {
    let server = TestServer::new().await;
    let admin = server.admin().await;
    server.account("alice@example.com").await;
    let path = format!("{ADMIN}/traps");

    let made =
        server.call("POST", &path, Some(&admin.token), json!({ "email": "Root@Example.com", "note": "bait" })).await;
    assert_eq!(made.status(), StatusCode::OK);
    let trap = json(made).await;
    assert_eq!((trap["email"].as_str(), trap["note"].as_str()), (Some("root@example.com"), Some("bait")));
    for taken in ["root@example.com", "alice@example.com"] {
        let again = server.call("POST", &path, Some(&admin.token), json!({ "email": taken, "note": null })).await;
        assert_eq!(again.status(), StatusCode::CONFLICT, "{taken}");
        assert_eq!(json(again).await["code"], "exists");
    }
    let wrong = server.call("POST", &path, Some(&admin.token), json!({ "email": "nobody" })).await;
    assert_eq!(wrong.status(), StatusCode::BAD_REQUEST);

    let list = json(server.call("GET", &path, Some(&admin.token), json!(null)).await).await;
    assert_eq!(list["data"].as_array().unwrap().len(), 1);
    let one = format!("{path}/{}", trap["id"].as_str().unwrap());
    assert_eq!(server.call("DELETE", &one, Some(&admin.token), json!(null)).await.status(), StatusCode::OK);
    assert_eq!(server.call("DELETE", &one, Some(&admin.token), json!(null)).await.status(), StatusCode::NOT_FOUND);
}

/// The hits of `kind`, once there are `count` (they are written after the answer).
pub(super) async fn wait_for_hits(server: &TestServer, kind: &str, count: usize) -> Vec<Hit> {
    for _ in 0..500 {
        let hits = server.state.store.honeypot_hits(Some(kind.into()), None, None, 100).await.unwrap();
        if hits.len() >= count {
            return hits;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no {kind} hit came");
}

/// What a password login answers, without what differs on every request.
async fn login_answer(server: &TestServer, ip: &str, email: &str) -> (StatusCode, Value) {
    let response = server.form_from(ip, "/identity/connect/token", &login_form(email, "d1")).await;
    let status = response.status();
    (status, json(response).await)
}

async fn prelogin(server: &TestServer, email: &str) -> Value {
    json(server.call("POST", "/identity/accounts/prelogin", None, json!({ "email": email })).await).await
}

#[tokio::test]
async fn a_trap_answers_like_an_unknown_address_and_blocks() {
    let server = TestServer::new().await.behind_listed_proxy();
    let admin = server.admin().await;
    let made = server
        .call("POST", &format!("{ADMIN}/traps"), Some(&admin.token), json!({ "email": "root@example.com" }))
        .await;
    assert_eq!(made.status(), StatusCode::OK);

    let unknown = login_answer(&server, "198.51.100.7", "nobody@example.com").await;
    let trap = login_answer(&server, "203.0.113.9", "root@example.com").await;
    assert_eq!(trap, unknown);
    let (unknown, trap) = (prelogin(&server, "nobody@example.com").await, prelogin(&server, "root@example.com").await);
    assert_eq!(
        trap.as_object().unwrap().keys().collect::<Vec<_>>(),
        unknown.as_object().unwrap().keys().collect::<Vec<_>>()
    );

    let hit = wait_for_hits(&server, "trap", 1).await.remove(0);
    assert_eq!((hit.event.as_str(), hit.ip.as_deref()), ("login", Some("203.0.113.9")));
    assert_eq!(hit.username.as_deref(), Some("root@example.com"));
    assert!(hit.blocked && !hit.spared);
    // The address is blocked for real accounts now; the other one is not.
    let blocked =
        server.form_from("203.0.113.9", "/identity/connect/token", &login_form("nobody@example.com", "d1")).await;
    assert_eq!(json(blocked).await["code"], "ip_blocked");
    let (status, _) = login_answer(&server, "198.51.100.7", "nobody@example.com").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_canary_login_spares_its_owner_and_tells_them() {
    let server = TestServer::new().await.behind_listed_proxy();
    let alice = server.account("alice@example.com").await;
    let email = canary(&server, &alice.token, "login").await["email"].as_str().unwrap().to_string();
    // Alice logs in from 198.51.100.20; a try on her canary from there does not block it.
    let form = login_form("alice@example.com", "d2");
    assert_eq!(server.form_from("198.51.100.20", "/identity/connect/token", &form).await.status(), StatusCode::OK);

    login_answer(&server, "198.51.100.20", &email).await;
    let hit = wait_for_hits(&server, "canary", 1).await.remove(0);
    assert!(hit.spared && !hit.blocked);
    assert_eq!(hit.owner.as_deref(), Some(alice.id.as_str()));
    login_answer(&server, "203.0.113.30", &email).await;
    let hit = wait_for_hits(&server, "canary", 2).await.remove(0);
    assert!(hit.blocked && !hit.spared);

    let notices = server.state.store.notices(&alice.id, None, 10).await.unwrap();
    assert_eq!(notices.iter().filter(|notice| notice.kind == "canaryTriggered").count(), 1, "one an hour");
    let list = json(server.call("GET", CANARIES, Some(&alice.token), json!(null)).await).await;
    assert_eq!(list["data"][0]["hits"], 2);
}

#[tokio::test]
async fn switched_off_a_trap_is_nothing() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    server.call("POST", &format!("{ADMIN}/traps"), Some(&admin.token), json!({ "email": "root@example.com" })).await;
    server.switch(Feature::Honeypot, false);
    login_answer(&server, "203.0.113.9", "root@example.com").await;
    server.switch(Feature::Honeypot, true);
    login_answer(&server, "203.0.113.10", "root@example.com").await;
    let hits = wait_for_hits(&server, "trap", 1).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].ip.as_deref(), Some("203.0.113.10"));
}

const DECOY: &str = "ceo@example.com";

fn decoy_seed() -> Value {
    json!({
        "email": DECOY,
        "name": "The boss",
        "note": "looks rich",
        "kdf": 0,
        "kdfIterations": 600000,
        "masterPasswordHash": password_hash(DECOY),
        "key": "2.userkey|userkey|userkey",
        "keys": { "encryptedPrivateKey": "2.private|private|private", "publicKey": "MIIBpublic" },
        "folders": [{ "id": "f1", "name": "2.work|a|b" }],
        "ciphers": [
            { "type": 1, "name": "2.bank|a|b", "folderId": "f1", "login": { "username": "2.u|a|b", "password": "2.p|a|b" } },
            { "type": 2, "name": "2.note|a|b", "secureNote": { "type": 0 } },
        ],
    })
}

async fn decoy(server: &TestServer, admin: &Account) -> Value {
    let made = server.call("POST", &format!("{ADMIN}/decoys"), Some(&admin.token), decoy_seed()).await;
    assert_eq!(made.status(), StatusCode::OK);
    json(made).await
}

async fn decoy_login(server: &TestServer, ip: &str) -> String {
    let response = server.form_from(ip, "/identity/connect/token", &login_form(DECOY, "d9")).await;
    assert_eq!(response.status(), StatusCode::OK, "{}", text(response).await);
    json(response).await["access_token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_decoy_lives_in_its_sandbox() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    let made = decoy(&server, &admin).await;
    assert_eq!((made["email"].as_str(), made["note"].as_str()), (Some(DECOY), Some("looks rich")));
    let again = server.call("POST", &format!("{ADMIN}/decoys"), Some(&admin.token), decoy_seed()).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    assert!(server.state.store.user_by_email(DECOY).await.unwrap().is_none(), "no real account");

    let token = decoy_login(&server, "203.0.113.40").await;
    let vault = json(server.call("GET", "/api/sync", Some(&token), json!(null)).await).await;
    assert_eq!(vault["profile"]["email"], DECOY);
    let folder = vault["folders"][0]["id"].as_str().unwrap();
    let ciphers = vault["ciphers"].as_array().unwrap();
    assert_eq!(ciphers.len(), 2);
    assert_eq!(ciphers.iter().filter(|cipher| cipher["folderId"] == folder).count(), 1);
    // The real server knows no such token.
    assert!(server.state.tokens.verify(&token).is_none());

    let hit = wait_for_hits(&server, "decoy", 1).await.remove(0);
    assert_eq!((hit.event.as_str(), hit.ip.as_deref()), ("login", Some("203.0.113.40")));
    assert_eq!(hit.target.as_str(), made["id"].as_str().unwrap());
    assert!(!hit.blocked, "a decoy's hit blocks nothing (M2)");
    let token = decoy_login(&server, "203.0.113.40").await;
    let id = made["id"].as_str().unwrap().to_string();
    for _ in 0..500 {
        let actions = server.state.store.honeypot_actions(Some(id.clone()), None, 10).await.unwrap();
        if actions.iter().any(|action| action.route == "/api/sync") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let actions = server.state.store.honeypot_actions(Some(id), None, 10).await.unwrap();
    assert!(
        actions.iter().any(|action| action.route == "/identity/connect/token" && action.status == 200),
        "{:?}",
        actions.iter().map(|action| (&action.method, &action.route, action.status)).collect::<Vec<_>>()
    );

    // A new password is undone at once.
    let body = json!({
        "masterPasswordHash": password_hash(DECOY),
        "newMasterPasswordHash": "new hash",
        "key": "2.new|new|new",
    });
    let changed = server.call("POST", "/api/accounts/password", Some(&token), body).await;
    assert_eq!(changed.status(), StatusCode::OK, "{}", text(changed).await);
    decoy_login(&server, "203.0.113.41").await;
}

#[tokio::test]
async fn a_decoy_is_reset_and_deleted() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    let id = decoy(&server, &admin).await["id"].as_str().unwrap().to_string();
    let token = decoy_login(&server, "203.0.113.50").await;
    let cipher = json(server.call("GET", "/api/sync", Some(&token), json!(null)).await).await["ciphers"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let gone = server.call("DELETE", &format!("/api/ciphers/{cipher}"), Some(&token), json!(null)).await;
    assert!(gone.status().is_success(), "{}", text(gone).await);

    let reset = server.call("POST", &format!("{ADMIN}/decoys/{id}/reset"), Some(&admin.token), json!(null)).await;
    assert_eq!(reset.status(), StatusCode::OK);
    assert!(json(reset).await["reset"].is_string());
    let token = decoy_login(&server, "203.0.113.50").await;
    let vault = json(server.call("GET", "/api/sync", Some(&token), json!(null)).await).await;
    assert_eq!(vault["ciphers"].as_array().unwrap().len(), 2);

    let path = format!("{ADMIN}/decoys/{id}");
    assert_eq!(server.call("DELETE", &path, Some(&admin.token), json!(null)).await.status(), StatusCode::OK);
    assert_eq!(server.call("DELETE", &path, Some(&admin.token), json!(null)).await.status(), StatusCode::NOT_FOUND);
    let (status, _) = login_answer(&server, "203.0.113.51", DECOY).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "gone with its account");
    let list = json(server.call("GET", &format!("{ADMIN}/decoys"), Some(&admin.token), json!(null)).await).await;
    assert_eq!(list["data"], json!([]));
}

#[tokio::test]
async fn a_decoy_has_its_limits() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    decoy(&server, &admin).await;
    let token = decoy_login(&server, "203.0.113.60").await;
    let mut limited = false;
    for _ in 0..700 {
        let request = axum::http::Request::get("/api/sync")
            .header("authorization", format!("Bearer {token}"))
            .header("x-forwarded-for", "203.0.113.60")
            .body(axum::body::Body::empty())
            .unwrap();
        if server.send(request).await.status() == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "600 a minute per decoy and address");
    // Another address is not held back.
    decoy_login(&server, "203.0.113.61").await;

    let too_big = json!({ "email": "big@example.com", "kdf": 0, "kdfIterations": 600000,
        "masterPasswordHash": "h", "key": "2.k|k|k", "ciphers": vec![json!({}); 501] });
    let response = server.call("POST", &format!("{ADMIN}/decoys"), Some(&admin.token), too_big).await;
    assert_eq!(json(response).await["code"], "invalid");
}

async fn link_page(server: &TestServer, ip: &str, path: &str, language: &str) -> (StatusCode, String) {
    let request = axum::http::Request::get(path)
        .header("x-forwarded-for", ip)
        .header("accept-language", language)
        .body(axum::body::Body::empty())
        .unwrap();
    let response = server.send(request).await;
    (response.status(), text(response).await)
}

#[tokio::test]
async fn a_link_canary_is_opened_and_filled_in() {
    let server = TestServer::new().await.behind_listed_proxy();
    let alice = server.account("alice@example.com").await;
    let link = canary(&server, &alice.token, "link").await;
    let path = link["url"].as_str().unwrap().trim_start_matches("https://vault.example.com").to_string();

    // A made-up token of the same form gets the same page, and no hit.
    let (status, unknown) = link_page(&server, "203.0.113.30", &format!("/r/{}", "A".repeat(32)), "en").await;
    assert_eq!(status, StatusCode::OK);
    let (status, page) = link_page(&server, "203.0.113.31", &path, "en-US,de;q=0.5").await;
    assert_eq!((status, &page), (StatusCode::OK, &unknown));
    assert!(page.contains(r#"<html lang="en">"#) && !page.contains("<script"));
    let hit = wait_for_hits(&server, "canary", 1).await.remove(0);
    assert_eq!((hit.event.as_str(), hit.ip.as_deref()), ("opened", Some("203.0.113.31")));
    assert_eq!(hit.target, link["id"].as_str().unwrap());
    assert!(!hit.blocked, "opening the page never blocks (H1)");

    let request = axum::http::Request::post(&path)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-forwarded-for", "203.0.113.32")
        .header("accept-language", "de-DE")
        .body(axum::body::Body::from("username=thief%40example.net&password=hunter2-secret"))
        .unwrap();
    let response = server.send(request).await;
    assert_eq!(response.status(), StatusCode::OK);
    let csp = response.headers()["content-security-policy"].to_str().unwrap().to_string();
    assert!(csp.starts_with("default-src 'none'"));
    let page = text(response).await;
    assert!(page.contains(r#"<html lang="de">"#) && page.contains("falsch"));
    let hit = wait_for_hits(&server, "canary", 2).await.remove(0);
    assert_eq!((hit.event.as_str(), hit.username.as_deref()), ("submitted", Some("thief@example.net")));
    assert!(!format!("{hit:?}").contains("hunter2"), "the password is never kept");
    assert!(hit.blocked, "sent from the page itself");
}

#[tokio::test]
async fn the_link_page_is_limited_and_switched() {
    let server = TestServer::new().await.behind_proxy();
    let alice = server.account("alice@example.com").await;
    let link = canary(&server, &alice.token, "link").await;
    let path = link["url"].as_str().unwrap().trim_start_matches("https://vault.example.com").to_string();

    for _ in 0..30 {
        link_page(&server, "203.0.113.40", &format!("/r/{}", "B".repeat(32)), "en").await;
    }
    let (status, _) = link_page(&server, "203.0.113.40", &path, "en").await;
    assert_eq!(status, StatusCode::OK, "above the limit the page still shows");
    link_page(&server, "203.0.113.41", &path, "en").await;
    let hits = wait_for_hits(&server, "canary", 1).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].ip.as_deref(), Some("203.0.113.41"));

    // A file request's link is shorter and still the vault's own page.
    let (_, file_request) = link_page(&server, "203.0.113.42", &format!("/r/{}", "C".repeat(22)), "en").await;
    assert!(!file_request.contains(r#"<form method="post">"#));

    server.switch(Feature::Honeypot, false);
    assert_eq!(link_page(&server, "203.0.113.43", &path, "en").await.0, StatusCode::NOT_FOUND);
}

/// The link canary's form sent from `ip` with `headers`; the hit it makes.
async fn submit_link(server: &TestServer, path: &str, ip: &str, headers: &[(&str, &str)], count: usize) -> Hit {
    let mut request = axum::http::Request::post(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-forwarded-for", ip);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response =
        server.send(request.body(axum::body::Body::from("username=a%40example.net&password=x")).unwrap()).await;
    assert_eq!(response.status(), StatusCode::OK);
    wait_for_hits(server, "canary", count).await.remove(0)
}

#[tokio::test]
async fn a_form_sent_from_another_site_blocks_nothing() {
    let server = TestServer::new().await.behind_listed_proxy();
    let alice = server.account("alice@example.com").await;
    let link = canary(&server, &alice.token, "link").await;
    let path = link["url"].as_str().unwrap().trim_start_matches("https://vault.example.com").to_string();

    let hit = submit_link(&server, &path, "203.0.113.70", &[("origin", "https://elsewhere.example.net")], 1).await;
    assert!(!hit.blocked, "another site's form (H2)");
    let hit = submit_link(&server, &path, "203.0.113.71", &[("sec-fetch-site", "cross-site")], 2).await;
    assert!(!hit.blocked);
    let own = [("origin", "https://vault.example.com"), ("sec-fetch-site", "same-origin")];
    let hit = submit_link(&server, &path, "203.0.113.72", &own, 3).await;
    assert!(hit.blocked);
}

#[tokio::test]
async fn some_addresses_are_never_blocked() {
    let server = TestServer::new().await.behind_listed_proxy();
    let alice = server.account("alice@example.com").await;
    let link = canary(&server, &alice.token, "link").await;
    let path = link["url"].as_str().unwrap().trim_start_matches("https://vault.example.com").to_string();
    // A real login from 198.51.100.80 spares its whole network, whoever it was.
    let form = login_form("alice@example.com", "d3");
    assert_eq!(server.form_from("198.51.100.80", "/identity/connect/token", &form).await.status(), StatusCode::OK);
    server.state.settings.write().admin_networks = vec!["203.0.113.0/28".into()];

    for (count, ip) in ["10.1.2.3", "192.168.1.9", "fd00::5", "203.0.113.5", "198.51.100.80"].iter().enumerate() {
        let hit = submit_link(&server, &path, ip, &[], count + 1).await;
        assert!(!hit.blocked, "{ip}");
    }
    let hit = submit_link(&server, &path, "203.0.113.90", &[], 6).await;
    assert!(hit.blocked, "outside the admin networks");
}

#[tokio::test]
async fn an_ipv6_hit_blocks_its_network() {
    let server = TestServer::new().await.behind_listed_proxy();
    let admin = server.admin().await;
    server.call("POST", &format!("{ADMIN}/traps"), Some(&admin.token), json!({ "email": "root@example.com" })).await;
    login_answer(&server, "2001:db8:1:2::5", "root@example.com").await;
    assert!(wait_for_hits(&server, "trap", 1).await[0].blocked);
    let blocks = server.state.store.ip_blocks().await.unwrap();
    assert!(blocks.iter().any(|block| block.network == "2001:db8:1:2::/64"), "{blocks:?}");
    let next =
        server.form_from("2001:db8:1:2::99", "/identity/connect/token", &login_form("a@example.com", "d1")).await;
    assert_eq!(json(next).await["code"], "ip_blocked");
    let (status, _) = login_answer(&server, "2001:db8:1:3::5", "a@example.com").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "the next /64 is not");
}

#[tokio::test]
async fn with_any_proxy_believed_a_hit_only_counts() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    server.call("POST", &format!("{ADMIN}/traps"), Some(&admin.token), json!({ "email": "root@example.com" })).await;
    login_answer(&server, "203.0.113.9", "root@example.com").await;
    assert!(!wait_for_hits(&server, "trap", 1).await[0].blocked, "anybody could name any address (L1)");
    let overview = json(server.call("GET", ADMIN, Some(&admin.token), json!(null)).await).await;
    assert_eq!(overview["warning"], "forwardingUnchecked");

    let server = TestServer::new().await.behind_listed_proxy();
    let admin = server.admin().await;
    let overview = json(server.call("GET", ADMIN, Some(&admin.token), json!(null)).await).await;
    assert_eq!(overview["warning"], Value::Null);
}

#[test]
fn what_a_hit_keeps() {
    assert_eq!(printable("ro\u{202e}ot\u{200b}@exa\u{0}mple.com\u{feff}", 256), "root@example.com");
    assert_eq!(printable("abcdef", 3), "abc");
    let honeypot = Honeypot::default();
    assert!((0..120).all(|_| honeypot.hits.take(0)));
    assert!(!honeypot.hits.take(0), "beyond 120 at once hits are dropped (M4)");
    assert!(honeypot.notices.take("c1".into()) && !honeypot.notices.take("c1".into()));
    assert!(honeypot.notices.take("c2".into()));
}

#[tokio::test]
async fn a_decoy_login_meets_the_real_blocks_and_is_still_counted() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    decoy(&server, &admin).await;
    server.state.store.block_ip("203.0.113.70", "", None, None).await.unwrap();
    server.state.blocks.reload(&server.state.store).await;

    let (status, body) = login_answer(&server, "203.0.113.70", DECOY).await;
    let (unknown_status, unknown) = login_answer(&server, "203.0.113.70", "nobody@example.com").await;
    assert_eq!((status, &body["code"]), (StatusCode::FORBIDDEN, &json!("ip_blocked")));
    assert_eq!((status, body), (unknown_status, unknown), "like any login from there (M2)");
    let hit = wait_for_hits(&server, "decoy", 1).await.remove(0);
    assert_eq!(hit.ip.as_deref(), Some("203.0.113.70"));
    assert!(!hit.blocked);
    decoy_login(&server, "203.0.113.71").await;
}

#[tokio::test]
async fn a_decoy_login_is_throttled_like_a_real_one() {
    let limits =
        crate::Limits { login: crate::limits::Limiter::new(1, Duration::from_secs(3600)), ..crate::Limits::generous() };
    let server = TestServer::new().await.behind_proxy().with_limits(limits);
    let admin = server.admin().await;
    decoy(&server, &admin).await;
    decoy_login(&server, "203.0.113.72").await;
    let (status, body) = login_answer(&server, "203.0.113.72", DECOY).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["message"], "Too many login requests. Wait a minute and try again.");
    wait_for_hits(&server, "decoy", 2).await;
}

#[test]
fn what_a_decoy_may_change() {
    use axum::http::Method;
    for (method, path) in [
        (Method::POST, "/api/accounts/password"),
        (Method::PUT, "/api/two-factor/authenticator"),
        (Method::POST, "/api/two-factor/disable"),
        (Method::POST, "/api/webauthn"),
        (Method::DELETE, "/api/accounts"),
        (Method::POST, "/api/accounts/key-management/rotate-user-account-keys"),
        (Method::POST, "/uwu/v1/keys/recovery"),
    ] {
        assert!(sandbox::is_security(&method, path), "{method} {path}");
    }
    for (method, path) in [
        (Method::POST, "/api/two-factor/get-authenticator"),
        (Method::POST, "/api/webauthn/attestation-options"),
        (Method::GET, "/api/accounts/profile"),
        (Method::POST, "/api/ciphers"),
    ] {
        assert!(!sandbox::is_security(&method, path), "{method} {path}");
    }
    for (method, path) in [
        (Method::POST, "/api/ciphers/import"),
        (Method::PUT, "/api/folders/f1"),
        (Method::GET, "/api/organizations/o1"),
        (Method::POST, "/identity/connect/token"),
        (Method::POST, "/api/accounts/key-management/user-key-id"),
    ] {
        assert!(sandbox::allowed(&method, path), "{method} {path}");
    }
    for (method, path) in [
        (Method::POST, "/api/organizations"),
        (Method::POST, "/api/accounts/register"),
        (Method::POST, "/api/emergency-access/invite"),
        (Method::POST, "/uwu/v1/honeypot/canaries"),
        (Method::POST, "/api/sendsx"),
    ] {
        assert!(!sandbox::allowed(&method, path), "{method} {path}");
    }
}

#[tokio::test]
async fn a_decoy_is_held_in() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    decoy(&server, &admin).await;
    let mails = server.mails().len();
    let token = decoy_login(&server, "203.0.113.80").await;

    // Closed: what would reach others.
    let closed = server.call("POST", "/api/organizations", Some(&token), json!({ "name": "x" })).await;
    assert_eq!(closed.status(), StatusCode::NOT_FOUND);
    assert_eq!(json(closed).await["code"], "feature_off");

    // Folders past the cap, also by import.
    let folders: Vec<Value> = (0..100).map(|i| json!({ "name": format!("2.f{i}|a|b") })).collect();
    let import = json!({ "folders": folders, "ciphers": [], "folderRelationships": [] });
    let refused = server.call("POST", "/api/ciphers/import", Some(&token), import).await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{}", text(refused).await);

    // Files past the sandbox's storage: the real answer, the real limit shown.
    let send = json!({ "type": 1, "key": "2.k|k|k", "name": "2.n|n|n", "file": { "fileName": "2.f|f|f" },
        "fileLength": 3 * 1024 * 1024, "deletionDate": uwulock_store::clock::in_seconds(86_400) });
    let full = server.call("POST", "/api/sends/file/v2", Some(&token), send).await;
    assert_eq!(full.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let full = json(full).await;
    assert_eq!(full["code"], "quota");
    assert!(full["message"].as_str().unwrap().starts_with("Your storage on this server is full ("), "{full}");

    // No mail server and no masked-address servers in there; the real file limit.
    let sandbox = &sandbox::sandbox(&server.state).await.unwrap().state;
    let settings = sandbox.settings();
    assert!(settings.smtp.is_none() && settings.masked.servers.is_empty());
    assert_eq!(settings.max_file_mb, server.state.settings().max_file_mb);
    let verify = server.call("POST", "/api/accounts/verify-email", Some(&token), json!(null)).await;
    assert!(verify.status().is_success() || verify.status().is_client_error());
    assert_eq!(server.mails().len(), mails, "nothing is sent");
}

#[tokio::test]
async fn a_decoy_security_change_brings_back_its_seed() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    decoy(&server, &admin).await;
    let token = decoy_login(&server, "203.0.113.90").await;
    let made = server
        .call(
            "POST",
            "/api/ciphers",
            Some(&token),
            json!({ "type": 2, "name": "2.mine|a|b", "secureNote": { "type": 0 } }),
        )
        .await;
    assert!(made.status().is_success(), "{}", text(made).await);
    let stamp = server
        .call(
            "POST",
            "/api/accounts/security-stamp",
            Some(&token),
            json!({
                "masterPasswordHash": password_hash(DECOY),
            }),
        )
        .await;
    assert!(stamp.status().is_success(), "{}", text(stamp).await);

    let token = decoy_login(&server, "203.0.113.90").await;
    let vault = json(server.call("GET", "/api/sync", Some(&token), json!(null)).await).await;
    assert_eq!(vault["ciphers"].as_array().unwrap().len(), 2, "built again from the seed");
}

#[tokio::test]
async fn a_decoy_send_opens_from_the_sandbox() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    decoy(&server, &admin).await;
    let token = decoy_login(&server, "203.0.113.95").await;
    let send = json!({
        "type": 0, "key": "2.key|key|key", "name": "2.name|name|name",
        "text": { "text": "2.text|text|text", "hidden": false },
        "deletionDate": uwulock_store::clock::in_seconds(86_400), "disabled": false,
    });
    let created = json(server.call("POST", "/api/sends", Some(&token), send).await).await;
    let access_id = created["accessId"].as_str().unwrap().to_string();
    assert!(server.state.store.send_by_id(created["id"].as_str().unwrap()).await.unwrap().is_none());

    let opened = server.call("POST", &format!("/api/sends/access/{access_id}"), None, json!({})).await;
    assert_eq!(opened.status(), StatusCode::OK, "{}", text(opened).await);
    assert_eq!(json(opened).await["text"]["text"], "2.text|text|text");
    let other = server.call("POST", "/api/sends/access/AAAAAAAAAAAAAAAAAAAAAA", None, json!({})).await;
    assert_eq!(other.status(), StatusCode::NOT_FOUND, "the rest stays the real server's");
}

#[tokio::test]
async fn a_decoy_realtime_token_is_the_sandbox_s() {
    let server = TestServer::new().await.behind_proxy();
    let admin = server.admin().await;
    decoy(&server, &admin).await;
    let token = decoy_login(&server, "203.0.113.96").await;
    assert!(sandbox::realtime_state(&server.state, &token).is_some());
    assert!(sandbox::realtime_state(&server.state, &admin.token).is_none());
}
