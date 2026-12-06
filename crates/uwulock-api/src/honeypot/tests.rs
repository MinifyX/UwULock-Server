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
    let server = TestServer::new().await.behind_proxy();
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
    let server = TestServer::new().await.behind_proxy();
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
    assert_eq!(notices.iter().filter(|notice| notice.kind == "canaryTriggered").count(), 2);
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
