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
