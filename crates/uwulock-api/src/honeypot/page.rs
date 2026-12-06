//! A link canary's page, `/r/<token>` (docs/uwu-api.md §25.4): a plain sign-in page, the same for
//! every token of a canary's form. Only a real canary's token makes a hit.

use super::{canary_hit, from_elsewhere, hit, printable};
use crate::identity::{LoginClient, TokenForm};
use crate::{AppState, Feature};
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;

/// A canary's token: 32 characters of base64url. A file request's link is shorter.
fn is_canary_token(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// A file request's page, unless the path is a canary's.
pub(crate) async fn page(State(state): State<AppState>, Path(token): Path<String>, request: Request) -> Response {
    if !is_canary_token(&token) {
        return crate::web::app(State(state), request.headers().clone()).await;
    }
    answer(&state, &token, request, "opened", false).await
}

pub(crate) async fn submitted(State(state): State<AppState>, Path(token): Path<String>, request: Request) -> Response {
    if !is_canary_token(&token) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    answer(&state, &token, request, "submitted", true).await
}

async fn answer(state: &AppState, token: &str, request: Request, event: &str, form: bool) -> Response {
    if !state.feature(Feature::Honeypot) {
        return crate::errors::not_found().await.into_response();
    }
    let (parts, body) = request.into_parts();
    let german = is_german(&parts.headers);
    // Only the username is read; the password field never is.
    let username = if form {
        {
            let bytes: Bytes = axum::body::to_bytes(body, 64 * 1024).await.unwrap_or_default();
            url::form_urlencoded::parse(&bytes)
                .find(|(key, _)| key == "username")
                .map(|(_, value)| printable(&value, 200))
        }
    } else {
        None
    };
    let ip = crate::auth::client_ip(&parts, &state.config);
    // Opening the page never blocks (a link anybody may be sent); the form blocks only when sent
    // from this page itself, not from another site's (H1, H2).
    let blockable = form && !from_elsewhere(state, &parts.headers);
    if state.honeypot.pages.check(ip) {
        let (state, token, event) = (state.clone(), token.to_string(), event.to_string());
        let client = LoginClient::new(&parts.headers, &TokenForm::new(HashMap::new()));
        tokio::spawn(async move {
            match state.store.honeypot_canary_by_token(crate::auth::sha256(token.as_bytes())).await {
                Ok(Some(canary)) if canary.kind == "link" => {
                    let found = hit("canary", &event, &canary.id, client, username);
                    canary_hit(&state, &canary, found, ip, blockable).await;
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "a canary could not be read"),
            }
        });
    }
    let mut response = html(german, form).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
}

/// German when the browser's first language is German, else English.
fn is_german(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .is_some_and(|first| first.trim().to_ascii_lowercase().starts_with("de"))
}

fn html(german: bool, wrong: bool) -> String {
    let (lang, title, email, password, button, error) = if german {
        ("de", "Anmelden", "E-Mail-Adresse", "Passwort", "Anmelden", "E-Mail-Adresse oder Passwort ist falsch.")
    } else {
        ("en", "Sign in", "Email address", "Password", "Sign in", "Wrong email or password.")
    };
    let error = if wrong { format!(r#"<p class="error" role="alert">{error}</p>"#) } else { String::new() };
    format!(
        r#"<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{title}</title>
<style>
:root {{ color-scheme: light dark; font-family: system-ui, sans-serif; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; background: Canvas; color: CanvasText; }}
main {{ width: min(22rem, 100% - 2rem); }}
h1 {{ font-size: 1.5rem; margin: 0 0 1.25rem; }}
label {{ display: block; margin: 0.75rem 0 0.25rem; font-weight: 600; }}
input {{ box-sizing: border-box; width: 100%; padding: 0.6rem; font: inherit; border: 1px solid GrayText; border-radius: 0.375rem; }}
button {{ margin-top: 1.25rem; width: 100%; padding: 0.65rem; font: inherit; font-weight: 600; border: 0; border-radius: 0.375rem; background: #1d4ed8; color: #fff; cursor: pointer; }}
button:focus-visible, input:focus-visible {{ outline: 2px solid #1d4ed8; outline-offset: 2px; }}
.error {{ color: #b91c1c; font-weight: 600; }}
@media (prefers-color-scheme: dark) {{ .error {{ color: #fca5a5; }} }}
</style>
</head>
<body>
<main>
<h1>{title}</h1>
{error}<form method="post">
<label for="username">{email}</label>
<input type="email" id="username" name="username" autocomplete="username" spellcheck="false" required>
<label for="password">{password}</label>
<input type="password" id="password" name="password" autocomplete="current-password" enterkeyhint="done" required>
<button type="submit">{button}</button>
</form>
</main>
</body>
</html>
"#
    )
}
