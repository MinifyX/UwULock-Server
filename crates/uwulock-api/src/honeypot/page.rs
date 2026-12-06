//! A link canary's page, `/r/<token>` (docs/uwu-api.md §25.4).

use crate::AppState;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

/// A file request's page, unless the path is a canary's.
pub(crate) async fn page(State(state): State<AppState>, Path(_token): Path<String>, headers: HeaderMap) -> Response {
    crate::web::app(State(state), headers).await
}

pub(crate) async fn submitted(Path(_token): Path<String>) -> Response {
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}
