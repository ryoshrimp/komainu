//! The HTTP router: Status List Tokens and the Aggregation endpoint (draft-21 §8, §9).

use axum::Router;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{ACCEPT, ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_TYPE, VARY};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::manager::StatusListManager;
use crate::store::ListId;
use crate::token::TokenFormat;

impl StatusListManager {
    /// Routes `GET {base path}/status-lists/{list_id}` (a JWT or CWT chosen by `Accept`) and
    /// `GET {base path}/status-lists` (the Aggregation endpoint).
    ///
    /// Answers 404 for an unknown or malformed `list_id`, 406 for an `Accept` that matches
    /// neither format, 501 when the query has a `time` parameter (history is not kept) and 500
    /// when the store or the signer fails.
    ///
    /// Responses are not compressed. To gzip them, wrap the router in
    /// `tower_http::compression::CompressionLayer`:
    ///
    /// ```text
    /// let app = manager.router().layer(tower_http::compression::CompressionLayer::new());
    /// ```
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        let path = self.base_path();
        Router::new()
            .route(&format!("{path}/status-lists"), get(aggregation))
            .route(&format!("{path}/status-lists/{{list_id}}"), get(list_token))
            .with_state(self.clone())
    }
}

fn cors<T: IntoResponse>(body: T) -> Response {
    let mut res = body.into_response();
    res.headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    res
}

async fn aggregation(State(manager): State<StatusListManager>) -> Response {
    match manager.list_uris().await {
        Ok(uris) => cors((
            [(CONTENT_TYPE, "application/json")],
            serde_json::json!({ "status_lists": uris }).to_string(),
        )),
        Err(e) => internal_error(&e),
    }
}

async fn list_token(
    State(manager): State<StatusListManager>,
    Path(list_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(id) = ListId::parse(&list_id) else {
        return cors(StatusCode::NOT_FOUND);
    };
    if query.as_deref().is_some_and(has_time) {
        return cors(StatusCode::NOT_IMPLEMENTED);
    }
    let Some(format) = negotiate(&headers) else {
        return cors(StatusCode::NOT_ACCEPTABLE);
    };
    match manager.token(&id, format).await {
        Ok(Some(token)) => {
            let max_age = (token.cache_until - manager.now()).whole_seconds().max(0);
            cors((
                [
                    (CONTENT_TYPE, HeaderValue::from_static(format.media_type())),
                    (
                        CACHE_CONTROL,
                        HeaderValue::try_from(format!("max-age={max_age}"))
                            .unwrap_or_else(|_| HeaderValue::from_static("no-store")),
                    ),
                    (VARY, HeaderValue::from_static("Accept")),
                ],
                token.body,
            ))
        }
        Ok(None) => cors(StatusCode::NOT_FOUND),
        Err(e) => internal_error(&e),
    }
}

fn internal_error(e: &crate::StatusListError) -> Response {
    tracing::error!("status list request failed: {e}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// Whether the query has a `time` parameter.
fn has_time(query: &str) -> bool {
    query
        .split('&')
        .any(|p| p == "time" || p.starts_with("time="))
}

/// The format `Accept` asks for: the first acceptable item in the order written; JWT if absent.
fn negotiate(headers: &HeaderMap) -> Option<TokenFormat> {
    let accept = headers
        .get_all(ACCEPT)
        .iter()
        .map(|v| v.to_str().unwrap_or("x/x"))
        .collect::<Vec<_>>()
        .join(",");
    if accept.trim().is_empty() {
        return Some(TokenFormat::Jwt);
    }
    accept.split(',').find_map(|item| {
        let mut parts = item.split(';');
        let media = parts.next()?.trim().to_ascii_lowercase();
        let refused = parts.any(|p| {
            p.trim()
                .to_ascii_lowercase()
                .strip_prefix("q=")
                .and_then(|q| q.trim().parse::<f64>().ok())
                == Some(0.0)
        });
        if refused {
            return None;
        }
        match media.as_str() {
            "application/statuslist+jwt" | "application/*" | "*/*" => Some(TokenFormat::Jwt),
            "application/statuslist+cwt" => Some(TokenFormat::Cwt),
            _ => None,
        }
    })
}
