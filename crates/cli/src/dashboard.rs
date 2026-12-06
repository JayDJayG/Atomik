use std::net::{Ipv4Addr, Ipv6Addr};

use anyhow::Context;
use atomik_core::{ActivityQuery, ConnectionQuery, Dashboard};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

use crate::gateway::{ApiError, blocking};

const SESSION_HEADER: &str = "x-atomik-dashboard-session";
const SESSION_PURPOSE: &[u8] = b"atomik/dashboard/session/v1";

#[derive(Clone)]
struct AppState {
    dashboard: Dashboard,
    host: String,
    origin: String,
    session_key: String,
}

fn mac(key: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key");
    mac.update(SESSION_PURPOSE);
    mac
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(first)
}

fn authenticated(headers: &HeaderMap, key: &str) -> bool {
    let Some(token) = single_header(headers, SESSION_HEADER) else {
        return false;
    };
    let mut bytes = [0; 32];
    token.len() == 64
        && hex::decode_to_slice(token, &mut bytes).is_ok()
        && mac(key).verify_slice(&bytes).is_ok()
}

async fn protect(State(state): State<AppState>, request: Request<Body>, next: Next) -> Response {
    let headers = request.headers();
    let host_ok = single_header(headers, "host") == Some(state.host.as_str());
    let origin_ok = !headers.contains_key(header::ORIGIN)
        || single_header(headers, "origin") == Some(state.origin.as_str());
    let fetch_site_ok = !headers.contains_key("sec-fetch-site")
        || matches!(
            single_header(headers, "sec-fetch-site"),
            Some("same-origin" | "none")
        );
    let authorized =
        !request.uri().path().starts_with("/api/") || authenticated(headers, &state.session_key);
    let mut response = if !host_ok || !origin_ok || !fetch_site_ok {
        StatusCode::FORBIDDEN.into_response()
    } else if !authorized {
        StatusCode::UNAUTHORIZED.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("cross-origin-resource-policy", "same-origin"),
        ("cross-origin-opener-policy", "same-origin"),
        (
            "content-security-policy",
            "default-src 'none'; script-src 'self'; worker-src 'none'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        ),
    ] {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}

async fn index() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        include_str!("dashboard/index.html"),
    )
}

async fn stylesheet() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("dashboard/dashboard.css"),
    )
}

async fn javascript() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("dashboard/dashboard.js"),
    )
}

async fn overview(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    blocking(move || state.dashboard.overview()).await.map(Json)
}

async fn activity(
    State(state): State<AppState>,
    Query(query): Query<ActivityQuery>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || state.dashboard.activity(query))
        .await
        .map(Json)
}

async fn connections(
    State(state): State<AppState>,
    Query(query): Query<ConnectionQuery>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || state.dashboard.connections(query))
        .await
        .map(Json)
}

async fn event(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || state.dashboard.event(&id)).await.map(Json)
}

async fn message(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    blocking(move || state.dashboard.message(&id))
        .await
        .map(Json)
}

async fn shutdown() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        eprintln!("shutdown signal: {error}");
    }
}

pub async fn serve(dashboard: Dashboard, port: u16) -> anyhow::Result<()> {
    let v4 = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let port = v4.local_addr()?.port();
    // Browsers can use either loopback address for .localhost. Own both before
    // printing the link; another local service must not answer for this origin.
    let v6 = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, port))
        .await
        .context("dashboard needs the same port available on IPv4 and IPv6 loopback")?;
    // A previous occupant of the port may have installed a browser service worker.
    // Use a fresh browser origin independent of the bearer, even at a fixed port.
    let mut host = format!("atomik-{}.localhost", &atomik_core::generate_key()?[..32]);
    if port != 80 {
        host.push_str(&format!(":{port}"));
    }
    let session_key = atomik_core::generate_key()?;
    let token = hex::encode(mac(&session_key).finalize().into_bytes());
    let state = AppState {
        dashboard,
        origin: format!("http://{host}"),
        host,
        session_key,
    };
    let app = Router::new()
        .route("/", get(index))
        .route("/assets/dashboard.css", get(stylesheet))
        .route("/assets/dashboard.js", get(javascript))
        .route("/api/overview", get(overview))
        .route("/api/activity", get(activity))
        .route("/api/connections", get(connections))
        .route("/api/events/{id}", get(event))
        .route("/api/messages/{id}", get(message))
        .layer(middleware::from_fn_with_state(state.clone(), protect))
        .with_state(state.clone());
    eprintln!("Atomik dashboard listening on {}/#{token}", state.origin);
    tokio::try_join!(
        axum::serve(v4, app.clone()).with_graceful_shutdown(shutdown()),
        axum::serve(v6, app).with_graceful_shutdown(shutdown()),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_session_requires_a_single_valid_tag_for_this_key() {
        let key = "test-dashboard-key";
        let tag = hex::encode(mac(key).finalize().into_bytes());
        let mut h = HeaderMap::new();
        h.insert(SESSION_HEADER, tag.parse().unwrap());
        assert!(authenticated(&h, key));
        assert!(!authenticated(&h, "other-key"));
        h.append(SESSION_HEADER, tag.parse().unwrap());
        assert!(!authenticated(&h, key));
        for invalid in [&tag[..62], &"zz".repeat(32)] {
            h.insert(SESSION_HEADER, invalid.parse().unwrap());
            assert!(!authenticated(&h, key));
        }
    }
}
