use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use atomik_core::{Error, Registry};
use atomik_worker::{AckRequest, ClaimRequest, MAX_LEASE_SECONDS, MAX_WAIT_MS};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use tokio::time::{Instant, sleep_until};

use crate::gateway::{ApiError, blocking, failure};

fn credential(headers: &HeaderMap) -> atomik_core::Result<String> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if values.next().is_some() {
        return Err(Error::WorkerUnauthorized);
    }
    token.map(str::to_owned).ok_or(Error::WorkerUnauthorized)
}

async fn claim(
    State(registry): State<Registry>,
    headers: HeaderMap,
    Json(args): Json<ClaimRequest>,
) -> Result<Response, ApiError> {
    let token = credential(&headers).map_err(failure)?;
    let queue = Arc::new(blocking(move || registry.authorize_worker(&token)).await?);
    if args.wait_ms > MAX_WAIT_MS || !(1..=MAX_LEASE_SECONDS).contains(&args.lease_seconds) {
        return Err(failure(Error::Invalid(
            "lease must be 1..=300s; wait must be 0..=30000ms",
        )));
    }
    let deadline = Instant::now() + Duration::from_millis(args.wait_ms.into());
    loop {
        let scoped = Arc::clone(&queue);
        if let Some(claim) = blocking(move || scoped.try_claim(args.lease_seconds)).await? {
            return Ok(([(header::CACHE_CONTROL, "no-store")], Json(claim)).into_response());
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        // The gateway may be a separate process. SQLite is the shared source of truth.
        sleep_until(deadline.min(now + Duration::from_millis(200))).await;
    }
}

async fn ack(
    State(registry): State<Registry>,
    headers: HeaderMap,
    Json(args): Json<AckRequest>,
) -> Result<StatusCode, ApiError> {
    let token = credential(&headers).map_err(failure)?;
    blocking(move || {
        registry
            .authorize_worker(&token)?
            .acknowledge(&args.event_id, &args.claim_token)
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn serve(registry: Registry, port: u16) -> anyhow::Result<()> {
    let socket = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let app = Router::new()
        .route("/v1/claims", post(claim))
        .route("/v1/acks", post(ack))
        .layer(DefaultBodyLimit::max(2048))
        .with_state(registry);
    eprintln!(
        "Atomik worker service listening on http://{}",
        socket.local_addr()?
    );
    axum::serve(socket, app).await?;
    Ok(())
}
