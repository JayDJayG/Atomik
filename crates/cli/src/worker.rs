use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use anyhow::Context;
use atomik_core::{Error, Registry};
use atomik_worker::{
    AckRequest, ClaimRequest, MAX_LEASE_SECONDS, MAX_WAIT_MS, PublishReceipt, PublishRequest,
    ReplyRequest,
};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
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
    claim_from(registry, headers, args, false).await
}

async fn wake_claim(
    State(registry): State<Registry>,
    headers: HeaderMap,
    Json(args): Json<ClaimRequest>,
) -> Result<Response, ApiError> {
    claim_from(registry, headers, args, true).await
}

async fn claim_from(
    registry: Registry,
    headers: HeaderMap,
    args: ClaimRequest,
    wake_only: bool,
) -> Result<Response, ApiError> {
    let token = credential(&headers).map_err(failure)?;
    let queue = Arc::new(blocking(move || registry.authorize_worker(&token)).await?);
    if wake_only && !queue.is_wake_host() {
        return Err(failure(Error::WorkerUnauthorized));
    }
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

async fn begin_wake(
    State(db): State<Registry>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let token = credential(&headers).map_err(failure)?;
    let permit = blocking(move || db.authorize_worker(&token)?.begin_wake(&id)).await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(permit)).into_response())
}

async fn wake_identity(
    State(db): State<Registry>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = credential(&headers).map_err(failure)?;
    let identity = blocking(move || db.authorize_worker(&token)?.wake_identity()).await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(identity)).into_response())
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

async fn publish(
    State(db): State<Registry>,
    headers: HeaderMap,
    Json(body): Json<PublishRequest>,
) -> Result<(StatusCode, Json<PublishReceipt>), ApiError> {
    let token = credential(&headers).map_err(failure)?;
    let r = blocking(move || db.authorize_worker(&token)?.publish(&body)).await?;
    Ok((StatusCode::ACCEPTED, Json(r)))
}

async fn reply(
    State(db): State<Registry>,
    headers: HeaderMap,
    Json(body): Json<ReplyRequest>,
) -> Result<(StatusCode, Json<PublishReceipt>), ApiError> {
    let token = credential(&headers).map_err(failure)?;
    let r = blocking(move || {
        db.authorize_worker(&token)?
            .acknowledge_and_publish(&body.claim, &body.message)
    })
    .await?;
    Ok((StatusCode::ACCEPTED, Json(r)))
}

async fn receipt(
    State(db): State<Registry>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let token = credential(&headers).map_err(failure)?;
    let r = blocking(move || db.authorize_worker(&token)?.outbox_receipt(&id)).await?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(r)).into_response())
}

pub async fn serve(registry: Registry, port: u16) -> anyhow::Result<()> {
    let cert = std::env::var_os("ATOMIK_BROKER_CERT")
        .context("set ATOMIK_BROKER_CERT to the broker certificate chain PEM path")?;
    let key = std::env::var_os("ATOMIK_BROKER_KEY")
        .context("set ATOMIK_BROKER_KEY to the broker private key PEM path")?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
        .await
        .context("loading broker TLS identity")?;
    let socket = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let app = Router::new()
        .route("/v1/claims", post(claim))
        .route("/v1/acks", post(ack))
        .route("/v1/wakes/claims", post(wake_claim))
        .route("/v1/wakes/identity", post(wake_identity))
        .route("/v1/wakes/{id}/begin", post(begin_wake))
        .layer(DefaultBodyLimit::max(2048))
        .merge(
            Router::new()
                .route("/v1/outbox/messages", post(publish))
                .route("/v1/outbox/replies", post(reply))
                .route("/v1/outbox/messages/{id}", get(receipt))
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .with_state(registry);
    eprintln!(
        "Atomik worker service listening on https://{}",
        socket.local_addr()?
    );
    axum_server::from_tcp_rustls(socket.into_std()?, tls)?
        .serve(app.into_make_service())
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn broker_accepts_only_one_bearer_credential() {
        let mut h = HeaderMap::new();
        assert!(matches!(credential(&h), Err(Error::WorkerUnauthorized)));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic fixture"),
        );
        assert!(matches!(credential(&h), Err(Error::WorkerUnauthorized)));
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fixture"),
        );
        assert_eq!(credential(&h).unwrap(), "fixture");
        h.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer other"),
        );
        assert!(matches!(credential(&h), Err(Error::WorkerUnauthorized)));
    }
}
