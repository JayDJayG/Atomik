use std::{net::Ipv4Addr, time::Duration};

use atomik_core::{Delivery, DeliveryHeaders, Error, MAX_BODY, Registry};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde_json::{Value, json};

pub(crate) type ApiError = (StatusCode, Json<Value>);

pub(crate) fn failure(error: Error) -> ApiError {
    let status = match error {
        Error::NotFound => StatusCode::NOT_FOUND,
        Error::Gone => StatusCode::GONE,
        Error::Invalid(_) => StatusCode::BAD_REQUEST,
        Error::Unauthorized | Error::WorkerUnauthorized => StatusCode::UNAUTHORIZED,
        Error::InvalidClaim => StatusCode::CONFLICT,
        Error::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Error::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        Error::Database(_) | Error::Random | Error::Corrupt => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({"error":error.to_string()})))
}

pub(crate) async fn blocking<T: Send + 'static>(
    op: impl FnOnce() -> atomik_core::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(op)
        .await
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error":"registry task failed"})),
            )
        })?
        .map_err(failure)
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> atomik_core::Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(Error::Invalid("duplicate delivery header"));
    }
    first
        .map(|v| {
            v.to_str()
                .map_err(|_| Error::Invalid("invalid delivery header"))
        })
        .transpose()
}

async fn deliver(
    State(db): State<Registry>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Delivery>), ApiError> {
    let receipt = blocking(move || {
        let fields = DeliveryHeaders {
            signature: header(&headers, "x-signature-256")?,
            github_signature: header(&headers, "x-hub-signature-256")?,
            idempotency_key: header(&headers, "x-idempotency-key")?,
            github_delivery: header(&headers, "x-github-delivery")?,
            github_event: header(&headers, "x-github-event")?,
        };
        db.deliver(&id, fields, &body)
    })
    .await?;
    let code = if matches!(receipt, Delivery::Accepted { .. }) {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((code, Json(receipt)))
}

pub async fn serve(registry: Registry, port: u16) -> anyhow::Result<()> {
    let socket = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/l/{id}", post(deliver))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(registry.clone());
    eprintln!(
        "Atomik gateway listening on http://{}",
        socket.local_addr()?
    );
    let sweep = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let db = registry.clone();
            if !matches!(
                tokio::task::spawn_blocking(move || db.expire()).await,
                Ok(Ok(_))
            ) {
                eprintln!("Atomik: listener expiry sweep failed");
            }
        }
    });
    let result = axum::serve(socket, app)
        .with_graceful_shutdown(async {
            if let Err(e) = tokio::signal::ctrl_c().await {
                eprintln!("shutdown signal: {e}");
            }
        })
        .await;
    sweep.abort();
    Ok(result?)
}
