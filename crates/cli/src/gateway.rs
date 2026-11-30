use std::{net::Ipv4Addr, time::Duration};

use atomik_core::{Delivery, DeliveryHeaders, Error, MAX_BODY, Registry};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::json;

fn failure(error: Error) -> Response {
    let status = match error {
        Error::NotFound => StatusCode::NOT_FOUND,
        Error::Gone => StatusCode::GONE,
        Error::Invalid(_) => StatusCode::BAD_REQUEST,
        Error::Unauthorized => StatusCode::UNAUTHORIZED,
        Error::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Error::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        Error::Database(_) | Error::Random | Error::Corrupt => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({"error":error.to_string()}))).into_response()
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
) -> Response {
    let operation = tokio::task::spawn_blocking(move || {
        let fields = DeliveryHeaders {
            signature: header(&headers, "x-signature-256")?,
            github_signature: header(&headers, "x-hub-signature-256")?,
            idempotency_key: header(&headers, "x-idempotency-key")?,
            github_delivery: header(&headers, "x-github-delivery")?,
            github_event: header(&headers, "x-github-event")?,
        };
        db.deliver(&id, fields, &body)
    })
    .await;
    match operation {
        Ok(Ok(receipt)) => {
            let code = if matches!(receipt, Delivery::Accepted { .. }) {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            (code, Json(receipt)).into_response()
        }
        Ok(Err(e)) => failure(e),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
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
