use std::{net::Ipv4Addr, time::Duration};

use atomik_core::{Delivery, Error, MAX_BODY, Registry, diagnostic::FRAME_LEN};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};

pub(crate) type ApiError = (StatusCode, Json<Value>);

pub(crate) fn failure(error: Error) -> ApiError {
    let status = match error {
        Error::NotFound | Error::MessageNotFound => StatusCode::NOT_FOUND,
        Error::Gone | Error::WakeDisabled | Error::WakeBudgetExhausted => StatusCode::GONE,
        Error::Invalid(_) => StatusCode::BAD_REQUEST,
        Error::Unauthorized | Error::WorkerUnauthorized => StatusCode::UNAUTHORIZED,
        Error::InvalidClaim | Error::PublishConflict => StatusCode::CONFLICT,
        Error::PublishForbidden => StatusCode::FORBIDDEN,
        Error::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        Error::RateLimited | Error::OutboxFull => StatusCode::TOO_MANY_REQUESTS,
        Error::CredentialUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        Error::Database(_) | Error::Random | Error::Corrupt => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let mut body = json!({"error":error.to_string()});
    if matches!(error, Error::PublishConflict) {
        body["code"] = json!("publish_conflict");
    } else if matches!(error, Error::WakeDisabled) {
        body["code"] = json!("wake_profile_disabled");
    } else if matches!(error, Error::WakeBudgetExhausted) {
        body["code"] = json!("wake_budget_exhausted");
    }
    (status, Json(body))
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
    let receipt =
        blocking(move || db.deliver_with_headers(&id, |name| header(&headers, name), &body))
            .await?;
    let code = if matches!(receipt, Delivery::Accepted { .. }) {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((code, Json(receipt)))
}

async fn registry_probe(
    State((db, port)): State<(Registry, u16)>,
    body: Bytes,
) -> Result<impl IntoResponse, StatusCode> {
    let request: [u8; FRAME_LEN] = body
        .as_ref()
        .try_into()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let proof = tokio::task::spawn_blocking(move || db.answer_probe(port, &request))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok((
        StatusCode::NO_CONTENT,
        [
            ("cache-control", "no-store".to_owned()),
            (crate::doctor::PROOF_HEADER, hex::encode(proof)),
        ],
    ))
}

pub(crate) fn router(registry: Registry, port: u16) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            crate::doctor::PROBE_PATH,
            post(registry_probe)
                .layer(DefaultBodyLimit::max(FRAME_LEN))
                .with_state((registry.clone(), port)),
        )
        .route("/l/{id}", post(deliver))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(registry)
}

pub async fn serve(registry: Registry, port: u16) -> anyhow::Result<()> {
    let socket = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let app = router(registry.clone(), socket.local_addr()?.port());
    eprintln!(
        "Atomik gateway listening on http://{}",
        socket.local_addr()?
    );
    let sweep = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        let mut last_missing = Vec::new();
        loop {
            interval.tick().await;
            let db = registry.clone();
            match tokio::task::spawn_blocking(move || {
                db.expire()?;
                db.unconfigured_sources()
            })
            .await
            {
                Ok(Ok(missing)) if missing != last_missing => {
                    if missing.is_empty() {
                        eprintln!("Atomik: all enabled source signing keys are configured");
                    } else {
                        eprintln!(
                            "Atomik: missing or invalid gateway signing keys for: {}",
                            missing.join(", ")
                        );
                    }
                    last_missing = missing;
                }
                Ok(Ok(_)) => {}
                _ => eprintln!("Atomik: gateway maintenance check failed"),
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn optional_delivery_headers_distinguish_absence_from_ambiguous_values() {
        let mut h = HeaderMap::new();
        let name = "x-idempotency-key";
        assert_eq!(header(&h, name).unwrap(), None);
        h.insert(name, HeaderValue::from_static("run-10"));
        assert_eq!(header(&h, name).unwrap(), Some("run-10"));
        h.append(name, HeaderValue::from_static("run-10"));
        assert!(matches!(header(&h, name), Err(Error::Invalid(_))));
        h.insert(name, HeaderValue::from_bytes(&[0xff]).unwrap());
        assert!(matches!(header(&h, name), Err(Error::Invalid(_))));
    }

    #[test]
    fn conflicts_distinguish_a_lost_lease_from_a_changed_publication() {
        let (status, Json(lease)) = failure(Error::InvalidClaim);
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, Json(publish)) = failure(Error::PublishConflict);
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(publish["code"], "publish_conflict");
        assert_ne!(lease["code"], publish["code"]);
    }
}
