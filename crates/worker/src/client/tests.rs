use super::*;
use axum::{Json, Router, http::HeaderMap, routing::post};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn token() -> String {
    format!("wrk_{}", "ab".repeat(32))
}

fn identity() -> rcgen::CertifiedKey<rcgen::KeyPair> {
    rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap()
}

async fn with_broker(app: Router, check: impl AsyncFnOnce(WorkerClient)) {
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id = identity();
    let pem = id.cert.pem().into_bytes();
    let client = WorkerClient::new(socket.local_addr().unwrap(), &token(), &pem).unwrap();
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        pem,
        id.signing_key.serialize_pem().into_bytes(),
    )
    .await
    .unwrap();
    let server = axum_server::from_tcp_rustls(socket.into_std().unwrap(), tls).unwrap();
    tokio::select! {
        result = server.serve(app.into_make_service()) => panic!("fixture broker exited: {result:?}"),
        () = check(client) => {}
    }
}

fn claim_body(version: u16) -> Value {
    json!({"claim_token":"fixture-lease","lease_expires_at_ms":1_767_225_900_000_i64,"record":{
        "schema_version":version,"event_id":"evt_0123456789abcdefghij","listener_id":"lsn_0123456789abcdefghij",
        "delivery_id":"submission-17","received_at":"2026-01-01T00:00:00Z",
        "data":{"type":"webhook"},"missing_fields":[],"truncated_fields":[]
    }})
}

#[test]
fn client_requires_a_loopback_port_and_a_complete_worker_credential() {
    let ca = identity().cert.pem().into_bytes();
    for addr in ["127.0.0.1:8788", "[::1]:8788"] {
        assert!(WorkerClient::new(addr.parse().unwrap(), &token(), &ca).is_ok());
        assert!(WorkerClient::new(addr.parse().unwrap(), &token(), b"").is_err());
    }
    for addr in ["192.0.2.1:8788", "0.0.0.0:8788", "[::]:8788", "127.0.0.1:0"] {
        assert!(
            matches!(
                WorkerClient::new(addr.parse().unwrap(), &token(), &ca),
                Err(ClientError::Invalid(_))
            ),
            "{addr}"
        );
    }
    let addr = "127.0.0.1:8788".parse().unwrap();
    for bad in [
        "wrk_short".into(),
        "ab".repeat(32),
        format!("wrk_{}", "zz".repeat(32)),
    ] {
        assert!(matches!(
            WorkerClient::new(addr, &bad, &ca),
            Err(ClientError::Invalid(_))
        ));
    }
}

#[tokio::test]
async fn worker_requests_require_the_provisioned_broker_certificate() {
    let app = Router::new().route("/v1/claims", post(|| async { StatusCode::NO_CONTENT }));
    with_broker(app, async |trusted| {
        let unrelated = identity().cert.pem();
        let other = WorkerClient::new(trusted.addr, &token(), unrelated.as_bytes()).unwrap();
        assert!(matches!(
            other.wait_and_claim(1, 0).await,
            Err(ClientError::Transport(_))
        ));
        assert!(trusted.wait_and_claim(1, 0).await.unwrap().is_none());
    })
    .await;
}

#[tokio::test]
async fn claim_and_ack_use_the_wire_event_identity_and_token() {
    let app = Router::new()
        .route(
            "/v1/claims",
            post(|headers: HeaderMap, Json(args): Json<Value>| async move {
                assert_eq!(
                    headers[header::AUTHORIZATION].to_str().unwrap(),
                    format!("Bearer {}", token())
                );
                assert_eq!(args, json!({"lease_seconds":300,"wait_ms":0}));
                Json(claim_body(1))
            }),
        )
        .route(
            "/v1/acks",
            post(|Json(args): Json<Value>| async move {
                assert_eq!(
                    args,
                    json!({"event_id":"evt_0123456789abcdefghij","claim_token":"fixture-lease"})
                );
                StatusCode::NO_CONTENT
            }),
        )
        .route(
            "/v1/wakes/claims",
            post(|| async { StatusCode::NO_CONTENT }),
        );
    with_broker(app, async |client| {
        let claim = client.wait_and_claim(300, 0).await.unwrap().unwrap();
        assert_eq!(claim.record.delivery_id.as_deref(), Some("submission-17"));
        client.acknowledge(&claim).await.unwrap();
        assert!(client.claim_wake(1, 0).await.unwrap().is_none());
    })
    .await;
}

#[tokio::test]
async fn invalid_claim_bounds_are_not_treated_as_an_empty_queue() {
    let app = Router::new().route("/v1/claims", post(|| async { StatusCode::NO_CONTENT }));
    with_broker(app, async |client| {
        assert!(client.wait_and_claim(1, 30_000).await.unwrap().is_none());
        for (lease, wait) in [(0, 0), (301, 0), (1, 30_001)] {
            assert!(
                matches!(
                    client.wait_and_claim(lease, wait).await,
                    Err(ClientError::Invalid(_))
                ),
                "lease={lease}, wait={wait}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn claims_reject_unknown_record_versions_and_oversized_responses() {
    let mut at_limit = claim_body(1).to_string();
    at_limit.push_str(&" ".repeat(64 * 1024 - at_limit.len()));
    let app = Router::new()
        .route(
            "/v1/claims",
            post(move |Json(args): Json<Value>| async move {
                if args["lease_seconds"] == 1 {
                    at_limit
                } else {
                    at_limit + " "
                }
            }),
        )
        .route("/v1/wakes/claims", post(|| async { Json(claim_body(2)) }));
    with_broker(app, async |client| {
        assert!(client.wait_and_claim(1, 0).await.unwrap().is_some());
        assert!(matches!(
            client.wait_and_claim(2, 0).await,
            Err(ClientError::Invalid(_))
        ));
        assert!(matches!(
            client.claim_wake(1, 0).await,
            Err(ClientError::Invalid(_))
        ));
    })
    .await;
}

#[tokio::test]
async fn client_preserves_actionable_broker_error_categories() {
    let app = Router::new()
        .route(
            "/v1/outbox/messages",
            post(|Json(m): Json<Value>| async move {
                let status = match m["idempotency_key"].as_str().unwrap() {
                    "auth" => StatusCode::UNAUTHORIZED,
                    "grant" => StatusCode::FORBIDDEN,
                    "publish" => {
                        return (
                            StatusCode::CONFLICT,
                            Json(json!({"code":"publish_conflict"})),
                        );
                    }
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                (status, Json(json!({"error":"fixture"})))
            }),
        )
        .route(
            "/v1/acks",
            post(|| async {
                (
                    StatusCode::CONFLICT,
                    Json(json!({"error":"claim is not current"})),
                )
            }),
        );
    with_broker(app, async |client| {
        let publish = async |key: &str| {
            client
                .publish(&PublishRequest {
                    destination: "build@1".into(),
                    idempotency_key: key.into(),
                    fields: Default::default(),
                })
                .await
        };
        assert!(matches!(
            publish("auth").await,
            Err(ClientError::Unauthorized)
        ));
        assert!(matches!(
            publish("grant").await,
            Err(ClientError::PublishForbidden)
        ));
        assert!(matches!(
            publish("publish").await,
            Err(ClientError::PublishConflict)
        ));
        let claim = serde_json::from_value(claim_body(1)).unwrap();
        assert!(matches!(
            client.acknowledge(&claim).await,
            Err(ClientError::LeaseLost)
        ));
        assert!(matches!(
            publish("unavailable").await,
            Err(ClientError::Status(StatusCode::SERVICE_UNAVAILABLE))
        ));
    })
    .await;
}
