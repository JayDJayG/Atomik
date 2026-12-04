use std::{
    net::Ipv4Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use super::*;
use crate::gateway;
use atomik_core::{Registry, generate_key};
use axum::{
    Router,
    response::Redirect,
    routing::{any, post},
};
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha2::Sha256;
use tokio::{net::TcpListener, task::JoinHandle};

fn key() -> MasterKey {
    MasterKey::from_hex(&generate_key().unwrap()).unwrap()
}

async fn serve(app: impl FnOnce(u16) -> Router) -> anyhow::Result<(u16, JoinHandle<()>)> {
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = socket.local_addr()?.port();
    let router = app(port);
    let server = tokio::spawn(async move { axum::serve(socket, router).await.unwrap() });
    Ok((port, server))
}

#[tokio::test]
async fn proves_the_file_not_just_the_shared_key_and_keeps_health_public() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("a.db");
    let other = dir.path().join("b.db");
    let key = key();
    let db = Registry::open(&path, key.clone())?;
    Registry::open(&other, key.clone())?;
    let (port, server) = serve(|p| gateway::router(db, p)).await?;
    let http = Client::builder().no_proxy().build()?;
    let origin = format!("http://127.0.0.1:{port}");
    let health = http.get(format!("{origin}/healthz")).send().await?;
    assert!(!health.headers().contains_key(PROOF_HEADER));
    assert_eq!(health.text().await?, "ok");
    let probe = || http.post(format!("{origin}{PROBE_PATH}"));
    let anonymous = probe().body(vec![0; FRAME_LEN]).send().await?;
    assert_eq!(anonymous.status(), StatusCode::NOT_FOUND);
    assert!(!anonymous.headers().contains_key(PROOF_HEADER));
    assert_eq!(
        probe().body(vec![0; FRAME_LEN + 1]).send().await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let alias = dir.path().join(".").join("a.db");
    assert_eq!(
        check(&alias, key.clone(), port, None).await,
        json!({"registry":"current", "gateway":"same_registry", "accepted_signed_event":false})
    );
    assert_eq!(
        check(&other, key, port, None).await,
        json!({"registry":"current", "gateway":"different_registry", "accepted_signed_event":false})
    );
    server.abort();
    Ok(())
}

#[tokio::test]
async fn reports_only_accepted_receipts_even_when_the_gateway_is_down() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("inbox.db");
    let key = key();
    let db = Registry::open(&path, key.clone())?;
    let listener = db.listen(
        serde_json::from_value(
            json!({"blueprint":"webhook","on_event":"observe","filter":{"$.ok":true}}),
        )?,
        "http://localhost",
    )?;
    let id = listener.listener_id.as_str();
    let operator_key = db.setup_secret(id)?;
    let (port, server) = serve(|p| gateway::router(db, p)).await?;
    let http = Client::builder().no_proxy().build()?;
    let post = || http.post(format!("http://127.0.0.1:{port}/l/{id}"));
    assert_eq!(
        post().body("{}").send().await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let signed = |body: &'static str| {
        let mut mac = Hmac::<Sha256>::new_from_slice(operator_key.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        post()
            .header(
                "x-signature-256",
                format!("sha256={}", hex::encode(mac.finalize().into_bytes())),
            )
            .body(body)
    };
    assert_eq!(signed("{}").send().await?.status(), StatusCode::OK); // signed but skipped
    assert_eq!(
        check(&path, key.clone(), port, Some(id)).await["accepted_signed_event"],
        false
    );
    assert_eq!(
        signed(r#"{"ok":true}"#).send().await?.status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(
        check(&path, key.clone(), port, Some("other")).await["accepted_signed_event"],
        false
    );
    assert_eq!(
        check(&path, key.clone(), port, Some(id)).await["accepted_signed_event"],
        true
    );

    server.abort();
    let _ = server.await;
    assert_eq!(
        check(&path, key, port, None).await,
        json!({"registry":"current", "gateway":"unavailable", "accepted_signed_event":true})
    );
    Ok(())
}

#[tokio::test]
async fn never_creates_or_migrates_or_reads_receipts_with_a_wrong_key() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("inbox.db");
    let skipped = |issue: &str| json!({"registry":issue, "gateway":"not_checked", "accepted_signed_event":null});
    assert_eq!(check(&path, key(), 0, None).await, skipped("absent"));
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);

    let master = key();
    Registry::open(&path, master.clone())?;
    assert_eq!(check(&path, key(), 0, None).await, skipped("wrong_key"));
    let raw = Connection::open(&path)?;
    raw.pragma_update(None, "user_version", 4)?;
    assert_eq!(
        check(&path, master, 0, None).await,
        skipped("unsupported_schema")
    );
    assert_eq!(
        raw.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?,
        4
    );
    Ok(())
}

#[tokio::test]
async fn reachable_redirect_is_not_followed_or_treated_as_proof() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("inbox.db");
    let key = key();
    Registry::open(&path, key.clone())?;
    let followed = Arc::new(AtomicBool::new(false));
    let seen = followed.clone();
    let (port, server) = serve(|_| {
        Router::new()
            .route(
                PROBE_PATH,
                post(|| async { Redirect::temporary("/healthz") }),
            )
            .route(
                "/healthz",
                any(move || async move {
                    seen.store(true, Ordering::SeqCst);
                    "ok"
                }),
            )
    })
    .await?;
    assert_eq!(check(&path, key, port, None).await["gateway"], "unverified");
    assert!(!followed.load(Ordering::SeqCst));
    server.abort();
    Ok(())
}
