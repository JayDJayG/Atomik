#[allow(dead_code)]
mod common;

use std::{path::Path, process::Stdio, time::Duration};

use anyhow::{Context, Result, ensure};
use atomik_core::{Delivery, DeliveryHeaders, MasterKey, Registry};
use common::inbox;
use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode, header};
use serde_json::json;
use sha2::Sha256;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Child,
    time::timeout,
};

async fn start_dashboard(dir: &Path, key: &str) -> Result<(Child, String, String)> {
    let mut child = inbox(dir, key)
        .args(["dashboard", "--port", "0"])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut lines =
        BufReader::new(child.stderr.take().context("missing dashboard stderr")?).lines();
    let line = timeout(Duration::from_secs(10), lines.next_line())
        .await??
        .context("dashboard exited before binding")?;
    let link = line
        .strip_prefix("Atomik dashboard listening on ")
        .context("missing dashboard launch link")?;
    let (origin, token) = link.split_once("/#").context("missing session token")?;
    ensure!(origin.starts_with("http://127.0.0.1:"), "not loopback");
    ensure!(token.len() == 64, "invalid session token");
    Ok((child, origin.to_owned(), token.to_owned()))
}

#[tokio::test]
async fn dashboard_is_read_only_session_scoped_and_rejects_cross_origin_requests() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = atomik_core::generate_key()?;
    let db = Registry::open(dir.path().join("inbox.db"), MasterKey::from_hex(&key)?)?;
    let listener = db.listen(
        serde_json::from_value(json!({"blueprint":"webhook","on_event":"Inspect"}))?,
        "http://localhost",
    )?;
    let body = br#"{"private_payload":"not-for-the-dashboard"}"#;
    let operator_key = db.setup_secret(&listener.listener_id)?;
    let mut mac = Hmac::<Sha256>::new_from_slice(operator_key.as_bytes())?;
    mac.update(body);
    let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let Delivery::Accepted { event_id } = db.deliver(
        &listener.listener_id,
        DeliveryHeaders {
            signature: Some(&signature),
            ..Default::default()
        },
        body,
    )?
    else {
        anyhow::bail!("event was not accepted")
    };

    let client = Client::builder().no_proxy().build()?;
    let (mut child, origin, token) = start_dashboard(dir.path(), &key).await?;
    let scenario = async {
        let response = client.get(format!("{origin}/")).send().await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(
            response.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()?
                .contains("frame-ancestors 'none'")
        );
        let html = response.text().await?;
        assert!(html.contains("The whole story"));
        assert!(!html.contains(&token));

        assert_eq!(
            client
                .get(format!("{origin}/api/overview"))
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(format!("{origin}/api/overview"))
                .header("X-Atomik-Dashboard-Session", "0".repeat(64))
                .send()
                .await?
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for (name, value) in [
            ("Host", "attacker.example"),
            ("Origin", "https://attacker.example"),
            ("Sec-Fetch-Site", "cross-site"),
        ] {
            let response = client
                .get(format!("{origin}/api/overview"))
                .header("X-Atomik-Dashboard-Session", &token)
                .header(name, value)
                .send()
                .await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
        }

        let response = client
            .get(format!("{origin}/api/overview"))
            .header("X-Atomik-Dashboard-Session", &token)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let overview: serde_json::Value = serde_json::from_slice(&response.bytes().await?)?;
        assert_eq!(overview["events"], 1);
        let response = client
            .get(format!("{origin}/api/events/{event_id}"))
            .header("X-Atomik-Dashboard-Session", &token)
            .send()
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        let detail = response.text().await?;
        assert!(detail.contains(&event_id));
        assert!(!detail.contains("not-for-the-dashboard"));
        assert!(!detail.contains(&operator_key));
        assert!(!detail.contains(&key));
        assert_eq!(
            client
                .post(format!("{origin}/api/overview"))
                .header("X-Atomik-Dashboard-Session", &token)
                .send()
                .await?
                .status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
        Ok::<(), anyhow::Error>(())
    };
    let result = timeout(Duration::from_secs(30), scenario).await;
    child.kill().await?;
    result.context("dashboard test timed out")??;

    let (mut restarted, new_origin, new_token) = start_dashboard(dir.path(), &key).await?;
    assert_ne!(token, new_token);
    let status = client
        .get(format!("{new_origin}/api/overview"))
        .header("X-Atomik-Dashboard-Session", token)
        .send()
        .await?
        .status();
    restarted.kill().await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}
