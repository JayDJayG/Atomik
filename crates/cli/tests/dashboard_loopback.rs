#[allow(dead_code)]
mod common;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use atomik_core::{Delivery, DeliveryHeaders, MasterKey, Registry};
use common::inbox;
use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode, Url, header};
use serde_json::json;
use sha2::Sha256;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Child,
    time::timeout,
};

async fn start_dashboard(dir: &Path, key: &str, port: u16) -> Result<(Child, String, String)> {
    let mut child = inbox(dir, key)
        .args(["dashboard", "--port", &port.to_string()])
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
    let url = Url::parse(origin)?;
    ensure!(
        url.scheme() == "http" && url.host_str().is_some_and(|s| s.ends_with(".localhost")),
        "not a private loopback origin"
    );
    ensure!(token.len() == 64, "invalid session token");
    Ok((child, origin.to_owned(), token.to_owned()))
}

fn client_for(origin: &str, ip: IpAddr) -> Result<Client> {
    let url = Url::parse(origin)?;
    let host = url.host_str().context("missing dashboard host")?;
    let port = url.port_or_known_default().context("missing port")?;
    Ok(Client::builder()
        .no_proxy()
        .resolve(host, (ip, port).into())
        .build()?)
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
    let mut mac = Hmac::<Sha256>::new_from_slice(listener.secret.as_deref().unwrap().as_bytes())?;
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

    let (mut child, origin, token) = start_dashboard(dir.path(), &key, 0).await?;
    let client = client_for(&origin, Ipv4Addr::LOCALHOST.into())?;
    let scenario = async {
        assert_eq!(
            client_for(&origin, Ipv6Addr::LOCALHOST.into())?
                .get(format!("{origin}/api/overview"))
                .header("X-Atomik-Dashboard-Session", &token)
                .send()
                .await?
                .status(),
            StatusCode::OK
        );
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
        assert!(!detail.contains(listener.secret.as_deref().unwrap()));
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

    let port = Url::parse(&origin)?
        .port_or_known_default()
        .context("port")?;
    let (mut restarted, new_origin, new_token) = start_dashboard(dir.path(), &key, port).await?;
    assert_ne!(origin, new_origin);
    assert_ne!(token, new_token);
    let status = client
        .get(format!("{origin}/api/overview"))
        .header("X-Atomik-Dashboard-Session", &new_token)
        .send()
        .await?
        .status();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let status = client_for(&new_origin, Ipv4Addr::LOCALHOST.into())?
        .get(format!("{new_origin}/api/overview"))
        .header("X-Atomik-Dashboard-Session", token)
        .send()
        .await?
        .status();
    restarted.kill().await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    Ok(())
}
