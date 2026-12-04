use std::{io::IsTerminal, net::Ipv4Addr, time::Duration};

use anyhow::{Result, ensure};
use atomik_core::{Dashboard, MasterKey, Registry, generate_key};
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

pub(super) async fn run(once: bool) -> Result<()> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("atomik-demo-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder.tempdir()?;
    let path = dir.path().join("demo.db");
    let key = MasterKey::from_hex(&generate_key()?)?;
    let db = Registry::open(&path, key.clone())?;
    let socket = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let origin = format!("http://{}", socket.local_addr()?);
    let registered = db.listen(serde_json::from_value(json!({
        "blueprint":"github","params":{"events":["issues"]},
        "filter":{"repository":"example/widget","action":"opened"},"on_event":"Which issue opened?"
    }))?, &origin)?;
    let app = super::gateway::router(db.clone(), socket.local_addr()?.port());
    let server = tokio::spawn(axum::serve(socket, app).into_future());
    let result = async {
        let body = br#"{"action":"opened","repository":{"full_name":"example/widget"},"issue":{"number":42}}"#;
        let mut mac = Hmac::<Sha256>::new_from_slice(db.setup_secret(&registered.listener_id)?.as_bytes())?;
        mac.update(body);
        let response = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)).build()?
            .post(&registered.url)
            .header("Content-Type","application/json")
            .header("X-GitHub-Event","issues")
            .header("X-GitHub-Delivery","local-demo-42")
            .header("X-Hub-Signature-256",format!("sha256={}",hex::encode(mac.finalize().into_bytes())))
            .body(body.as_slice()).send().await?;
        ensure!(response.status() == 202, "local fixture did not receive a 202: {}", response.status());
        let receipt: Value = serde_json::from_slice(&response.bytes().await?)?;
        let saved = db.get(&registered.listener_id)?;
        ensure!(receipt["event_id"].is_string() && receipt["event_id"] == saved["events"][0]["event_id"], "receipt did not identify a stored event");
        Ok::<_,anyhow::Error>(saved)
    }.await;
    server.abort();
    let _ = server.await;
    println!("{}", serde_json::to_string_pretty(&result?)?);
    if !once && std::io::stdout().is_terminal() {
        eprintln!(
            "Issue #42 was recorded. Open the private link below to inspect this demo. Ctrl+C closes the dashboard and removes only its temporary registry."
        );
        super::dashboard::serve(Dashboard::open(&path, key)?, 0).await?;
    }
    dir.close()?;
    Ok(())
}
