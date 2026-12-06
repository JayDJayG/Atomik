// Native test double: exercises the real adapter's argv, environment and output
// on Windows and Unix without an account, model request, shell or live session.
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "--mcp-probe") {
        std::fs::write(&args[1], "configured MCP started").unwrap();
        return;
    }
    if let Some(pair) = args.windows(2).find(|p| p[0] == "--session-id") {
        let id = &pair[1];
        let config = &args.windows(2).find(|p| p[0] == "--additional-mcp-config").unwrap()[1];
        assert!(config.contains(&format!(r#""args":["mcp","--session-id","{id}"]"#)));
        let home = std::path::PathBuf::from(std::env::var_os("COPILOT_HOME").unwrap());
        let lock = std::fs::File::open(home.join(format!(".atomik-{id}.lock"))).unwrap();
        assert!(lock.try_lock().is_err());
        println!(r#"{{"session_id":"{id}"}}"#);
        return;
    }
    assert!(args.windows(2).any(|p| p == ["--available-tools", "shell"]));
    assert!(args.windows(2).any(|p| p == ["--excluded-tools", "shell"]));
    assert!(
        !args
            .iter()
            .any(|a| a.starts_with("--allow") || a == "--continue")
    );
    assert_eq!(
        std::env::var("COPILOT_GITHUB_TOKEN").unwrap(),
        "fixture-only"
    );
    for name in [
        "INBOX_MASTER_KEY",
        "INBOX_BLUEPRINT_SECRET_BUILD",
        "ATOMIK_WAKE_TOKEN",
        "ATOMIK_COPILOT_TOKEN",
    ] {
        assert!(std::env::var_os(name).is_none());
    }
    let prompt = &args.windows(2).find(|p| p[0] == "-p").unwrap()[1];
    assert!(prompt.contains("State which repository and commit passed the build."));
    assert!(prompt.contains(r#""commit":"abc123""#));
    assert!(!prompt.contains("PRIVATE_FIXTURE_NOTE"));
    if let Some(pair) = args.windows(2).find(|p| p[0] == "--resume") {
        assert!(!args.iter().any(|a| a == "--trust-folder"));
        let home = std::path::PathBuf::from(std::env::var_os("COPILOT_HOME").unwrap());
        assert!(home.join("session-state").join(&pair[1]).join("events.jsonl").is_file());
        println!("Resumed: {}", pair[1]);
    } else {
        println!("Passed: example/widget at abc123.");
    }
}
