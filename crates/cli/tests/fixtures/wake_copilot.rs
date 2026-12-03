// Native test double: exercises the real adapter's argv, environment and output
// on Windows and Unix without an account, model request, shell or live session.
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.windows(2).any(|p| p == ["--available-tools", "shell"]));
    assert!(args.windows(2).any(|p| p == ["--excluded-tools", "shell"]));
    assert!(
        !args
            .iter()
            .any(|a| a.starts_with("--allow") || a.starts_with("--resume"))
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
    let prompt = args.last().unwrap();
    assert!(prompt.contains("State which repository and commit passed the build."));
    assert!(prompt.contains(r#""commit":"abc123""#));
    assert!(!prompt.contains("PRIVATE_FIXTURE_NOTE"));
    println!("Passed: example/widget at abc123.");
}
