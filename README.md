# Atomik

Atomik gives agents and applications an inbox for signed webhooks and an outbox for messages to destinations you approve. An agent creates a short-lived listener and ends its turn instead of polling a service. Atomik's Rust gateway stays online, verifies each delivery, and records matches in SQLite.

**New to Atomik? [Catch your first event](GETTING_STARTED.md).** Start with a local demo that needs no credentials, then catch a real GitHub issue with an agent or just the CLI. The guide also shows how to write a blueprint for a service you trust.

## Example: wait for CI without polling

> Record the next successful GitHub check suite on `main` in `example/widget` within two hours.

1. Copilot CLI calls Atomik's `listen` tool over the Model Context Protocol (MCP). You register the returned URL and listener signing secret in GitHub.
2. The gateway checks the signature, repository, branch, and result. A failed check doesn't count. Atomik records the first success and closes the listener; if none arrives, it expires after two hours.
3. Later, ask Copilot which commit passed, or run `inbox show <listener_id>`.

That listener is manual: it saves the event without waking Copilot. To [wake an always-on agent](USAGE.md#wake-an-always-on-agent), bind a **new** listener to an operator-approved task and source blueprint. The host can pick up the event after a restart and launch a fresh, tool-free Copilot run. No chat needs to stay open. To continue the exact conversation that registered a listener instead, use [trusted session resumption](USAGE.md#resume-the-originating-copilot-conversation); resumed runs also have no tools.

## Connect services you trust

GitHub and generic signed webhooks are built in. For another service that signs JSON with HMAC-SHA256, you can [write and install a versioned blueprint](USAGE.md#install-a-blueprint-for-a-trusted-service) without changing Rust. The [build example](examples/blueprints/build.json) accepts only passing builds from one repository and keeps three payload fields: `repository`, `commit`, and `passed`. An agent can filter those events further, but can't change or install blueprints.

If an application should act on a match, [bind a new listener to its worker](USAGE.md#delivering-events-to-an-application-worker). A worker can receive the same event twice, so it uses the event ID to avoid repeating work. To send a signed build result to a status service, it needs a [separate outbox grant for that destination](USAGE.md#publishing-through-the-outbox).

## See your event activity

Run `inbox dashboard` with your existing registry configured, then open the private link it prints. The read-only dashboard shows listeners, source blueprints, destinations, audit activity, worker handoffs, and outbound message states. [Dashboard setup and limitations](USAGE.md#observe-events-in-the-dashboard).

## Try it locally

From the checkout with Rust and Cargo installed:

```shell
cargo test --locked -p atomik-inbox --test github_loopback -- --nocapture
```

Look for `get_listener: one held event for commit` followed by the commit SHA. The demo uses a mock GitHub sender and temporary registry; no account, public URL, or model credentials are needed.

For a real delivery, [start the gateway](USAGE.md#start-the-gateway) and [connect Copilot CLI](USAGE.md#using-atomik-with-github-copilot-cli).

## Run the tests

```shell
cargo test --locked --workspace
cargo test --locked -p atomik-worker --no-default-features
node --test crates/cli/tests/*.test.mjs
```

The workspace suite uses temporary registries and local fixtures. The second command checks the worker wire types without the HTTP client. Dashboard script tests use Node's built-in test runner and need no browser or npm install. The optional real-Copilot compatibility test is ignored by default.

[MIT license](LICENSE)
