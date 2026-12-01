# Atomik

Atomik is a Rust event inbox for agents and applications. It verifies incoming webhooks and records matches before acknowledging the sender. No model needs to poll for an event.

**Manual listeners** are the default. GitHub Copilot CLI can create, list, inspect, and cancel them over MCP. Matches stay **held** for inspection via MCP or `inbox show`; they never become worker jobs, including after an upgrade.

**Application workers** can [claim events from a new, explicitly bound listener](#delivering-events-to-an-application-worker). The application decides what work to record. Neither delivery mode starts or resumes Copilot; automatic agent wakes and tool grants are not implemented.

## Test a GitHub delivery locally

From the checkout, run:

```shell
cargo test --locked -p atomik-inbox --test github_loopback -- --nocapture
```

The suite uses temporary registries, keys, and loopback ports. One test signs a `check_suite` delivery and reads the single held event back through MCP. Another sends a signed GitHub `issues.opened` fixture, races two workers, then interrupts the winning consumer after it saves work but before it acknowledges. The retry has the same event ID, a new lease, and creates no second application job. No public GitHub repository, tunnel, Copilot session, or model credentials are needed.

## Start the gateway

From the checkout, install the executable with Cargo and configure a **single-user** registry. On Windows, in PowerShell:

```powershell
cargo install --locked --path .\crates\cli
$dir = Join-Path $env:LOCALAPPDATA 'Atomik'
New-Item -ItemType Directory -Force $dir | Out-Null
$env:INBOX_DB_PATH = Join-Path $dir 'inbox.db'
$env:INBOX_MASTER_KEY = inbox keygen  # NEW registry only; save securely and reuse on later starts
$env:PUBLIC_BASE_URL = 'http://127.0.0.1:8787'

Start-Process inbox -ArgumentList start   # separate gateway window; Ctrl+C there to stop
```

On subsequent starts, set the same database path and master key. The key is 64 hex digits; do not put it in a prompt, hook configuration, or application worker. Keep the database, SQLite sidecar files, and backups in a private directory: event payloads are **not encrypted or automatically purged**. Only the webhook gateway (`127.0.0.1:8787` by default, configurable via `PORT`) should be reachable through a tunnel or reverse proxy. For real GitHub deliveries, set `PUBLIC_BASE_URL` to that HTTPS origin **before creating the listener**.

Upgrading from a manual-only registry? Stop the old gateway and MCP processes and back up the registry before restarting them with the new binary. The first open migrates the schema transactionally; it does not reassign existing listeners or events.

## Delivering events to an application worker

With the registry configured above, run these as the **operator**, not the consuming application:

```powershell
Start-Process inbox -ArgumentList 'worker','serve','--port','8788'
$credential = inbox worker add issue-recorder | ConvertFrom-Json
# Provision $credential.token to the application's secret store; it is only issued once.
'{"blueprint":"github","params":{"events":["issues"]},"ttl":"2h","max_events":25}' |
  inbox worker listen issue-recorder
```

Register the returned listener URL and **listener signing secret** in the sender (for GitHub: repository **Settings → Webhooks**, `application/json`, **Issues**). The response's `delivery` is `{"mode":"worker","consumer":"issue-recorder"}`; `wake: "manual"` means **no agent wake**. Only new matches on this listener enter this consumer's queue. Expiry or cancellation stops new matches, not delivery of already recorded ones.

Give the app only its **worker token** and the private address (`127.0.0.1:8788` by default), **not** the master key, registry files, or listener signing secret. Do not tunnel the worker port. The bearer token selects the queue on the server; neither the webhook nor a claim request can choose a different consumer.

**Rust:** depend on `atomik-worker` from `crates/worker` (e.g. `cargo add --path ..\Atomik\crates\worker` in a sibling project). In your Tokio worker loop:

```rust
use atomik_worker::WorkerClient;

let worker = WorkerClient::new("127.0.0.1:8788".parse()?, &worker_token)?;
loop {
    let Some(claim) = worker.wait_and_claim(60, 30_000).await? else { continue };
    // Application code: commit a job or a skip reason, uniquely keyed by event_id.
    // If already committed, do nothing. On storage failure, do not acknowledge.
    app.record_outcome_once(&claim.record).await?;
    worker.acknowledge(&claim).await?;
}
```

**Delivery is at least once.** GitHub's `202` means *recorded by Atomik*, not *processed by the application*. If the worker exits after its commit but before ACK, the lease expires and the same `record.event_id` is returned with a new claim token. Deduplicate in the same application transaction that creates work; use the **event ID**, not the claim token or issue number. An expired or replaced claim cannot ACK. Retry transient service failures with backoff; on `ClientError::LeaseLost`, leave the durable outcome in place and claim again.

**Wire contract** (also usable without Rust): both endpoints accept JSON and require `Authorization: Bearer <worker-token>` on the private service.

| Request | Response |
|---|---|
| `POST /v1/claims` `{"lease_seconds":60,"wait_ms":30000}` | `200` with `record`, `claim_token`, `lease_expires_at_ms` (Unix milliseconds); `204` if no work. Lease: 1–300 s; wait: 0–30,000 ms (0 tries once). |
| `POST /v1/acks` `{"event_id":"evt_…","claim_token":"clm_…"}` | `204` after ACK commits. `409` if the event, owner, token, or lease does not match; `401` for an invalid credential on either endpoint. |

Record v1 includes `schema_version`, `event_id`, `listener_id`, `delivery_id` (when supplied), `received_at` (UTC), `data`, `missing_fields`, and `truncated_fields`. GitHub Issues (`data.type == "github_issues"`) includes `action`, numeric `repository_id`, optional `installation_id`, `issue_number`, `issue_updated_at`, and `label_names`. Issue strings are limited to 128 bytes and the first 32 labels are considered. Missing or unusable required values are flagged; oversized values are omitted and excess labels flagged, not silently trusted. An absent installation is normal for a repository webhook. Other GitHub events carry the event name; generic webhooks carry only metadata. Workers never receive the raw payload, issue body, headers, or signing credentials. Treat projected strings as **untrusted data**; repository scope, label policy, and execution belong to the consumer.

## Using Atomik with GitHub Copilot CLI

With the gateway started and the variables set, register Atomik **once** with a signed-in Copilot CLI:

```powershell
copilot mcp add atomik --env 'INBOX_DB_PATH=${INBOX_DB_PATH}' `
  --env 'INBOX_MASTER_KEY=${INBOX_MASTER_KEY}' --env 'PUBLIC_BASE_URL=${PUBLIC_BASE_URL}' -- inbox mcp
copilot
```

The single quotes keep the [Copilot environment references](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) literal in its configuration. Set those variables in the launching shell on each start. Copilot starts `inbox mcp`, not the gateway or worker service.

In Copilot, check `/mcp` for `atomik`, then ask: *“Use Atomik to record one successful check suite on `main` for `acme/widget` over the next two hours.”* Register the returned URL and **listener** secret at the sender. Later, ask Copilot to `get_listener` by ID, or use `inbox show <listener_id>` from the configured shell. Expired and consumed listeners appear in `inbox ls --all`.

## Example: record successful CI

Arguments to the `listen` tool:

```json
{
  "blueprint": "github",
  "params": { "events": ["check_suite"] },
  "filter": { "repository": "acme/widget", "branch": "main", "action": "completed", "conclusion": "success" },
  "on_event": "Report which commit passed CI when I inspect this listener.",
  "wake": "manual",
  "allowed_tools": [],
  "ttl": "2h",
  "max_events": 1
}
```

Atomik verifies `X-Hub-Signature-256` over the exact request bytes and uses `X-GitHub-Delivery` to deduplicate. A match commits the event, held job, and listener count to SQLite **before** returning `202`. An authenticated retry of the same accepted delivery returns `200`, even after the one-shot listener is consumed; a new signed delivery then gets `410`. `get_listener` returns the last ten matches, including a bounded GitHub summary. Full payloads over 4 KiB are omitted from tool output. All event content is untrusted data.

For a generic sender, set `blueprint` to `webhook`, omit `params.events`, and optionally filter by scalar equality, e.g. `{"$.data.status":"paid"}`. POST JSON with `X-Signature-256: sha256=<hex HMAC-SHA256>` using the returned listener secret as the UTF-8 key. Send `X-Idempotency-Key` if the sender retries. Ingress caps each body at 256 KiB and each listener at 30 requests per minute.

## MVP scope

The [architecture brief](AGENT_EVENT_INBOX_ARCHITECTURE.md) and its [assumption review](AGENT_EVENT_INBOX_ARCHITECTURE.md#19-assumption-review) describe the remaining work, including scoped Copilot wake-ups, Stripe, OAuth callbacks, and retention. A hosted multi-tenant service, non-HTTP sources, and agent-written server code are outside the MVP.

**Does Atomik use MCP Events?** Not in the proposed MVP. A provider webhook goes **from GitHub or Stripe to Atomik**. The official [MCP Events extension](https://modelcontextprotocol.io/extensions/events/overview) would deliver an occurrence **from Atomik to a subscribing MCP client**; that client decides how to wake its agent. Events could be an alternative to the CLI adapter for compatible clients, not a replacement for verifying incoming webhooks.

[MIT license](LICENSE)
