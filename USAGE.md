# Atomik operator guide

Setting up your first listener? [Catch your first event](GETTING_STARTED.md) walks through a local demo and a real delivery, with or without an agent.

Start the gateway, then choose who receives new matches: [inspect them in Copilot CLI](#using-atomik-with-github-copilot-cli) or [bind a listener to an application worker](#delivering-events-to-an-application-worker). To connect your own services, [install a source blueprint](#install-a-blueprint-for-a-trusted-service) for incoming events or [grant a worker an outbox destination](#publishing-through-the-outbox) for outgoing messages.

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

Before upgrading, stop processes using the registry and back it up. The first open migrates the schema transactionally; it does not reassign existing listeners or events.

`INBOX_DB_PATH` must be absolute in every terminal. If you previously relied on the working directory default, point it to your existing `inbox.db` and reuse its key. `inbox doctor [listener_id]` checks that file without creating or migrating it, probes the local `PORT` (default 8787), and reports accepted signed-event evidence independently. `same_registry` means a gateway using the same key and canonical local path responded; `different_registry`, `unverified` and `unavailable` are not ready. An old receipt does not prove the gateway or tunnel is online today. If using a custom `PORT`, pass it to the MCP process as well.

If only the public hostname changes, an active listener on the same registry keeps its `/l/<listener_id>` path and signing secret. Update the existing provider hook, then configure the new origin for future registrations. [Tunnel recovery and redelivery](GETTING_STARTED.md#if-nothing-shows-up).

## Observe events in the dashboard

With the same `INBOX_DB_PATH` and `INBOX_MASTER_KEY` configured, run:

```powershell
inbox dashboard
```

Open the printed link in a browser. The dashboard binds only to `127.0.0.1`, chooses an available port by default, and opens an existing, current registry **read-only**. If the registry has not been initialized or needs migration, open it first with another operator command. To choose a local port, use `inbox dashboard --port 8789`. The dashboard does not start the gateway, broker, sender, or agent host.

The launch link contains a temporary bearer credential after `#`: **do not share it**. Each dashboard start creates a new credential. The browser removes it from the address bar and keeps it in that tab's session storage for reloads. Reopen the latest link after restarting the dashboard. Do not tunnel or reverse-proxy the dashboard; protect the registry files and the operator's terminal and browser session from other users on the machine. The master key, signing secrets, raw payloads, and outbound message bodies are never sent to the dashboard.

Use **Overview** for current counts and recorded issues; **Activity** to filter and page through listener audit entries and outbound messages; and **Connections** to inspect listener routes and filters, source verification and projection rules, destinations, and worker publish grants. Select an event to see its linked audit entries and any reply recorded with it. Event summaries are untrusted data.

The dashboard reports registry evidence, not service connectivity: an active listener does not prove the gateway is running, and an enabled destination does not prove it is reachable. A worker ACK means it accepted responsibility, not that its work completed. An outbound **Accepted** state means the endpoint returned 2xx, not that downstream work completed. Outbound entries are ordered by enqueue time and show the latest outcome, not individual attempt timestamps. Entries sharing a one-second timestamp may appear in arbitrary order. For the last recorded delivery attempt on a listener, the agent can call `last_delivery`: its outcome and redacted reason distinguish a match, skip, rejection, duplicate, or no recorded request. Older records may have an unknown cause. Email and SMS integrations are not yet supported.

## Using Atomik with GitHub Copilot CLI

With the gateway started and the variables set, register Atomik **once** with a signed-in Copilot CLI:

```powershell
copilot mcp add atomik --env 'INBOX_DB_PATH=${INBOX_DB_PATH}' `
  --env 'INBOX_MASTER_KEY=${INBOX_MASTER_KEY}' --env 'PUBLIC_BASE_URL=${PUBLIC_BASE_URL}' -- inbox mcp
copilot
```

The single quotes keep the [Copilot environment references](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) literal in its configuration. Set those variables in the launching shell on each start. Copilot starts `inbox mcp`, not the gateway or worker service.

In Copilot, check `/mcp` for `atomik`, then ask: *“Use Atomik to record one successful check suite on `main` for `example/widget` over the next two hours.”* The agent gives you the URL, listener ID and expiry. Obtain the **listener** secret with `inbox setup <listener_id>` in a private terminal. Register it directly in GitHub under **Settings → Webhooks** with the URL, `application/json`, and **Check suites**. Do not copy the command's output into chat, screenshots, logs or shell history. It refuses redirection by default; `--allow-redirect` is for trusted private provisioning only. Later, ask Copilot to `get_listener` by ID, or use `inbox show <listener_id>`. Inactive listeners remain available through `inbox ls --all`.

### Example: record successful CI

Arguments to the `listen` tool:

```json
{
  "blueprint": "github",
  "params": { "events": ["check_suite"] },
  "filter": { "repository": "example/widget", "branch": "main", "action": "completed", "conclusion": "success" },
  "on_event": "Report which commit passed CI when I inspect this listener.",
  "wake": "manual",
  "allowed_tools": [],
  "ttl": "2h",
  "max_events": 1
}
```

Atomik verifies `X-Hub-Signature-256` over the exact request bytes and uses `X-GitHub-Delivery` to deduplicate. A match commits the event, held job, and listener count to SQLite **before** returning `202`. An authenticated retry of the same accepted delivery returns `200`, even after the one-shot listener is consumed; a new signed delivery then gets `410`. `get_listener` returns the last ten matches, including a bounded GitHub summary. Full payloads over 4 KiB are omitted from tool output. All event content is untrusted data.

For a generic sender, set `blueprint` to `webhook`, omit `params.events`, and optionally filter by scalar equality, e.g. `{"$.data.status":"paid"}`. POST JSON with `X-Signature-256: sha256=<hex HMAC-SHA256>` using the listener secret from private operator setup as the UTF-8 key. Send `X-Idempotency-Key` if the sender retries. Ingress caps each body at 256 KiB and each listener at 30 requests per minute.

## Install a blueprint for a trusted service

Start with [`examples/blueprints/build.json`](examples/blueprints/build.json). It accepts a signed `build.completed` event **only** for a passing build in `example/widget`. It extracts `repository`, `commit`, and `passed`. Even if the sender includes a body, instructions, or tool names, those extra fields are neither stored nor returned.

1. Review the JSON file locally. Choose a **distinct, high-entropy signing key per trusted source**. Provision it at the sender and in the **gateway process only** as `INBOX_BLUEPRINT_SECRET_BUILD` (`BUILD` is the example's `secret_ref`). For a new local mock sender, `inbox keygen` can generate a key. For an existing service, use its actual signing key. Never reuse `INBOX_MASTER_KEY`, a worker token, or an API access token. Start or restart `inbox start` with the source key supplied by your secret manager; do not pass it to Copilot, the broker, or the worker.
2. With the registry configured, install the policy and bind a **new** listener:

   ```powershell
   inbox blueprint install .\examples\blueprints\build.json
   inbox blueprint show build@1
   $credential = inbox worker add build-observer | ConvertFrom-Json
   '{"blueprint":"build@1","ttl":"2h","max_events":25}' | inbox worker listen build-observer
   ```

   Configure the sender with the returned listener URL. Unlike the built-ins, installed sources never return a signing secret. Give the worker only `$credential.token` and the private broker address as [described below](#delivering-events-to-an-application-worker).
3. For manual inspection instead, use the read-only MCP tool `list_blueprints` (with `{"reference":"build@1"}` for details), then `listen` with `{"blueprint":"build@1","on_event":"Report the commit."}`. `get_listener` shows the projection as `untrusted_summary`, never the raw payload. The worker record has the same projection in `record.data`:

   ```json
   {"type":"blueprint","blueprint":"build@1","event":"build.completed","fields":{"repository":"example/widget","commit":"abc123","passed":true}}
   ```

**Manifest v1 contract:** `schema_version: 1` is the file format; `name` and positive `version` form the immutable reference. `verify.scheme` must be `hmac-sha256` over the **exact request body**; `verify.header` picks the signature header, not a header to forward. `verify.format` is `prefixed-hex` (`sha256=<hex>`, default) or `hex`. Secrets are 32–512 UTF-8 bytes, referenced by scoped alias only. A missing key fails closed. Unsupported protocols require a reviewed verifier; there is no unsigned fallback, script, network fetch, or plugin execution.

`event.path` and `delivery_id` must point to **signed body strings** (1–128 ASCII letters, digits, `.`, `:`, `-`, `_`); choose a stable per-delivery ID, not an object ID. `event.allow` has 1–16 explicit event names. All paths are simple `$.object.key` lookups (up to 8 keys); no wildcards or expressions. Up to 16 fields may be projected as `string` (≤256 bytes, no control characters), `integer` (signed 64-bit), or `boolean`. Declared fields are required for an accepted event. A field's optional `equals` fixes operator policy; listener `params.events` and equality `filter` on declared names can only narrow it. Unknown manifest properties, duplicate JSON keys, and ambiguous signatures are rejected.

For time-sensitive reactions, configure `freshness` as in the example: a signed Unix timestamp, maximum age of 1–3600 seconds, and up to 30 seconds of future clock skew. Without it, a valid event not previously accepted by that listener can be old. Deduplication is per listener, **not** global. Consumers should check the expected listener and blueprint version, treat even signed strings as data, and commit idempotently by `event_id` before ACK. A signature authenticates the sender; it does not authorize an external action. For an always-on agent, use a worker identity with no OS access to registry files, source credentials, or the operator's shell. The MCP tool surface is not a sandbox for a process that already has those privileges.

**Check the gateway's key configuration:** run `inbox start --check-sources` under the same service identity and environment that will receive webhooks. It exits nonzero and names the source versions with missing or unusable keys, not their values. The running gateway also reports changed configuration problems to its own terminal when checking installed sources. This verifies provisioning, not that the sender has the same key; only a signed delivery tests both ends.

**Withdraw trust:** `inbox blueprint disable build@1` permanently prevents new bindings, new matches, and new worker leases of that version, including for previously queued records. History remains inspectable; an already issued lease can finish, and an action the application already took cannot be recalled. To change policy, install a new version and explicitly create new listeners. Use `inbox blueprint ls` to list enabled versions.

To try the full path without real credentials or a public endpoint:

```shell
cargo test --locked -p atomik-inbox --test blueprint_loopback
```

## Wake an always-on agent

Use this when a matching event should start a **fresh, tool-free** run after the chat closes. The gateway never runs Copilot. A private agent host owns the run history; the reference host is `inbox agent serve`. Existing manual listeners and ordinary application queues do not change.

1. As the operator, [install the trusted source blueprint](#install-a-blueprint-for-a-trusted-service) and start the private broker (`inbox worker serve`). Install a [wake profile](examples/wakes/build-summary.json) for the approved task:

   ```powershell
   $credential = inbox wake install .\examples\wakes\build-summary.json | ConvertFrom-Json
   inbox wake ls
   ```

   Provision `$credential.token` to the host's secret store as `ATOMIK_WAKE_TOKEN`; it is issued only once. The profile pins an installed `name@version` source and fixes the instruction. Built-in sources that issue their signing key to the caller cannot request wakes. `max_runs` (1–100) is a lifetime budget shared by the profile's listeners: a new accepted match reserves one slot, not refunded on failure. `max_delay_seconds` (1–86400) limits time **after receipt**; configure signed `freshness` on the source to reject old inputs at ingress.

2. In Copilot, use `list_wake_profiles`, then call `listen` with:

   ```json
   {"blueprint":"build@1","wake":"fresh","wake_profile":"build-summary@1","ttl":"2h","max_events":1}
   ```

   Configure the sender with the returned URL. The listener cannot supply an instruction, session ID, executable, or tools. With no host online, accepted matches stay in the registry.

3. On the broker's machine, run the host under a dedicated OS identity with a private state directory, **not** the operator's shell, master key, source keys, or registry filesystem access. Supply `ATOMIK_WAKE_TOKEN` and `ATOMIK_COPILOT_TOKEN` (a dedicated credential authorized for Copilot CLI) through its secret store. Use a trusted standalone Copilot CLI supporting `--available-tools` and `--excluded-tools` together (see `copilot help permissions`).

   ```powershell
   $journal = Join-Path $env:LOCALAPPDATA 'AtomikAgent\runs.db'
   New-Item -ItemType Directory -Force (Split-Path -Parent $journal) | Out-Null
   inbox agent serve --journal $journal --copilot (Get-Command copilot.exe -CommandType Application).Source
   ```

   Supervise that command with your service manager and reuse the **same journal** on restart. The runner starts one fresh process at a time in an empty temporary home with session sync off; it does not load the operator's Copilot configuration. It includes and excludes the same tool set so no tools are available. It passes only the fixed instruction and projected JSON as a prompt (visible to local process monitors), not source headers or worker credentials. Each run has a two-minute timeout, an 8 KiB output limit and the CLI's minimum session credit limit of 30 (a soft cap, not a charge per event). `--once` attempts one cycle without waiting for new work.

Inspect the result on the host: `inbox agent show --journal $journal <event_id>`. Output is **untrusted** and is not published. `acknowledged` in the operator registry means *durably handed off*, not *run succeeded*. Protect both databases and backups: neither events nor summaries are automatically purged.

Before deploying a new Copilot binary, set `ATOMIK_TEST_COPILOT` to its absolute path and run `cargo test --locked -p atomik-inbox --bin inbox real_cli_exposes_no_tools -- --ignored`. This checks the tools the CLI actually sends to a loopback model double, without using a GitHub account or model credits.

**Use an existing agent service instead:** on the private broker, use `WorkerClient::claim_wake` (`POST /v1/wakes/claims`, same body as `/v1/claims`), save one pending job keyed by `event_id`, then ACK. Immediately before execution, call `begin_wake` (`POST /v1/wakes/{event_id}/begin`). Only `fresh` authorizes one tool-free run with the returned `instruction`; use `record.data` as untrusted input. `awaiting_ack` means finish the durable handoff first; `skipped` means stale or revoked; `already_issued` means a launch may have happened. Reconcile an unknown outcome rather than launching again. This is not an exactly-once execution guarantee.

`inbox wake disable build-summary@1` permanently stops new bindings, matches and launch permits. A still-open listener whose profile was disabled or has exhausted its shared budget reports `blocked` and a `blocked_reason` in `inbox show`, the recent listing and dashboard. Such listeners are not active. Disabling the source blueprint also prevents new permits. An already issued permit is in flight and cannot be recalled. Listener expiry or cancellation stops *new intake*, not an already accepted event. To change the task or renew the budget, install a new version and explicitly bind a new listener.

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

**Lost or retiring a worker token?** Stop that application, run `inbox worker rotate issue-recorder` in the operator's private terminal, store the replacement token in the application's secret store, and restart it. The old bearer token stops authorizing queue operations. The named consumer, pending jobs, grants, and existing lease deadlines remain intact. The replacement token can finish an existing valid claim if the application retained its claim token; otherwise wait for the lease to expire. Do not create a new worker or recreate listeners. This is for ordinary application workers, not wake profiles. For upgrades and restarts, preserve the original master key and registry; back up the stopped registry and its sidecars privately. Cancellation, rotation, and backups do not purge event data.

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

## Publishing through the outbox

The outbox sends signed JSON webhooks, not arbitrary HTTP requests. An operator fixes the URL, event type, signing-key alias, and allowed fields in a versioned [destination policy](examples/destinations/build-status.json). Change the example URL to a receiver you control **before** installing. Versions cannot be overwritten. Producers cannot supply URLs, headers, keys, or a different event type.

With the same registry and private worker service as above:

```powershell
inbox outbox install .\examples\destinations\build-status.json
# build-observer must already exist (inbox worker add build-observer).
inbox outbox grant build-observer build-status@1
# In the sender's environment only, provision INBOX_OUTBOX_SECRET_STATUS.
inbox outbox send
```

Share a high-entropy signing key (32–512 UTF-8 bytes) between the sender and the receiving service. Use a distinct key per destination; never reuse the master key, source signing key, or worker token. The gateway, broker, and producing worker do not need this secret. `outbox send` runs until stopped; `outbox send --once` attempts one due message. The default permits public HTTPS endpoints with certificate validation; DNS answers are checked and pinned per attempt, redirects are not followed, and environment proxies are not used. For a local receiver only, use a literal loopback URL and explicitly pass `--allow-loopback`.

On the **private worker port** with the existing worker bearer token:

| Request | Meaning |
|---|---|
| `POST /v1/outbox/messages` | Send `{"destination":"build-status@1","idempotency_key":"summary-17","fields":{"commit":"abc123","passed":true}}`. `202` means the intent was committed; the receipt contains its stable `message_id` and current state. |
| `POST /v1/outbox/replies` | Send `{"claim":{"event_id":"evt_…","claim_token":"clm_…"},"message":<same publish request>}`. A valid claim **and** publish grant are required. The ACK and one reply commit together, or neither does. |
| `GET /v1/outbox/messages/{message_id}` | Returns the producer's receipt: `queued`, `sending`, `delivered`, `failed`, or `cancelled`, plus attempt count and last result. Operators can use `inbox outbox show <message_id>`. |

`WorkerClient` exposes `publish(&message)`, `acknowledge_and_publish(&claim, &message)`, and `outbox_receipt(&id)`. Retry a lost enqueue response with the same destination, idempotency key and content (and the same claim for an atomic reply). A conflicting publication returns `409`; a missing grant returns `403`. Grants are per worker **and exact destination version**, default deny. At most 256 undelivered messages can be outstanding per worker. No outbox permission or tool is added to MCP or public ingress.

**Receiver contract:** verify `X-Atomik-Signature-256: sha256=<hex HMAC-SHA256>` over the exact request bytes. The JSON envelope contains `schema_version`, `message_id`, `destination`, `event`, `created_at` (Unix seconds), and `fields`. Record work once per signed `message_id` before returning `2xx`; the `Idempotency-Key` header repeats the same ID. Every attempt reuses the saved body and ID. `delivered` means **the endpoint returned `2xx`**, not that its downstream work finished.

Transport failures and HTTP `408`, `425`, `429`, and `5xx` are retried with exponential backoff, up to five total attempts. A crashed sender's lease expires after 30 seconds; the receiver may already have accepted its request. Redirects and other non-success statuses are terminal. `inbox outbox revoke <worker> <destination@version>` or `inbox outbox disable <destination@version>` stops future sends; requests already in flight cannot be recalled, and their external outcome may be unknown. Inspect receipts before retrying failed work; outgoing records are not automatically purged.

Atomic replies cover Atomik's own registry only. If your application must commit its own database change *and* publish, persist an intent in the application's transaction, then relay it to Atomik with a stable idempotency key. For a local demonstration without connecting to any external service, run `cargo test --locked -p atomik-inbox --test outbox_loopback`.

**Missing destination signing key:** inspect `inbox outbox show <message_id>`. Correct the named variable in the **sender's** environment. This fixes future sends but does not silently replay a failed message. If the receipt says recovery is `retry-config`, run `inbox outbox retry-config <message_id>` in that environment to attempt the original message now (add `--allow-loopback` only for a local receiver). This also works for older `signing_key_unavailable` receipts when the first attempt was known not to have sent. The original body, ID and grant are preserved; the new attempt counts toward the limit. Reconcile uncertain prior attempts with the receiver rather than retrying them.

## MVP scope

The [architecture brief](AGENT_EVENT_INBOX_ARCHITECTURE.md) and its [assumption review](AGENT_EVENT_INBOX_ARCHITECTURE.md#19-assumption-review) describe the remaining work, including session resumption, nonempty tool grants, Stripe, OAuth callbacks, and retention. A hosted multi-tenant service, non-HTTP sources, and agent-written server code are outside the MVP.

**Does Atomik use MCP Events?** Not in the proposed MVP. A provider webhook goes **from GitHub or Stripe to Atomik**. The official [MCP Events extension](https://modelcontextprotocol.io/extensions/events/overview) would deliver an occurrence **from Atomik to a subscribing MCP client**; that client decides how to wake its agent. Events could be an alternative to the CLI adapter for compatible clients, not a replacement for verifying incoming webhooks.

[MIT license](LICENSE)
