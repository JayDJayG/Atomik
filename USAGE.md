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

Before upgrading, stop processes using the registry and back it up. The first open migrates the schema transactionally; it does not reassign existing listeners or events. **Upgrading from schema v5 or earlier:** stop all plaintext workers and wake hosts before taking down the old broker. Upgrade them together, [provision broker TLS](#delivering-events-to-an-application-worker), and rotate previously used worker and host tokens. Review existing GitHub subscriptions and queued records: the new classifier applies to new intake, not historical evidence.

## Observe events in the dashboard

With the same `INBOX_DB_PATH` and `INBOX_MASTER_KEY` configured, run:

```powershell
inbox dashboard
```

Open the printed link in a browser. The dashboard binds only to loopback (`127.0.0.1` and `::1` on the same port), chooses a port by default, and opens an existing, current registry **read-only**. It will not issue a link unless it can bind both addresses. If the registry has not been initialized or needs migration, open it first with another operator command. To choose a local port, use `inbox dashboard --port 8789`. The dashboard does not start the gateway, broker, sender, or agent host.

The launch link contains a temporary bearer credential after `#`: **do not share it**. Each dashboard start creates a new credential and a new `atomik-….localhost` hostname, even with a fixed port. Open the printed link as-is in a current browser; the bare IP and previous hostnames are rejected. The browser removes the credential from the address bar and keeps it in that tab's session storage for reloads. Reopen the latest link after restarting the dashboard. Do not tunnel or reverse-proxy the dashboard; protect the registry files and the operator's terminal and browser session from other users on the machine. The master key, signing secrets, raw payloads, and outbound message bodies are never sent to the dashboard.

Use **Overview** for current counts and recorded issues; **Activity** to filter and page through listener audit entries and outbound messages; and **Connections** to inspect listener routes and filters, source verification and projection rules, destinations, and worker publish grants. Select an event to see its linked audit entries and any reply recorded with it. Event summaries are untrusted data.

The dashboard reports registry evidence, not service connectivity: an active listener does not prove the gateway is running, and an enabled destination does not prove it is reachable. A worker ACK means the worker accepted responsibility, not that its work completed. An outbound **Accepted** state means the endpoint returned 2xx, not that downstream work completed. Outbound entries are ordered by enqueue time and show the latest outcome; individual attempt timestamps are not stored. Timestamps have one-second resolution, so entries sharing a timestamp may appear in arbitrary order. Request-received, skipped, and rejected audit records have no event ID, and the registry does not record a specific rejection reason. Email and SMS integrations are not yet supported.

## Using Atomik with GitHub Copilot CLI

With the gateway started and the variables set, register Atomik **once** with a signed-in Copilot CLI:

```powershell
copilot mcp add atomik --env 'INBOX_DB_PATH=${INBOX_DB_PATH}' `
  --env 'INBOX_MASTER_KEY=${INBOX_MASTER_KEY}' --env 'PUBLIC_BASE_URL=${PUBLIC_BASE_URL}' -- inbox mcp
copilot
```

The single quotes keep the [Copilot environment references](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) literal in its configuration. Set those variables in the launching shell on each start. Copilot starts `inbox mcp`, not the gateway or worker service.

In Copilot, check `/mcp` for `atomik`, then ask: *“Use Atomik to record one successful check suite on `main` for `example/widget` over the next two hours.”* Register the returned URL and **listener** secret in GitHub under **Settings → Webhooks**, with `application/json` and **Check suites** selected. Later, ask Copilot to `get_listener` by ID, or use `inbox show <listener_id>` from the configured shell. Expired and consumed listeners appear in `inbox ls --all`.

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

GitHub signs the exact body bytes, **not** `X-GitHub-Delivery` or `X-GitHub-Event`. The built-in accepts `issues`, `check_suite`, and `push`: the event header must agree with a single supported shape in the signed body. This verifies the data used to classify the event, not GitHub's event label. Unsupported or ambiguous deliveries cannot trigger work. Use an installed blueprint with a signed discriminator when a stronger identity is required. `get_listener` returns the last ten matches, including a bounded GitHub summary. Full payloads over 4 KiB are omitted from tool output. All event content is untrusted data.

For a generic sender, set `blueprint` to `webhook`, omit `params.events`, and optionally filter by scalar equality, e.g. `{"$.data.status":"paid"}`. POST JSON with `X-Signature-256: sha256=<hex HMAC-SHA256>` using the returned listener secret as the UTF-8 key. Ingress caps each body at 256 KiB and each listener at 30 requests per minute.

Both built-ins deduplicate **per listener, by the fingerprint of the verified body**. Byte-identical deliveries intentionally count once even if their unsigned delivery headers differ or an optional header is absent. A match commits the event and job before `202`; a verified retry returns `200` with the original event ID even after expiry; a different signed body on a closed listener gets `410`. For events accepted before schema v6, Atomik compares the normalized JSON it retained. `X-Idempotency-Key` and `X-GitHub-Delivery` are receipt hints, not authorization or uniqueness guarantees. To distinguish legitimate identical notifications, include a unique ID **in the signed body**; for retries across reserialization use an installed blueprint with that `delivery_id`.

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

**Withdraw trust:** `inbox blueprint disable build@1` permanently prevents new bindings, new matches, and new worker leases of that version, including for previously queued records. History remains inspectable; an already issued lease can finish, and an action the application already took cannot be recalled. To change policy, install a new version and explicitly create new listeners. Use `inbox blueprint ls` to list enabled versions.

To try the full path without real credentials or a public endpoint:

```shell
cargo test --locked -p atomik-inbox --test blueprint_loopback
```

## Wake an always-on agent

Use this when a matching event should start a **fresh, tool-free** run after the chat closes. The gateway never runs Copilot. A private agent host owns the run history; the reference host is `inbox agent serve`. Existing manual listeners and ordinary application queues do not change.

1. As the operator, [install the trusted source blueprint](#install-a-blueprint-for-a-trusted-service) and [configure and start the private TLS broker](#delivering-events-to-an-application-worker). Install a [wake profile](examples/wakes/build-summary.json) for the approved task:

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
   $env:ATOMIK_BROKER_CA = 'C:\AtomikAgent\trust\broker.pem'  # provisioned public trust anchor
   $journal = Join-Path $env:LOCALAPPDATA 'AtomikAgent\runs.db'
   New-Item -ItemType Directory -Force (Split-Path -Parent $journal) | Out-Null
   inbox agent serve --journal $journal --copilot (Get-Command copilot.exe -CommandType Application).Source
   ```

   Supervise that command with your service manager and reuse the **same journal** on restart. The runner starts one fresh process at a time in an empty temporary home with session sync off; it does not load the operator's Copilot configuration. It includes and excludes the same tool set so no tools are available. It passes only the fixed instruction and projected JSON as a prompt (visible to local process monitors), not source headers or worker credentials. Each run has a two-minute timeout, an 8 KiB output limit and the CLI's minimum session credit limit of 30 (a soft cap, not a charge per event). `--once` attempts one cycle without waiting for new work.

Inspect the result on the host: `inbox agent show --journal $journal <event_id>`. Output is **untrusted** and is not published. `acknowledged` in the operator registry means *durably handed off*, not *run succeeded*. The host checks its stable journal identity over authenticated TLS (`POST /v1/wakes/identity`) before opening the journal. `inbox worker rotate wake:build-summary@1` replaces the bearer without replacing the journal, pending work, or run budget. `inbox worker revoke wake:build-summary@1` cuts off that host credential; disabling the profile separately withdraws the task itself. Protect both databases and backups: neither events nor summaries are automatically purged.

Before deploying a new Copilot binary, set `ATOMIK_TEST_COPILOT` to its absolute path and run `cargo test --locked -p atomik-inbox --bin inbox real_cli_ -- --ignored`. This checks fresh and resumed model requests, exact session selection and configuration isolation against a loopback model double, without using a GitHub account or model credits.

**Use an existing agent service instead:** on the private broker, use `WorkerClient::claim_wake` (`POST /v1/wakes/claims`, same body as `/v1/claims`), save one pending job keyed by `event_id`, then ACK. Immediately before execution, call `begin_wake` (`POST /v1/wakes/{event_id}/begin`). Only `fresh` authorizes one tool-free run with the returned `instruction`; use `record.data` as untrusted input. `awaiting_ack` means finish the durable handoff first; `skipped` means stale or revoked; `already_issued` means a launch may have happened. Reconcile an unknown outcome rather than launching again. This is not an exactly-once execution guarantee.

`inbox wake disable build-summary@1` permanently stops new bindings, matches and launch permits. Disabling the source blueprint also prevents new permits. An already issued permit is in flight and cannot be recalled. Listener expiry or cancellation stops *new intake*, not an already accepted event. To change the task or renew the budget, install a new version and explicitly bind a new listener.

## Resume the originating Copilot conversation

Resumption is opt-in and **tool-free**, not a notification to a live terminal. It continues the exact local conversation that registered a **new** listener, after that chat exits. Existing listeners and profiles remain unchanged. The task, source, lifetime run budget and maximum event delay still come from the operator's wake profile.

Install a new profile version with `"allow_resume": true`, for example a copy of `examples/wakes/build-summary.json` with `"profile": "build-summary@2"`. Omitting this flag allows only fresh runs. Use the new profile's host credential, not the old profile's token.

Create an operator-owned session allowlist. Paths must be absolute existing directories, IDs must be full lowercase UUIDs, and duplicate IDs are rejected. One file may contain up to 100 entries:

```powershell
$sessionId = [guid]::NewGuid().ToString()
$copilotHome = Join-Path $env:LOCALAPPDATA 'AtomikChats\copilot'
New-Item -ItemType Directory -Force $copilotHome | Out-Null
ConvertTo-Json -InputObject @(
    @{ session_id = $sessionId; copilot_home = $copilotHome; cwd = (Get-Location).Path }
) | Set-Content -Encoding utf8NoBOM .\sessions.json
inbox agent chat --sessions .\sessions.json --session-id $sessionId --copilot (Get-Command copilot.exe -CommandType Application).Source
```

Run the launcher from the operator environment with `INBOX_DB_PATH`, `INBOX_MASTER_KEY` and `PUBLIC_BASE_URL` configured. Authenticate the chosen Copilot home if needed. The launcher uses the same UUID for Copilot and its private `atomik` MCP process, and holds that session's lock until Copilot exits. Do **not** put `inbox mcp --session-id ...` in global/shared MCP configuration: a fixed ID there would misattribute another chat's listeners. For an existing local conversation, use its full UUID and actual Copilot home, close any ordinary Copilot window using it, then reopen it through this launcher. Use the launcher for subsequent interactive access too.

In that chat, select the resume-enabled profile and call `listen`:

```json
{"blueprint":"build@1","wake":"resume","wake_profile":"build-summary@2","ttl":"2h","max_events":1}
```

The result reports `wake: "resume"` and `delivery.session_id`. Neither the tool input nor an event payload can choose that ID. If a resume-enabled profile is selected without a trusted launcher binding, registration explicitly returns `wake: "fresh"` plus `wake_fallback` and records `wake.fallback_fresh` in the audit trail. It never guesses from a workspace or the most recent conversation.

Give the host an integrity-protected copy of the allowlist, access to the selected history directories, and read/write access to the `.atomik-<UUID>.lock` files created by the launcher in the Copilot home. Do not grant it the operator's registry, signing keys or Copilot credential/configuration files. The host still uses its own `ATOMIK_COPILOT_TOKEN`. Start it with the additional option:

```powershell
inbox agent serve --journal $journal --sessions .\sessions.json --copilot (Get-Command copilot.exe -CommandType Application).Source
```

The allowlist is read at startup. The host waits while the launcher or another host holds the same session lock, without consuming a launch permit. Once unlocked, it rechecks the profile/source and event age at the broker. A missing, redirected or unapproved local session fails explicitly; it does not fall back to fresh or fetch another conversation. `--once` leaves a busy session pending.

Each unattended run uses an empty temporary working directory and home containing a link to **only** the approved session history, never the original Copilot configuration or configured MCP servers. It appends to that original history with `--resume=<full UUID>` and keeps all model tools disabled, regardless of prior approvals. The interactive launcher explicitly restores the allowlisted working directory when you reopen the chat. Windows hosts need permission to create directory symbolic links; failure to create one fails the run rather than weakening isolation. The two-minute timeout, 8 KiB output bound and CLI session credit cap still apply (the credit cap is cumulative for that conversation, not a new per-event allowance).

Always use the launcher and host on the same filesystem with working file locks. They do not coordinate with an ordinary Copilot process opened outside the launcher, and a host must not be started against a chat still open that way. Resumed content and summaries remain untrusted when you later reopen the conversation. An interrupted run remains `unknown`; it is not automatically replayed.

For a custom agent host, wake claims now include an optional trusted `session_id`, separate from `record.data`. Persist it with the event before ACK. Lock the exact approved local session before requesting the permit; `begin_wake` returns `state: "resume"` with the same `session_id`, profile and instruction. Reject a mismatch and do not interpret a lost permit as permission to launch again. Fresh claims and permits remain compatible.

## Delivering events to an application worker

The broker serves **HTTPS only**, even on loopback. Provision a PEM server certificate with an IP subject alternative name matching the broker address (`127.0.0.1` by default), and its matching private key. Use a dedicated trust anchor for this broker, not a general system CA bundle. For a local installation with OpenSSL 3, the following creates a dedicated self-signed certificate. Run it **once**, in a fresh directory readable only by the broker operator; do not overwrite a working key. Renew and distribute the new public anchor to clients before changing the serving certificate.

```powershell
openssl req -x509 -newkey rsa:3072 -noenc -days 90 -subj '/CN=Atomik broker' `
  -addext 'subjectAltName=IP:127.0.0.1' -addext 'basicConstraints=critical,CA:FALSE' `
  -addext 'extendedKeyUsage=serverAuth' -keyout broker-key.pem -out broker.pem
```

With the registry configured above, run these as the **operator**, not the consuming application. The certificate/key paths below are for the broker process only:

```powershell
$env:ATOMIK_BROKER_CERT = (Resolve-Path .\broker.pem).Path
$env:ATOMIK_BROKER_KEY = (Resolve-Path .\broker-key.pem).Path
Start-Process inbox -ArgumentList 'worker','serve','--port','8788'
$credential = inbox worker add issue-recorder | ConvertFrom-Json
# Provision $credential.token to the application's secret store; it is only issued once.
'{"blueprint":"github","params":{"events":["issues"]},"ttl":"2h","max_events":25}' |
  inbox worker listen issue-recorder
```

Register the returned listener URL and **listener signing secret** in the sender (for GitHub: repository **Settings → Webhooks**, `application/json`, **Issues**). The response's `delivery` is `{"mode":"worker","consumer":"issue-recorder"}`; `wake: "manual"` means **no agent wake**. Only new matches on this listener enter this consumer's queue. Expiry or cancellation stops new matches, not delivery of already recorded ones.

Give the app its **worker token**, private address, and an integrity-protected copy of the broker's **public** trust anchor (`broker.pem` in the example). Never give it the broker private key, master key, registry files, or listener signing secret. Do not fetch the trust anchor from the listening port or tunnel the worker port. The client verifies the certificate and IP address before sending its bearer; the bearer selects the queue on the server.

To contain a lost credential, run `inbox worker revoke issue-recorder`. `inbox worker rotate issue-recorder` replaces the credential (also re-enabling a revoked consumer) and prints the new token once. The old token stops authorizing requests, including pending long polls. The queue, accepted work, outstanding leases, and publish grants remain tied to the same consumer. Revocation cannot recall data already returned or a request committed before revocation; revoke destination grants separately to cancel pending sends.

**Rust:** depend on `atomik-worker` from `crates/worker` (e.g. `cargo add --path ..\Atomik\crates\worker` in a sibling project). In your Tokio worker loop:

```rust
use atomik_worker::WorkerClient;

let ca = std::fs::read(std::env::var("ATOMIK_BROKER_CA")?)?;
let worker = WorkerClient::new("127.0.0.1:8788".parse()?, &worker_token, &ca)?;
loop {
    let Some(claim) = worker.wait_and_claim(60, 30_000).await? else { continue };
    // Application code: commit a job or a skip reason, uniquely keyed by event_id.
    // If already committed, do nothing. On storage failure, do not acknowledge.
    app.record_outcome_once(&claim.record).await?;
    worker.acknowledge(&claim).await?;
}
```

**Delivery is at least once.** GitHub's `202` means *recorded by Atomik*, not *processed by the application*. If the worker exits after its commit but before ACK, the lease expires and the same `record.event_id` is returned with a new claim token. Deduplicate in the same application transaction that creates work; use the **event ID**, not the claim token or issue number. An expired or replaced claim cannot ACK. Retry transient service failures with backoff; on `ClientError::LeaseLost`, leave the durable outcome in place and claim again.

**Wire contract** (also usable without Rust): use `https://127.0.0.1:8788` with the operator-provisioned trust anchor and normal certificate/IP verification. Do not use insecure TLS flags, redirects or a plaintext fallback. Both endpoints accept JSON and require `Authorization: Bearer <worker-token>`.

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

## MVP scope

The [architecture brief](AGENT_EVENT_INBOX_ARCHITECTURE.md) and its [assumption review](AGENT_EVENT_INBOX_ARCHITECTURE.md#19-assumption-review) describe the remaining work, including session resumption, nonempty tool grants, Stripe, OAuth callbacks, and retention. A hosted multi-tenant service, non-HTTP sources, and agent-written server code are outside the MVP.

**Does Atomik use MCP Events?** Not in the proposed MVP. A provider webhook goes **from GitHub or Stripe to Atomik**. The official [MCP Events extension](https://modelcontextprotocol.io/extensions/events/overview) would deliver an occurrence **from Atomik to a subscribing MCP client**; that client decides how to wake its agent. Events could be an alternative to the CLI adapter for compatible clients, not a replacement for verifying incoming webhooks.

[MIT license](LICENSE)
