# Atomik

Atomik is an event inbox for AI agents. An agent waiting for CI should be able to say *wake me when the checks pass*, end its turn, and pick up the task when GitHub sends the result. No model needs to keep asking whether CI is done.

**Working now:** a local Rust gateway receives signed GitHub and generic webhooks. GitHub Copilot CLI can create, list, inspect, and cancel listeners over MCP. Accepted events survive a restart and are available through both MCP and the `inbox` CLI.

**Not yet implemented:** automatically waking or resuming Copilot. This build supports `wake: "manual"` only; it rejects unattended modes and tool grants rather than silently accepting them. Events recorded in this mode are held, not a backlog to execute after an upgrade.

## Using Atomik with GitHub Copilot CLI

From the checkout, with a Rust toolchain and a signed-in Copilot CLI, install the executable and configure a **single-user** registry. On Windows, in PowerShell:

```powershell
cargo install --locked --path .\crates\cli
$dir = Join-Path $env:LOCALAPPDATA 'Atomik'
New-Item -ItemType Directory -Force $dir | Out-Null
$env:INBOX_DB_PATH = Join-Path $dir 'inbox.db'
$env:INBOX_MASTER_KEY = inbox keygen  # NEW registry only; save securely and reuse on later starts
$env:PUBLIC_BASE_URL = 'http://127.0.0.1:8787'

Start-Process inbox -ArgumentList start   # separate gateway window; Ctrl+C there to stop
copilot mcp add atomik --env 'INBOX_DB_PATH=${INBOX_DB_PATH}' `
  --env 'INBOX_MASTER_KEY=${INBOX_MASTER_KEY}' --env 'PUBLIC_BASE_URL=${PUBLIC_BASE_URL}' -- inbox mcp
copilot
```

Register the MCP server **once**. The single quotes keep the [Copilot environment references](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers) literal in its configuration. On subsequent starts, set those variables in the launching shell again, using the **same database path and master key**. The private key is 64 hex digits; do not put it in a prompt, hook configuration, or repository. Keep the database, its SQLite sidecar files, and backups in a private directory: event payloads are **not encrypted or automatically purged**. The gateway binds only to `127.0.0.1` (`PORT` defaults to `8787`).

Loopback works for local senders. For GitHub, point an HTTPS tunnel or reverse proxy at the gateway and set `PUBLIC_BASE_URL` to that public origin **before starting Copilot and creating the listener**. Copilot starts `inbox mcp`, not the HTTP gateway.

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
