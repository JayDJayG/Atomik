import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { setImmediate } from "node:timers/promises";
import { Script } from "node:vm";

const script = new Script(readFileSync(new URL("../src/dashboard/dashboard.js", import.meta.url), "utf8"));
const token = "ab".repeat(32);
const sessionKey = "atomik.dashboard.session";

function overviewResponse(url) {
  const metrics = { active_listeners: 0, listeners: 0, events: 0, waiting_jobs: 0, held_jobs: 0, outbound_failed: 0 };
  return { ok: true, json: () => url === "/api/overview" ? metrics : { items: [] } };
}

// Run the shipped script in a fresh tab. Only the DOM methods used at startup
// and by the detail dialog are needed; no browser, network or real timers.
function tab({ hash = "", storage = new Map(), respond = overviewResponse } = {}) {
  const requests = [];
  const replacements = [];
  const elements = new Map();
  const element = () => ({
    addEventListener() {}, classList: { toggle() {} },
    append(...children) { (this.children ??= []).push(...children); },
    replaceChildren(...children) { this.children = children; },
    showModal() { this.open = true; }, close() { this.open = false; },
  });
  const context = {
    URLSearchParams,
    document: {
      querySelector(selector) {
        if (!elements.has(selector)) elements.set(selector, element());
        return elements.get(selector);
      },
      querySelectorAll: () => [], createElement: element, createTextNode: (text) => ({ textContent: text }),
    },
    location: { hash, pathname: "/", search: "?view=overview" },
    history: { replaceState: (_state, _title, url) => replacements.push(url) },
    sessionStorage: { getItem: (key) => storage.get(key), setItem: (key, value) => storage.set(key, value) },
    fetch: (url, options) => { requests.push({ url, options }); return respond(url); },
    setInterval() {},
  };
  script.runInNewContext(context);
  return { context, elements, requests, replacements };
}

test("launch links replace stale tab credentials and strip only the fragment", async () => {
  const storage = new Map([[sessionKey, "cd".repeat(32)]]);
  const { requests, replacements } = tab({ hash: `#${token}`, storage });
  assert.equal(storage.get(sessionKey), token);
  assert.deepEqual(replacements, ["/?view=overview"]);
  assert.ok(requests.length > 0);
  for (const { url, options } of requests) {
    assert.ok(!url.includes(token));
    assert.equal(options.headers["X-Atomik-Dashboard-Session"], token);
    assert.equal(options.credentials, "omit");
    assert.equal(options.cache, "no-store");
    assert.equal(options.redirect, "error");
  }
  const reloaded = tab({ storage });
  assert.equal(reloaded.requests[0].options.headers["X-Atomik-Dashboard-Session"], token);
  await setImmediate();
  assert.equal(reloaded.elements.get("#sync-label").textContent, "Registry available");
});

test("an invalid fragment cannot authorize an empty tab", () => {
  const invalid = tab({ hash: "#not-a-session" });
  assert.equal(invalid.requests.length, 0);
  assert.equal(invalid.elements.get("#sync-label").textContent, "Session required");
});

test("outbox details distinguish a blocked first send from uncertain prior attempts", () => {
  const { context, elements } = tab();
  for (const [attempts, badge, guidance] of [
    [1, "Configuration blocked", /inbox outbox retry-config msg_one/],
    [2, "Reconcile prior attempts", /Reconcile this message ID with the receiver/],
  ]) {
    const data = { state: "failed", last_result: "signing_key_unavailable", http_status: null, attempts,
      message_id: "msg_one", destination: "build@1", producer: "reporter", created_at: "2026-01-01T00:00:00Z" };
    assert.equal(context.info({ ...data, status: data.state, kind: "message" })[1], badge);
    context.messageContent(data);
    const [label, description] = elements.get("#detail-body").children;
    assert.equal(label.textContent, badge);
    assert.match(description.textContent, guidance);
  }
});

test("a valid launch link still works when tab storage is unavailable", async () => {
  const unavailable = { set() { throw new Error("storage denied"); } };
  const valid = tab({ hash: `#${token}`, storage: unavailable });
  assert.equal(valid.requests[0].options.headers["X-Atomik-Dashboard-Session"], token);
  await setImmediate();
  assert.equal(valid.elements.get("#sync-label").textContent, "Registry available");
  assert.match(valid.elements.get("#notice").textContent, /storage is unavailable/);
  assert.deepEqual(valid.replacements, ["/?view=overview"]);
});

test("late detail responses cannot replace a newer selection or reopen a closed dialog", async () => {
  const pending = new Map();
  const { context, elements } = tab({
    hash: `#${token}`,
    respond: (url) => /^\/api\/(messages|events)\//.test(url)
      ? new Promise((resolve) => pending.set(url, resolve)) : overviewResponse(url),
  });
  const rendered = [];
  const show = (data) => rendered.push(data.id);
  const finish = (url, id) => pending.get(url)({ ok: true, json: () => ({ id }) });
  const first = context.loadDetail("events", "evt_first", show);
  const second = context.loadDetail("messages", "msg_second", show);
  finish("/api/messages/msg_second", "second");
  await second;
  finish("/api/events/evt_first", "first");
  await first;
  const closed = context.loadDetail("events", "evt_closed", show);
  context.closeDialog();
  finish("/api/events/evt_closed", "closed");
  await closed;
  assert.deepEqual(rendered, ["second"]);
  assert.equal(elements.get("#detail-dialog").open, false);
});
