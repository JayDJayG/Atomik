"use strict";

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));
const SESSION_KEY = "atomik.dashboard.session";
const PAGE_SIZE = 30;
const GUIDE = "https://github.com/JayDJayG/Atomik/blob/main/GETTING_STARTED.md";
const state = {
  token: "",
  storageWarning: "",
  view: "overview",
  request: 0,
  detailRequest: 0,
  activity: { q: "", direction: "all", status: "all", period: "all", offset: 0, hasMore: false },
  connections: { kind: "listeners", q: "", offset: 0, hasMore: false },
};

const auditActions = {
  "listener.created": ["Listener created", "Created", "A listener was registered."],
  "listener.fulfilled": ["Listener fulfilled", "Fulfilled", "The listener accepted its maximum number of matching events."],
  "listener.expired": ["Listener expired", "Expired", "The listener's time limit elapsed before it reached its event limit."],
  "listener.cancelled": ["Listener cancelled", "Cancelled", "This listener stopped accepting new events."],
  "event.received": ["Request received", "Received", "A delivery reached this listener. Its outcome is not linked to this audit record."],
  "event.rejected": ["Request rejected", "Rejected", "Verification or validation failed. A more specific reason is not recorded here."],
  "event.skipped": ["Request skipped", "Skipped", "The verified event did not match the listener's policy."],
  "event.matched": ["Event recorded", "Recorded", "Atomik verified and matched this event."],
  "worker.claimed": ["Claimed by worker", "Claimed", "A worker leased this event. It can be claimed again if the lease expires."],
  "worker.acknowledged": ["Handoff acknowledged", "Acknowledged", "The worker accepted responsibility for the event. This does not confirm that its work finished."],
  "wake.permit_issued": ["Wake permit issued", "Permit issued", "A launch permit was issued. It does not confirm that an agent run started or finished."],
};

const outboundStates = {
  queued: ["Message queued", "Queued", "The message is waiting for the sender. It may be a retry."],
  sending: ["Message being sent", "Sending", "A send attempt is leased; its outcome has not yet been recorded."],
  delivered: ["Endpoint accepted message", "Accepted", "The endpoint returned a success status. This does not confirm downstream processing."],
  failed: ["Outbound delivery failed", "Failed", "The sender stopped after an unsuccessful attempt or retries."],
  cancelled: ["Outbound message cancelled", "Cancelled", "Permission was withdrawn. An in-flight attempt may have an unknown outcome."],
};

const dispatchStates = {
  held: ["Held for inspection", "This event is stored for manual inspection; no worker handoff was requested."],
  pending: ["Waiting for a worker", "The event is waiting for its configured worker to claim it."],
  leased: ["Claimed by worker", "A worker currently holds a lease. An unacknowledged event can be claimed again after it expires."],
  acknowledged: ["Handoff acknowledged", "The worker accepted responsibility for the event. Its subsequent work is not recorded in this registry."],
};

const resultLabels = {
  http_response: "HTTP response received",
  transport_error: "Transport error",
  signing_key_unavailable: "Signing key unavailable to sender",
  destination_denied: "Destination address denied",
  final_lease_expired: "Final send lease expired",
  withdrawn_inflight_outcome_unknown: "Permission withdrawn; in-flight outcome unknown",
  permission_withdrawn: "Permission withdrawn",
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function button(className, text, action) {
  const node = el("button", className, text);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}

function badge(text, tone = "") {
  return el("span", `badge${tone ? ` ${tone}` : ""}`, text);
}

function tone(status) {
  if (["event.rejected", "failed"].includes(status)) return "bad";
  if (["event.skipped", "listener.expired", "listener.cancelled", "expired", "cancelled"].includes(status)) return "warn";
  if (["event.matched", "worker.acknowledged", "listener.fulfilled", "delivered", "active", "fulfilled", "enabled"].includes(status)) return "good";
  if (["worker.claimed", "wake.permit_issued", "sending"].includes(status)) return "info";
  return "";
}

function outboundInfo(status, data) {
  if (status === "failed" && data.last_result === "signing_key_unavailable") {
    if (data.attempts === 1 && data.http_status === null) {
      return ["Outbound signing key unavailable", "Configuration blocked",
        `No request was sent. Run inbox outbox show ${data.message_id} for the signing key variable and recovery action. If eligible, correct the key and run inbox outbox retry-config ${data.message_id} in the sender environment.`];
    }
    return ["Outbound signing key unavailable", "Reconcile prior attempts",
      "The last attempt did not send. Earlier attempts may have reached the endpoint. Reconcile this message ID with the receiver; retry-config will not send it."];
  }
  return outboundStates[status];
}

function info(item) {
  const known = item.kind === "message" ? outboundInfo(item.status, item) : auditActions[item.status];
  return known || ["Registry activity", item.status, `Recorded action: ${item.status}`];
}

function dateText(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "Time unavailable";
  return new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }).format(date);
}

function time(value) {
  const node = el("time", "", dateText(value));
  node.dateTime = value;
  node.title = value;
  return node;
}

function count(value) {
  return new Intl.NumberFormat().format(value);
}

function plural(value, singular, pluralForm = `${singular}s`) {
  return `${count(value)} ${value === 1 ? singular : pluralForm}`;
}

function deliveryName(delivery) {
  if (delivery.mode === "worker") return `Worker · ${delivery.consumer}`;
  if (delivery.mode === "fresh") return `Agent profile · ${delivery.profile}`;
  return "Manual inspection";
}

function empty(title, copy, guide = false) {
  const root = el("div", "empty-state");
  root.append(el("span", "empty-symbol", "✳"), el("p", "empty-title", title), el("p", "empty-copy", copy));
  if (guide) {
    const link = el("a", "empty-action", "Read the getting-started guide ↗");
    link.href = GUIDE;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    root.append(link);
  }
  return root;
}

function setNotice(message) {
  const notice = $("#notice");
  notice.textContent = message;
  notice.hidden = !message;
}

function setSync(ok, label) {
  $("#sync-state").classList.toggle("is-error", !ok);
  $("#sync-label").textContent = label;
}

function initializeSession() {
  const fragment = location.hash.slice(1);
  const provided = /^[a-f0-9]{64}$/i.test(fragment) ? fragment : "";
  try {
    if (provided) sessionStorage.setItem(SESSION_KEY, provided);
    state.token = provided || sessionStorage.getItem(SESSION_KEY) || "";
  } catch {
    state.token = provided;
    state.storageWarning = "Browser session storage is unavailable. Reopen the launch link if you refresh this tab.";
  }
  if (fragment) history.replaceState(null, "", location.pathname + location.search);
  if (!state.token) {
    setNotice("Open the private session link printed by `inbox dashboard` to view this registry.");
    setSync(false, "Session required");
  } else if (state.storageWarning) {
    setNotice(state.storageWarning);
  }
}

async function api(path, query = {}) {
  const parameters = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) parameters.set(key, String(value));
  const suffix = parameters.size ? `?${parameters}` : "";
  const response = await fetch(`${path}${suffix}`, {
    headers: { "X-Atomik-Dashboard-Session": state.token },
    credentials: "omit",
    cache: "no-store",
    redirect: "error",
  });
  if (response.status === 401) throw new Error("This session is no longer authorized. Open the latest link printed by `inbox dashboard`.");
  if (!response.ok) throw new Error(`Could not read the registry (HTTP ${response.status}). Check the dashboard process and try again.`);
  return response.json();
}

function renderMetrics(data) {
  $("#metric-listeners").textContent = count(data.active_listeners);
  $("#metric-listeners-note").textContent = `${plural(data.listeners, "listener")} configured`;
  $("#metric-events").textContent = count(data.events);
  $("#metric-waiting").textContent = count(data.waiting_jobs);
  $("#metric-waiting-note").textContent = `${plural(data.held_jobs, "event")} held for inspection`;
  $("#metric-failed").textContent = count(data.outbound_failed);
}

function activityRow(item) {
  const description = info(item);
  const row = button("activity-row", "", () => openActivity(item));
  row.append(el("span", `activity-icon${item.direction === "outgoing" ? " outgoing" : ""}`, item.direction === "outgoing" ? "↗" : "↘"));
  const main = el("span", "activity-main");
  main.append(el("span", "activity-title", description[0]));
  const identifier = item.message_id || item.listener_id || item.event_id;
  main.append(el("span", "activity-sub", [item.connection, identifier].filter(Boolean).join(" · ")));
  const side = el("span", "activity-side");
  side.append(badge(description[1], tone(item.status)), time(item.at));
  row.append(main, side, el("span", "row-arrow", "↗"));
  row.setAttribute("aria-label", `${description[0]}, ${item.connection}, ${dateText(item.at)}. View details.`);
  return row;
}

function renderOverviewActivity(items) {
  const container = $("#overview-activity");
  if (!items.length) {
    container.replaceChildren(empty("Your story starts with an event.", "Once a listener receives a request, its activity will appear here.", true));
    return;
  }
  container.replaceChildren(...items.slice(0, 6).map(activityRow));
}

function attentionItem(number, title, copy, isWarning, action) {
  const row = button("attention-item", "", action);
  row.append(el("span", `attention-count${isWarning ? " warn" : ""}`, count(number)));
  const text = el("span", "");
  text.append(el("strong", "", title), el("small", "", copy));
  row.append(text, el("span", "row-arrow", "↗"));
  return row;
}

function renderAttention(data) {
  const items = [];
  if (data.outbound_failed) {
    items.push(attentionItem(data.outbound_failed, "Outbound messages failed", "Inspect the latest recorded outcomes.", false,
      () => showActivity({ direction: "outgoing", status: "failed" })));
  }
  if (data.blocked_jobs) {
    items.push(attentionItem(data.blocked_jobs, "Work blocked by a withdrawn source", "A disabled blueprint prevents these worker claims.", false,
      () => showConnections("sources")));
  }
  if (data.outbound_retrying) {
    items.push(attentionItem(data.outbound_retrying, "Messages waiting to retry", "The sender recorded a retryable outcome.", true,
      () => showActivity({ direction: "outgoing", status: "queued" })));
  }
  if (data.rejected_24h) {
    items.push(attentionItem(data.rejected_24h, "Requests rejected in the last 24 hours", "Verification or validation did not pass.", true,
      () => showActivity({ direction: "incoming", status: "event.rejected", period: "24h" })));
  }
  const container = $("#attention-content");
  if (items.length) {
    container.replaceChildren(...items);
  } else {
    const summary = el("div", "attention-summary");
    summary.append(el("span", "attention-check", "✓"));
    const text = el("div", "");
    text.append(el("strong", "", "No recorded issues to review"), el("p", "", "No failed or blocked work, retries, or recent rejected requests."));
    summary.append(text);
    container.replaceChildren(summary);
  }
}

function renderOverviewConnections(items) {
  const container = $("#overview-connections");
  if (!items.length) {
    container.replaceChildren(empty("No listeners yet.", "Create a listener to see its source and handoff here.", true));
    return;
  }
  container.replaceChildren(...items.slice(0, 3).map((item) => {
    const row = button("preview-row", "", () => showActivity({ direction: "incoming", q: item.listener_id }));
    row.append(el("span", "preview-icon", "↘"));
    const copy = el("span", "preview-copy");
    copy.append(el("strong", "", item.source), el("small", "", deliveryName(item.delivery)));
    row.append(copy, listenerBadge(item.status));
    return row;
  }));
}

function renderActivity(page) {
  state.activity.loading = false;
  state.activity.hasMore = page.has_more;
  const container = $("#activity-results");
  if (page.items.length) {
    container.replaceChildren(...page.items.map(activityRow));
  } else {
    const filtered = state.activity.q || state.activity.status !== "all" || state.activity.direction !== "all" || state.activity.period !== "all";
    container.replaceChildren(empty(filtered ? "No records match these filters." : "No activity recorded yet.",
      filtered ? "Try another search, status, direction, or time range." : "Listener requests and outbound messages will appear here.", !filtered));
  }
  renderPagination("activity", page);
}

function connectionAction(label, action) {
  return button("text-button", `${label} ↗`, action);
}

function flow(nodes) {
  const root = el("div", "connection-flow");
  nodes.forEach((value, index) => {
    if (index) root.append(el("span", "flow-arrow", "→"));
    root.append(el("span", "flow-node", value));
  });
  return root;
}

function policyFact(labelText, value) {
  const row = el("p", "policy-fact");
  row.append(el("strong", "", `${labelText} `), document.createTextNode(value));
  return row;
}

function filterText(filter) {
  return Object.entries(filter).map(([name, value]) => `${name} = ${JSON.stringify(value)}`).join(" · ");
}

function listenerBadge(status) {
  return badge(status.charAt(0).toUpperCase() + status.slice(1), tone(status));
}

function connectionCard(item) {
  const card = el("article", "connection-card");
  const head = el("div", "connection-card-head");
  const identity = el("div", "");
  const footer = el("div", "connection-card-footer");
  if (item.kind === "listener") {
    identity.append(el("h3", "connection-name", item.source), el("p", "connection-meta", item.listener_id));
    head.append(identity, listenerBadge(item.status));
    card.append(head, flow([item.source, "Atomik listener", deliveryName(item.delivery)]));
    const policy = el("div", "policy-facts");
    if (item.blocked_reason) policy.append(policyFact("Intake blocked:", item.blocked_reason === "wake_profile_disabled" ? "Wake profile disabled" : "Wake profile run budget exhausted"));
    if (item.events?.length) policy.append(policyFact("Events:", item.events.join(", ")));
    policy.append(policyFact("Listener filters:", item.filter && Object.keys(item.filter).length ? filterText(item.filter) : "None"));
    card.append(policy);
    const sourceNote = item.source_enabled ? "" : " · Source withdrawn";
    footer.append(el("p", "", `${item.event_count} / ${item.max_events} events · Deadline ${dateText(item.expires_at)}${sourceNote}`),
      connectionAction("View activity", () => showActivity({ direction: "incoming", q: item.listener_id })));
  } else if (item.kind === "source") {
    identity.append(el("h3", "connection-name", item.reference), el("p", "connection-meta", `${item.origin === "built-in" ? "Built-in" : "Operator-installed"} source blueprint`));
    head.append(identity, badge(item.enabled ? "Enabled" : "Withdrawn", item.enabled ? "good" : "warn"));
    card.append(head, flow([item.reference, "Atomik listeners"]));
    const policy = el("div", "policy-facts");
    if (item.contract) {
      policy.append(policyFact("Verification:", item.contract.verification === "hmac-sha256" ?
        "HMAC-SHA256 over the raw body" : item.contract.verification));
      policy.append(policyFact("Allowed events:", item.contract.events.join(", ")));
      const fields = item.contract.fields.map((field) =>
        `${field.name} (${field.type})${field.equals !== null ? ` = ${JSON.stringify(field.equals)}` : ""}`);
      policy.append(policyFact("Projected fields:", fields.length ? fields.join(" · ") : "None"));
      policy.append(policyFact("Freshness:", item.contract.max_age_seconds === null ?
        "No signed timestamp limit" : `Maximum age ${item.contract.max_age_seconds}s · up to 30s future clock skew`));
    } else {
      policy.append(policyFact("Verification:", "HMAC-SHA256 over the raw body"));
      policy.append(policyFact("Policy:", item.reference === "github" ? "Events are selected per listener." : "Listener filters can narrow signed JSON matches."));
    }
    card.append(policy);
    footer.append(el("p", "", `${plural(item.active_listeners, "active listener")} · ${plural(item.listeners, "listener")} total`),
      connectionAction("View listeners", () => showConnections("listeners", item.reference)));
  } else {
    identity.append(el("h3", "connection-name", item.reference), el("p", "connection-meta", `Outbound event · ${item.event}`));
    head.append(identity, badge(item.enabled ? "Enabled" : "Withdrawn", item.enabled ? "good" : "warn"));
    const producers = item.producers.length ? item.producers.join(", ") : "No worker grants";
    card.append(head, flow([producers, "Atomik outbox", item.reference]));
    const fields = Object.entries(item.fields).map(([name, type]) => `${name} (${type})`);
    const policy = el("div", "policy-facts");
    policy.append(policyFact("Allowed fields:", fields.length ? fields.join(" · ") : "None"));
    card.append(policy);
    footer.append(el("p", "", `${plural(item.pending, "message")} queued or sending · ${count(item.failed)} failed`),
      connectionAction("View messages", () => showActivity({ direction: "outgoing", q: item.reference })));
  }
  card.append(footer);
  return card;
}

function renderConnections(page) {
  state.connections.loading = false;
  state.connections.hasMore = page.has_more;
  const container = $("#connection-results");
  if (page.items.length) {
    container.replaceChildren(...page.items.map(connectionCard));
  } else {
    const search = state.connections.q;
    const title = search ? "No connections match this search." :
      state.connections.kind === "listeners" ? "No listeners configured yet." :
        state.connections.kind === "destinations" ? "No destinations configured yet." : "No source blueprints found.";
    const copy = search ? "Try another source, worker, destination, or ID." :
      state.connections.kind === "listeners" ? "Create a listener to see how its events are routed." :
        state.connections.kind === "destinations" ? "Install a destination and grant a worker permission to publish to it." :
          "Source blueprints describe the services you trust.";
    container.replaceChildren(empty(title, copy, !search));
  }
  renderPagination("connection", page);
}

function renderPagination(prefix, page) {
  const start = page.items.length ? page.offset + 1 : 0;
  const end = page.offset + page.items.length;
  const label = page.items.length ? `Showing ${start}–${end}${page.has_more ? " · more available" : ""}` : "No records on this page";
  const pageLabel = $(`#${prefix}-page`);
  if (pageLabel.textContent !== label) pageLabel.textContent = label;
  $(`#${prefix}-previous`).disabled = page.offset === 0;
  $(`#${prefix}-next`).disabled = !page.has_more;
}

function markPending(view) {
  state.request++;
  if (view !== "activity" && view !== "connections") return;
  const prefix = view === "activity" ? "activity" : "connection";
  state[view].loading = true;
  state[view].hasMore = false;
  $(`#${prefix}-results`).replaceChildren(el("p", "loading", `Loading ${view}…`));
  $(`#${prefix}-page`).textContent = "Updating…";
  $(`#${prefix}-previous`).disabled = true;
  $(`#${prefix}-next`).disabled = true;
}

function showLoadFailure(view) {
  if ((view === "activity" || view === "connections") && state[view].loading) {
    const prefix = view === "activity" ? "activity" : "connection";
    $(`#${prefix}-results`).replaceChildren(el("p", "loading", `Could not load ${view}.`));
    $(`#${prefix}-page`).textContent = "Update failed";
  }
}

async function refresh() {
  if (!state.token) {
    setNotice("Open the private session link printed by `inbox dashboard` to view this registry.");
    setSync(false, "Session required");
    showLoadFailure(state.view);
    return;
  }
  const request = ++state.request;
  const view = state.view;
  const activityQuery = { q: state.activity.q, direction: state.activity.direction, status: state.activity.status, period: state.activity.period, offset: state.activity.offset };
  const connectionQuery = { q: state.connections.q, kind: state.connections.kind, offset: state.connections.offset };
  try {
    const requests = [api("/api/overview")];
    if (view === "overview") {
      requests.push(api("/api/activity"), api("/api/connections", { kind: "listeners" }));
    } else if (view === "activity") {
      requests.push(api("/api/activity", activityQuery));
    } else {
      requests.push(api("/api/connections", connectionQuery));
    }
    const [overview, first, second] = await Promise.all(requests);
    if (request !== state.request) return;
    renderMetrics(overview);
    if (view === "overview") {
      renderOverviewActivity(first.items);
      renderAttention(overview);
      renderOverviewConnections(second.items);
    } else if (view === "activity") {
      renderActivity(first);
    } else {
      renderConnections(first);
    }
    setSync(true, "Registry available");
    setNotice(state.storageWarning);
  } catch (error) {
    if (request !== state.request) return;
    setSync(false, "Update failed");
    setNotice(`${error.message} Previously loaded information may be out of date.`);
    showLoadFailure(view);
  }
}

function navigate(view) {
  state.view = view;
  markPending(view);
  for (const name of ["overview", "activity", "connections"]) $(`#view-${name}`).hidden = name !== view;
  for (const link of $$("[data-view]")) {
    const current = link.dataset.view === view;
    link.classList.toggle("is-current", current);
    if (current) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const title = view[0].toUpperCase() + view.slice(1);
  $("#breadcrumb-current").textContent = title;
  document.title = `${title} — Atomik`;
  const heading = $(`#${view}-title`);
  heading.tabIndex = -1;
  heading.focus({ preventScroll: true });
  window.scrollTo(0, 0);
  refresh();
}

function syncActivityFilters() {
  $("#activity-search").value = state.activity.q;
  $("#activity-direction").value = state.activity.direction;
  $("#activity-status").value = state.activity.status;
  $("#activity-period").value = state.activity.period;
}

function showActivity(filters = {}) {
  Object.assign(state.activity, { q: "", direction: "all", status: "all", period: "all", offset: 0, hasMore: false }, filters);
  syncActivityFilters();
  navigate("activity");
}

function setConnectionKind(kind) {
  state.connections.kind = kind;
  for (const tab of $$("[data-kind]")) {
    const selected = tab.dataset.kind === kind;
    tab.classList.toggle("is-selected", selected);
    tab.setAttribute("aria-pressed", String(selected));
  }
  const labels = {
    listeners: ["INCOMING", "Listeners", "Configured handoffs"],
    sources: ["INCOMING", "Source blueprints", "Available source policies"],
    destinations: ["OUTGOING", "Destinations", "Approved publish policies"],
  };
  const [kicker, title, note] = labels[kind];
  $("#connection-kicker").textContent = kicker;
  const heading = $("#connection-results-title");
  heading.replaceChildren(document.createTextNode(title), el("span", "heading-period", "."));
  $("#connection-results-note").textContent = note;
}

function showConnections(kind, q = "") {
  Object.assign(state.connections, { q, offset: 0, hasMore: false });
  $("#connection-search").value = q;
  setConnectionKind(kind);
  navigate("connections");
}

function detailHeading(kicker, title) {
  $("#detail-kicker").textContent = kicker;
  $("#detail-title").replaceChildren(document.createTextNode(title), el("span", "heading-period", "."));
}

function label(text) {
  return el("p", "detail-label", text);
}

function facts(entries) {
  const list = el("dl", "detail-facts");
  for (const [name, value] of entries) {
    const row = el("div", "detail-fact");
    row.append(el("dt", "", name), el("dd", "", String(value)));
    list.append(row);
  }
  return list;
}

function openDialog(kicker, title) {
  detailHeading(kicker, title);
  $("#detail-body").replaceChildren(el("p", "loading", "Loading details…"));
  const dialog = $("#detail-dialog");
  if (!dialog.open) dialog.showModal();
}

function closeDialog() {
  state.detailRequest++;
  $("#detail-dialog").close();
}

function relatedButton(text, action) {
  return button("related-button", `${text} ↗`, action);
}

function openAudit(item) {
  state.detailRequest++;
  openDialog("AUDIT RECORD", info(item)[0]);
  const body = $("#detail-body");
  const description = info(item);
  body.replaceChildren(
    badge(description[1], tone(item.status)),
    el("p", "detail-description", description[2]),
    label("RECORDED DETAILS"),
    facts([["Action", item.status], ["Source", item.connection], ["Listener", item.listener_id], ["Time", dateText(item.at)]]),
    el("p", "detail-note", "This audit entry does not contain an event ID or the request body; it cannot be linked to a specific recorded event."),
    label("EXPLORE"),
    relatedButton("View this listener's activity", () => { closeDialog(); showActivity({ direction: "incoming", q: item.listener_id }); }),
  );
}

function eventContent(data) {
  const body = $("#detail-body");
  const current = dispatchStates[data.dispatch_status] || [data.dispatch_status, "This is the current recorded handoff state."];
  const leaseExpired = data.dispatch_status === "leased" && data.lease_expired;
  const currentLabel = leaseExpired ? "Lease expired" : current[0];
  const explanation = !data.source_enabled && (data.dispatch_status === "pending" || leaseExpired) ?
    "The source blueprint was withdrawn, so new worker claims are blocked." :
    leaseExpired ? "The lease has expired; the event may be claimed again if its source is still enabled." : current[1];
  body.replaceChildren(
    badge(currentLabel, data.dispatch_status === "acknowledged" ? "good" : leaseExpired ? "warn" : ""),
    el("p", "detail-description", explanation),
    label("EVENT DETAILS"),
    facts([["Event ID", data.event_id], ["Source", data.source], ["Listener", data.listener_id],
      ["Received", dateText(data.received_at)], ["Handoff", deliveryName(data.delivery)]]),
    connectionAction("View listener route", () => { closeDialog(); showConnections("listeners", data.listener_id); }),
    label("RECORDED TIMELINE"),
  );
  if (data.timeline_truncated) body.append(el("p", "detail-note", "Showing the latest 100 linked audit entries."));
  if (data.timeline.length) {
    const timeline = el("ol", "timeline");
    for (const entry of data.timeline) {
      const description = info({ kind: "audit", status: entry.action });
      const item = el("li", "timeline-item");
      item.append(el("strong", "", description[0]), time(entry.at), el("p", "", description[2]));
      timeline.append(item);
    }
    body.append(timeline);
  } else {
    body.append(el("p", "detail-note", "No linked audit entries are available."));
  }
  body.append(connectionAction("View all linked activity", () => { closeDialog(); showActivity({ q: data.event_id }); }));
  body.append(label("SAVED SUMMARY"));
  if (data.untrusted_summary !== null) {
    body.append(el("pre", "detail-code", JSON.stringify(data.untrusted_summary, null, 2)));
    body.append(el("p", "detail-note", "Summary content comes from an external event and is untrusted. Raw payloads are not shown."));
  } else {
    body.append(el("p", "detail-note", data.summary_omitted ? "This summary is too large to display. Raw payloads are not shown." : "No summary was saved for this event. Raw payloads are not shown."));
  }
  if (data.related_message) {
    body.append(label("RELATED OUTBOX MESSAGE"),
      el("p", "detail-note", "This message was recorded as a reply to this event."),
      relatedButton(`${data.related_message.destination} · ${outboundStates[data.related_message.state]?.[1] || data.related_message.state}`,
        () => openMessage(data.related_message.message_id)));
  }
}

function messageContent(data) {
  const body = $("#detail-body");
  const current = outboundInfo(data.state, data) || ["Outbound message", data.state, "This is the current recorded state."];
  const description = data.state === "sending" && data.lease_expired ?
    "The send lease expired; a sender may retry. The previous attempt's outcome may be unknown." : current[2];
  const entries = [
    ["Message ID", data.message_id],
    ["Destination", data.destination],
    ["Producer", data.producer],
    ["Queued", dateText(data.created_at)],
    ["Attempts", count(data.attempts)],
    ["Last result", data.last_result ? resultLabels[data.last_result] || data.last_result : "Not recorded"],
  ];
  if (data.http_status !== null) entries.push(["HTTP status", data.http_status]);
  body.replaceChildren(
    badge(data.state === "sending" && data.lease_expired ? "Lease expired" : current[1], tone(data.state)),
    el("p", "detail-description", description),
    label("MESSAGE DETAILS"),
    facts(entries),
    el("p", "detail-note", "Only the latest outcome is recorded; individual send attempt times and downstream processing are not available."),
  );
  if (data.source_event) {
    body.append(label("RELATED INCOMING EVENT"),
      relatedButton(`View ${data.source_event}`, () => openEvent(data.source_event)));
  } else {
    body.append(label("RELATED INCOMING EVENT"),
      el("p", "detail-note", "This publication is not linked to an incoming event."));
  }
}

async function loadDetail(kind, id, render) {
  const request = ++state.detailRequest;
  openDialog(kind === "events" ? "INCOMING EVENT" : "OUTBOX MESSAGE", kind === "events" ? "Event details" : "Message details");
  try {
    const data = await api(`/api/${kind}/${encodeURIComponent(id)}`);
    if (request === state.detailRequest && $("#detail-dialog").open) render(data);
  } catch (error) {
    if (request === state.detailRequest && $("#detail-dialog").open) {
      $("#detail-body").replaceChildren(el("p", "notice", error.message));
    }
  }
}

function openEvent(id) { return loadDetail("events", id, eventContent); }
function openMessage(id) { return loadDetail("messages", id, messageContent); }
function openActivity(item) {
  if (item.message_id) openMessage(item.message_id);
  else if (item.event_id) openEvent(item.event_id);
  else openAudit(item);
}

function bindControls() {
  for (const link of $$("[data-view]")) link.addEventListener("click", () => navigate(link.dataset.view));
  for (const link of $$("[data-go]")) link.addEventListener("click", () => navigate(link.dataset.go));
  $("#refresh").addEventListener("click", refresh);
  $("#detail-close").addEventListener("click", closeDialog);
  $("#detail-dialog").addEventListener("close", () => { state.detailRequest++; });

  let activityTimer;
  $("#activity-search").addEventListener("input", (event) => {
    state.activity.q = event.target.value;
    state.activity.offset = 0;
    markPending("activity");
    clearTimeout(activityTimer);
    activityTimer = setTimeout(() => { if (state.view === "activity") refresh(); }, 250);
  });
  for (const name of ["direction", "status", "period"]) {
    $(`#activity-${name}`).addEventListener("change", (event) => {
      state.activity[name] = event.target.value;
      state.activity.offset = 0;
      markPending("activity");
      refresh();
    });
  }
  $("#activity-previous").addEventListener("click", () => {
    state.activity.offset = Math.max(0, state.activity.offset - PAGE_SIZE);
    markPending("activity");
    refresh();
  });
  $("#activity-next").addEventListener("click", () => {
    if (state.activity.hasMore) { state.activity.offset += PAGE_SIZE; markPending("activity"); refresh(); }
  });

  for (const tab of $$("[data-kind]")) tab.addEventListener("click", () => {
    state.connections.offset = 0;
    setConnectionKind(tab.dataset.kind);
    markPending("connections");
    refresh();
  });
  let connectionTimer;
  $("#connection-search").addEventListener("input", (event) => {
    state.connections.q = event.target.value;
    state.connections.offset = 0;
    markPending("connections");
    clearTimeout(connectionTimer);
    connectionTimer = setTimeout(() => { if (state.view === "connections") refresh(); }, 250);
  });
  $("#connection-previous").addEventListener("click", () => {
    state.connections.offset = Math.max(0, state.connections.offset - PAGE_SIZE);
    markPending("connections");
    refresh();
  });
  $("#connection-next").addEventListener("click", () => {
    if (state.connections.hasMore) { state.connections.offset += PAGE_SIZE; markPending("connections"); refresh(); }
  });
}

initializeSession();
bindControls();
refresh();
setInterval(() => { if (state.token && !document.hidden) refresh(); }, 15_000);
