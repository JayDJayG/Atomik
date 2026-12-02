CREATE TABLE outbox_destinations (
    reference TEXT PRIMARY KEY NOT NULL,
    policy TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))
);
CREATE TRIGGER outbox_policy_immutable BEFORE UPDATE OF reference,policy ON outbox_destinations
BEGIN SELECT RAISE(ABORT,'outbox destination versions are immutable'); END;
CREATE TABLE publish_grants (
    producer TEXT NOT NULL REFERENCES consumers(name),
    destination TEXT NOT NULL REFERENCES outbox_destinations(reference),
    PRIMARY KEY(producer,destination)
);
CREATE TABLE outbox_messages (
    id TEXT PRIMARY KEY NOT NULL,
    producer TEXT NOT NULL REFERENCES consumers(name),
    destination TEXT NOT NULL REFERENCES outbox_destinations(reference),
    publish_key TEXT NOT NULL,
    body TEXT NOT NULL,
    source_event TEXT UNIQUE REFERENCES events(id),
    source_claim_digest BLOB,
    state TEXT NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','sending','delivered','failed','cancelled')),
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    due INTEGER NOT NULL DEFAULT (unixepoch()),
    lease TEXT,
    lease_until INTEGER,
    http_status INTEGER,
    last_result TEXT,
    UNIQUE(producer,destination,publish_key),
    CHECK((source_event IS NULL) = (source_claim_digest IS NULL)),
    CHECK((state='sending') = (lease IS NOT NULL)),
    CHECK((lease IS NULL) = (lease_until IS NULL))
);
CREATE INDEX outbox_due ON outbox_messages(due) WHERE state='queued';
CREATE INDEX outbox_expiry ON outbox_messages(lease_until) WHERE state='sending';
CREATE INDEX outbox_producer_pending ON outbox_messages(producer) WHERE state IN ('queued','sending');
PRAGMA user_version = 4;
