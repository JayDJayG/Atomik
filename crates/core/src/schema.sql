CREATE TABLE registry_key (tag BLOB NOT NULL);
CREATE TABLE listeners (
    id TEXT PRIMARY KEY NOT NULL,
    spec TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired','cancelled')),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL,
    max_events INTEGER NOT NULL CHECK (max_events BETWEEN 1 AND 100),
    event_count INTEGER NOT NULL DEFAULT 0 CHECK (event_count BETWEEN 0 AND max_events),
    rate_window INTEGER NOT NULL DEFAULT 0,
    rate_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX active_expiry ON listeners(expires_at) WHERE status = 'active';
CREATE TABLE events (
    id TEXT PRIMARY KEY NOT NULL,
    listener_id TEXT NOT NULL REFERENCES listeners(id),
    delivery_key TEXT,
    received_at INTEGER NOT NULL DEFAULT (unixepoch()),
    payload TEXT NOT NULL,
    summary TEXT,
    UNIQUE(listener_id, delivery_key)
);
CREATE INDEX recent_events ON events(listener_id, received_at);
-- Manual listeners must never be retroactively executed by a future worker.
CREATE TABLE jobs (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES events(id),
    status TEXT NOT NULL CHECK (status = 'held')
);
CREATE TABLE audit (
    listener_id TEXT NOT NULL REFERENCES listeners(id),
    at INTEGER NOT NULL DEFAULT (unixepoch()),
    action TEXT NOT NULL,
    event_id TEXT REFERENCES events(id)
);
CREATE INDEX listener_audit ON audit(listener_id);
CREATE TRIGGER status_audit AFTER UPDATE OF status ON listeners
WHEN OLD.status != NEW.status BEGIN
    INSERT INTO audit(listener_id, action) VALUES (NEW.id, 'listener.' || NEW.status);
END;
PRAGMA user_version = 1;
