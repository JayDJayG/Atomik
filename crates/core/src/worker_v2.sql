CREATE TABLE consumers (
    name TEXT PRIMARY KEY NOT NULL,
    token_digest BLOB NOT NULL UNIQUE
);
ALTER TABLE listeners ADD COLUMN consumer TEXT REFERENCES consumers(name);

ALTER TABLE jobs RENAME TO jobs_v1;
CREATE TABLE jobs (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES events(id),
    consumer TEXT REFERENCES consumers(name),
    status TEXT NOT NULL CHECK(status IN ('held','pending','leased','acknowledged')),
    record TEXT,
    lease_until_ms INTEGER,
    claim_digest BLOB,
    CHECK ((status = 'held' AND consumer IS NULL AND record IS NULL)
        OR (status != 'held' AND consumer IS NOT NULL AND record IS NOT NULL)),
    CHECK ((status = 'leased' AND lease_until_ms IS NOT NULL AND claim_digest IS NOT NULL)
        OR (status != 'leased' AND lease_until_ms IS NULL AND claim_digest IS NULL))
);
INSERT INTO jobs(event_id,status) SELECT event_id,status FROM jobs_v1;
DROP TABLE jobs_v1;
CREATE INDEX worker_queue ON jobs(consumer, status, lease_until_ms) WHERE consumer IS NOT NULL;
-- Even a gateway still running v1 must not accept a worker match as a held job.
CREATE TRIGGER job_owner_matches_listener BEFORE INSERT ON jobs
WHEN NEW.consumer IS NOT (
    SELECT l.consumer FROM events e JOIN listeners l ON l.id=e.listener_id WHERE e.id=NEW.event_id
) BEGIN
    SELECT RAISE(ABORT, 'job owner does not match listener binding');
END;
PRAGMA user_version = 2;
