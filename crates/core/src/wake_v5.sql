CREATE TABLE wake_profiles (
    reference TEXT PRIMARY KEY NOT NULL,
    consumer TEXT NOT NULL UNIQUE REFERENCES consumers(name),
    blueprint TEXT NOT NULL REFERENCES blueprints(reference),
    instruction TEXT NOT NULL,
    max_delay_seconds INTEGER NOT NULL,
    remaining INTEGER NOT NULL CHECK(remaining >= 0),
    disabled INTEGER NOT NULL DEFAULT 0
);
-- Issued only after the host has acknowledged its durable copy. Never reissue
-- a permit, even if the host lost the response or restarted after spawning.
CREATE TABLE wake_starts (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES events(id)
);
PRAGMA user_version = 5;
