ALTER TABLE events ADD COLUMN body_digest BLOB;
CREATE UNIQUE INDEX builtin_retry ON events(listener_id, body_digest);
ALTER TABLE consumers ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1));
-- The original digest already binds existing wake journals. Keep that identity
-- separate from the current bearer verifier when a credential changes.
ALTER TABLE consumers ADD COLUMN journal_identity BLOB;
PRAGMA user_version = 6;
