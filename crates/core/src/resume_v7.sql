ALTER TABLE wake_profiles ADD COLUMN allow_resume INTEGER NOT NULL DEFAULT 0 CHECK(allow_resume IN (0,1));
ALTER TABLE listeners ADD COLUMN session_id TEXT;
PRAGMA user_version = 7;
