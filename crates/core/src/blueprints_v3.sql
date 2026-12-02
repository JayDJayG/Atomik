CREATE TABLE blueprints (
    reference TEXT PRIMARY KEY NOT NULL,
    manifest TEXT NOT NULL
);
CREATE TRIGGER blueprint_no_update BEFORE UPDATE ON blueprints BEGIN
    SELECT RAISE(ABORT,'blueprint versions are immutable');
END;
CREATE TRIGGER blueprint_no_delete BEFORE DELETE ON blueprints BEGIN
    SELECT RAISE(ABORT,'listeners pin installed blueprint versions');
END;
CREATE TABLE disabled_blueprints (
    reference TEXT PRIMARY KEY NOT NULL REFERENCES blueprints(reference),
    disabled_at INTEGER NOT NULL DEFAULT (unixepoch())
);
PRAGMA user_version = 3;
