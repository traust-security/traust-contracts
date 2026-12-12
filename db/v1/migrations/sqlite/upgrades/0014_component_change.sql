-- The same table the baseline carries, added to a store that predates it (additive: one table,
-- its index and its append-only guards; SQLite has no truncate). Fresh stores bootstrap
-- the guards with the table, so OR REPLACE / IF NOT EXISTS adds only the stamp.
CREATE TABLE IF NOT EXISTS component_change (
    id TEXT NOT NULL DEFAULT (uuid()),
    release_id TEXT NOT NULL REFERENCES release(id) ON DELETE RESTRICT,
    repository_id TEXT NOT NULL REFERENCES repository(id) ON DELETE RESTRICT,
    previous_repository_ref_id TEXT REFERENCES repository_ref(id) ON DELETE RESTRICT,
    new_repository_ref_id TEXT NOT NULL REFERENCES repository_ref(id) ON DELETE RESTRICT,
    actor TEXT NOT NULL CHECK (actor <> ''),
    changed_at TEXT NOT NULL,
    PRIMARY KEY (id),
    CHECK (previous_repository_ref_id IS NULL
        OR previous_repository_ref_id <> new_repository_ref_id)
);

CREATE INDEX IF NOT EXISTS idx_component_change_component
    ON component_change (release_id, repository_id, changed_at);

-- SQLite REPLACE can bypass DELETE triggers when recursive_triggers is disabled.
CREATE TRIGGER IF NOT EXISTS component_change_reject_replacement
BEFORE INSERT ON component_change
WHEN EXISTS (SELECT 1 FROM component_change WHERE id = NEW.id) BEGIN
    SELECT RAISE(ABORT, 'component_change rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS component_change_reject_update
BEFORE UPDATE ON component_change BEGIN
  SELECT RAISE(ABORT, 'component_change rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS component_change_reject_delete
BEFORE DELETE ON component_change BEGIN
  SELECT RAISE(ABORT, 'component_change rows are append-only');
END;
