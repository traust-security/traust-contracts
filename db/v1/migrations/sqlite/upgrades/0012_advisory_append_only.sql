-- advisory and advisory_package become append-only: the standard reject-mutation guards (no
-- update, no delete; SQLite has no truncate), as on occurrence, artifact and sbom. traust-core only ever
-- inserts their rows (get_or_add: an INSERT ... ON CONFLICT DO NOTHING), so a guard changes
-- no write it makes; it lets a reader trust that a row it reads is the row recorded at
-- created_at, which traust-core's computed report-row identity relies on (D31 as restated
-- 2026-12-09): an alias's canonical advisory and an advisory's package links, read as of a
-- report's admission, are never rewritten later. The baseline's touch triggers stay; with no
-- update admitted they never fire. A future correction or merge of these rows (a feed fix, a
-- case-fold of package names) lifts the guard inside its own upgrade transaction and
-- restores it there, as the channel allows. Additive only: no row changes.
-- SQLite's REPLACE conflict policy deletes a conflicting row without firing its delete guard
-- (unless recursive triggers are on), so an insert that conflicts with a recorded row, on its
-- id or its natural key, records nothing whatever its conflict clause: the same outcome as
-- core's ON CONFLICT DO NOTHING, and the recorded row stands. (PostgreSQL has no REPLACE.)
CREATE TRIGGER IF NOT EXISTS advisory_reject_replace
BEFORE INSERT ON advisory
WHEN EXISTS (SELECT 1 FROM advisory WHERE id = NEW.id OR identifier = NEW.identifier)
BEGIN
  SELECT RAISE(IGNORE);
END;

CREATE TRIGGER IF NOT EXISTS advisory_package_reject_replace
BEFORE INSERT ON advisory_package
WHEN EXISTS (
    SELECT 1 FROM advisory_package
    WHERE id = NEW.id OR (advisory_id = NEW.advisory_id AND package_id = NEW.package_id)
)
BEGIN
  SELECT RAISE(IGNORE);
END;

-- A replacement keyed only on the hidden rowid (a writer naming a recorded row's positive rowid)
-- would delete that row the same way; it is refused. SQLite hands a BEFORE INSERT trigger
-- rowid -1 when the writer names none, so only a positive rowid is compared: an ordinary insert,
-- and core's get_or_add, never match, even beside a row a writer once placed at rowid -1. A
-- writer naming rowid -1 itself is indistinguishable from one naming none.
CREATE TRIGGER IF NOT EXISTS advisory_reject_rowid_replace
BEFORE INSERT ON advisory
WHEN NEW.rowid > 0 AND EXISTS (SELECT 1 FROM advisory WHERE rowid = NEW.rowid)
BEGIN
  SELECT RAISE(ABORT, 'advisory rows are append-only: a recorded rowid is never replaced');
END;

CREATE TRIGGER IF NOT EXISTS advisory_package_reject_rowid_replace
BEFORE INSERT ON advisory_package
WHEN NEW.rowid > 0 AND EXISTS (SELECT 1 FROM advisory_package WHERE rowid = NEW.rowid)
BEGIN
  SELECT RAISE(ABORT, 'advisory_package rows are append-only: a recorded rowid is never replaced');
END;

CREATE TRIGGER IF NOT EXISTS advisory_reject_update
BEFORE UPDATE ON advisory BEGIN
  SELECT RAISE(ABORT, 'advisory rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS advisory_reject_delete
BEFORE DELETE ON advisory BEGIN
  SELECT RAISE(ABORT, 'advisory rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS advisory_package_reject_update
BEFORE UPDATE ON advisory_package BEGIN
  SELECT RAISE(ABORT, 'advisory_package rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS advisory_package_reject_delete
BEFORE DELETE ON advisory_package BEGIN
  SELECT RAISE(ABORT, 'advisory_package rows are append-only');
END;
