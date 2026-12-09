-- 0009's role is the report's marker (baseline or cumulative): no other kind of artifact
-- carries one. SQLite cannot add a check to an existing table, so two triggers scope the
-- role to kind = 'report' on insert and update. Additive only.
CREATE TRIGGER artifact_role_report_insert
BEFORE INSERT ON artifact
WHEN NEW.role IS NOT NULL AND NEW.kind IS NOT 'report'
BEGIN
  SELECT RAISE(ABORT, 'artifact role is a report marker');
END;

CREATE TRIGGER artifact_role_report_update
BEFORE UPDATE ON artifact
WHEN NEW.role IS NOT NULL AND NEW.kind IS NOT 'report'
BEGIN
  SELECT RAISE(ABORT, 'artifact role is a report marker');
END;

-- rowid is the table's hidden key (a text primary key leaves it in place): 0009's update
-- guard does not compare it, and UPDATE OR REPLACE could trade it away without firing the
-- delete guard when recursive triggers are off.
CREATE TRIGGER artifact_reject_rowid_update
BEFORE UPDATE ON artifact
WHEN NEW.rowid IS NOT OLD.rowid
BEGIN
  SELECT RAISE(ABORT, 'artifact rows are append-only outside the role stamp');
END;

-- Existing rows, checked as PostgreSQL's constraint validates them: a no-op self-assignment
-- that fires the update trigger above on any non-report row already carrying a role, so the
-- upgrade fails rather than leaving the row in place.
UPDATE artifact SET role = role WHERE role IS NOT NULL AND kind IS NOT 'report';
