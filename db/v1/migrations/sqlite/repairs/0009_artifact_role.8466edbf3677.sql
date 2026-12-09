-- Repair for a store stamped with 0009_artifact_role's superseded bytes (sha256 8466edbf3677…):
-- it brings that store to the current 0009's rules, and the runner then re-stamps 0009 with the
-- current digest in the same transaction. The superseded 0009 lacked two guards: the update
-- guard did not compare rowid, and the role CHECK did not require kind = 'report'. The runner
-- refuses this repair, before running it, when an artifact that is not a report already
-- carries a role.
-- destructive: recreate the artifact append-only guard exactly as the current 0009 defines it,
-- with rowid compared.
DROP TRIGGER IF EXISTS artifact_reject_update;

CREATE TRIGGER artifact_reject_update
BEFORE UPDATE ON artifact
WHEN (
       NEW.id IS NOT OLD.id
    OR NEW.assessment_id IS NOT OLD.assessment_id
    OR NEW.run_order_id IS NOT OLD.run_order_id
    OR NEW.digest IS NOT OLD.digest
    OR NEW.kind IS NOT OLD.kind
    OR NEW.uri IS NOT OLD.uri
    OR NEW.created_at IS NOT OLD.created_at
    OR NEW.rowid IS NOT OLD.rowid
)
BEGIN
  SELECT RAISE(ABORT, 'artifact rows are append-only outside the role stamp');
END;

-- Only a report carries a role. The current 0009 says so in the role column's CHECK, but SQLite
-- cannot change an existing column's CHECK without rebuilding the table, and artifact is
-- append-only and referenced by foreign keys. These triggers enforce the same rule instead, on
-- insert and on any update that sets a role or a kind.
CREATE TRIGGER artifact_role_report_only_insert
BEFORE INSERT ON artifact
WHEN NEW.role IS NOT NULL AND NEW.kind IS NOT 'report'
BEGIN
  SELECT RAISE(ABORT, 'only a report artifact carries a role');
END;

CREATE TRIGGER artifact_role_report_only_update
BEFORE UPDATE OF role, kind ON artifact
WHEN NEW.role IS NOT NULL AND NEW.kind IS NOT 'report'
BEGIN
  SELECT RAISE(ABORT, 'only a report artifact carries a role');
END;
