-- The artifact's role: which job the document does, when the document's schema cannot say
-- it. kind = schema = 'report' carries both the baseline security audit
-- (SecurityAuditArtifact, role 'baseline') and the cumulative restatement
-- (FindingsCurrentArtifact, role 'cumulative'), so the row needs the marker the schema cannot
-- provide; every other artifact records no role (NULL - the standard and the unknown).
-- Existing rows arrive NULL; core's data channel stamps the report artifacts from what the
-- runs recorded (earliest per repository is the baseline, the rest are cumulative).
-- destructive: recreate the artifact append-only guard with a role carve-out — an update that
-- changes anything but the role stamp still aborts.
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
)
BEGIN
  SELECT RAISE(ABORT, 'artifact rows are append-only outside the role stamp');
END;

ALTER TABLE artifact
    ADD COLUMN role TEXT CHECK (role IS NULL OR role IN ('baseline', 'cumulative'));
