-- The artifact's role: which job the document does, when the document's schema cannot say
-- it. kind = schema = 'report' carries both the baseline security audit
-- (SecurityAuditArtifact, role 'baseline') and the cumulative restatement
-- (FindingsCurrentArtifact, role 'cumulative'), so the row needs the marker the schema cannot
-- provide; every other artifact records no role (NULL - the standard and the unknown).
-- Existing rows arrive NULL; core's data channel stamps the report artifacts from what the
-- runs recorded (earliest per repository is the baseline, the rest are cumulative).
-- destructive: recreate the artifact append-only guard with a role carve-out — an update that
-- changes anything but the role stamp still aborts. The delete refusal moved to its own
-- trigger so the carve-out never admits a deletion.
DROP TRIGGER IF EXISTS artifact_reject_mutation ON traust.artifact;

CREATE TRIGGER artifact_reject_mutation
BEFORE UPDATE ON traust.artifact
FOR EACH ROW
WHEN (
       NEW.id IS DISTINCT FROM OLD.id
    OR NEW.assessment_id IS DISTINCT FROM OLD.assessment_id
    OR NEW.run_order_id IS DISTINCT FROM OLD.run_order_id
    OR NEW.digest IS DISTINCT FROM OLD.digest
    OR NEW.kind IS DISTINCT FROM OLD.kind
    OR NEW.uri IS DISTINCT FROM OLD.uri
    OR NEW.created_at IS DISTINCT FROM OLD.created_at
)
EXECUTE FUNCTION traust.reject_mutation();

DROP TRIGGER IF EXISTS artifact_reject_delete ON traust.artifact;

CREATE TRIGGER artifact_reject_delete
BEFORE DELETE ON traust.artifact
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

ALTER TABLE traust.artifact
    ADD COLUMN role TEXT CHECK (
        role IS NULL OR (kind = 'report' AND role IN ('baseline', 'cumulative'))
    );
