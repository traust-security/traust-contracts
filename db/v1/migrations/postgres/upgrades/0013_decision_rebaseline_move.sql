-- A rebaseline move on the decision that confirms it: the fingerprint a finding had (from_*)
-- and the one it takes (to_*), each with its recipe id, and the move's audit
-- (move_assessment_id: the assessment the move was settled from), recorded on the
-- baseline_rewrite decision traust-core's settle_move writes when a person accepts a
-- rebaseline_mapping review. A confirmed move is an event, so it is stored, as finding claims
-- already are: a report row whose stated identity was the old fingerprint still finds its
-- finding by an exact lookup of the current fingerprint or a recorded from (traust-core
-- computes a row's finding, D31 as restated 2026-12-09), and the moves are the finding's
-- audit trail. The audit names which side of the move a report was admitted on, so two
-- findings swapping identities through a third leave a report one reading, not two. It is
-- its own column: the decision refuses assessment_id beside an actor, and settle_move's
-- decision is a person's.
-- All five or none, and only on a baseline_rewrite decision: a move needs both ends and its
-- audit, and no other reason moves an identity. A move changes the fingerprint (from is never
-- to). Set at insert only, like every judged column: the decision is append-only. Existing
-- decisions keep them NULL (no move recorded); nothing is backfilled. traust-core's
-- statement_key covers the five when they are set, so two moves of one finding are two
-- statements, not a retry.
--
-- destructive: recreate the decision append-only guard (0007's, with 0002's projection
-- carve-out) so the five move columns are covered: an update that changes one aborts like
-- every other judged column.
ALTER TABLE traust.decision
    ADD COLUMN from_fingerprint_algo TEXT CHECK (from_fingerprint_algo <> ''),
    ADD COLUMN from_fingerprint TEXT CHECK (from_fingerprint <> ''),
    ADD COLUMN to_fingerprint_algo TEXT CHECK (to_fingerprint_algo <> ''),
    ADD COLUMN to_fingerprint TEXT CHECK (to_fingerprint <> ''),
    ADD COLUMN move_assessment_id UUID REFERENCES traust.assessment(id) ON DELETE RESTRICT,
    ADD CONSTRAINT chk_decision_rebaseline_move CHECK (
        (
            from_fingerprint_algo IS NULL AND from_fingerprint IS NULL
            AND to_fingerprint_algo IS NULL AND to_fingerprint IS NULL
            AND move_assessment_id IS NULL
        )
        OR (
            from_fingerprint_algo IS NOT NULL AND from_fingerprint IS NOT NULL
            AND to_fingerprint_algo IS NOT NULL AND to_fingerprint IS NOT NULL
            AND move_assessment_id IS NOT NULL
            AND reason IS NOT NULL AND reason = 'baseline_rewrite'
            AND (from_fingerprint_algo <> to_fingerprint_algo OR from_fingerprint <> to_fingerprint)
        )
    );

DROP TRIGGER IF EXISTS decision_reject_mutation ON traust.decision;

CREATE TRIGGER decision_reject_mutation
BEFORE UPDATE ON traust.decision
FOR EACH ROW
WHEN (
       NEW.id IS DISTINCT FROM OLD.id
    OR NEW.finding_id IS DISTINCT FROM OLD.finding_id
    OR NEW.assessment_id IS DISTINCT FROM OLD.assessment_id
    OR NEW.fixed_repository_ref_id IS DISTINCT FROM OLD.fixed_repository_ref_id
    OR NEW.repository_ref_id IS DISTINCT FROM OLD.repository_ref_id
    OR NEW.restates_id IS DISTINCT FROM OLD.restates_id
    OR NEW.artifact_id IS DISTINCT FROM OLD.artifact_id
    OR NEW.statement_key IS DISTINCT FROM OLD.statement_key
    OR NEW.validity IS DISTINCT FROM OLD.validity
    OR NEW.resolution IS DISTINCT FROM OLD.resolution
    OR NEW.evidence_grade IS DISTINCT FROM OLD.evidence_grade
    OR NEW.reason IS DISTINCT FROM OLD.reason
    OR NEW.severity IS DISTINCT FROM OLD.severity
    OR NEW.source_channel IS DISTINCT FROM OLD.source_channel
    OR NEW.actor IS DISTINCT FROM OLD.actor
    OR NEW.rationale IS DISTINCT FROM OLD.rationale
    OR NEW.ticket IS DISTINCT FROM OLD.ticket
    OR NEW.auto_accept_tier IS DISTINCT FROM OLD.auto_accept_tier
    OR NEW.occurred_at IS DISTINCT FROM OLD.occurred_at
    OR NEW.created_at IS DISTINCT FROM OLD.created_at
    OR NEW.challenged_cvss_vector IS DISTINCT FROM OLD.challenged_cvss_vector
    OR NEW.from_fingerprint_algo IS DISTINCT FROM OLD.from_fingerprint_algo
    OR NEW.from_fingerprint IS DISTINCT FROM OLD.from_fingerprint
    OR NEW.to_fingerprint_algo IS DISTINCT FROM OLD.to_fingerprint_algo
    OR NEW.to_fingerprint IS DISTINCT FROM OLD.to_fingerprint
    OR NEW.move_assessment_id IS DISTINCT FROM OLD.move_assessment_id
)
EXECUTE FUNCTION traust.reject_mutation();

-- A decision is never deleted: 0002 recreated decision_reject_mutation as an update guard only,
-- which left PostgreSQL decisions deletable; a recorded move is the only record of the identity
-- a finding had. A separate delete guard, so the update guard's projection carve-out never
-- admits a deletion (decision_reject_truncate already refuses a truncate).
CREATE TRIGGER decision_reject_delete
BEFORE DELETE ON traust.decision
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();
