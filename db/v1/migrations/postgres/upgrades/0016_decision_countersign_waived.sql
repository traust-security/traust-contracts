-- A machine decision whose countersign the adopter's policy waived, stamped when it is written:
-- countersign_waived marks an assessment's not_affected, or an assessment's challenged CVSS
-- vector (decision.challenged_cvss_vector, 0007), that met the adopter's review.countersign bar,
-- so it stands without a person's countersign. Countersign phase 2 is its writer: traust-core
-- decides the policy when it writes the decision, and the stamp records that event. A later
-- policy change never re-reads an old decision, so the outcome is stored, not derived.
--
-- auto_accept_tier stays the false-positive stamp: the decision's own CHECK keeps it to an
-- assessment's false_positive, and this script leaves that CHECK and its rows as they are.
-- Widening it would rebuild decision on SQLite, which the channel can't do on a populated store
-- (review_item, decision_approver, decision_divergence, ledger_events and decision itself
-- reference decision(id) ON DELETE RESTRICT).
-- countersign_waived covers the phase-2 conditions in a column of its own: only on an
-- assessment's decision (never an actor's), and only on a not_affected or a challenged vector.
-- Whether the vector lowers the score is core's to check (its calculator scores the vector; the
-- store never does), as is the policy that waived it. Two columns now say a decision stands
-- without a person: a reader treats a decision as standing unreviewed when either is set.
-- Set at insert only, like every judged column: the decision is append-only. Existing decisions
-- keep it FALSE (no waiver recorded); nothing is backfilled. traust-core's statement_key covers
-- it when it is set, so a waived and an unwaived statement of one verdict are two statements.
--
-- destructive: recreate the decision append-only guard (0013's, with 0002's projection
-- carve-out) so countersign_waived is covered: an update that changes it aborts like every
-- other judged column. 0013's delete guard and the truncate guard are kept as they are.
ALTER TABLE traust.decision
    ADD COLUMN countersign_waived BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT chk_decision_countersign_waived CHECK (
        NOT countersign_waived OR (
            assessment_id IS NOT NULL
            AND (
                (validity IS NOT NULL AND validity = 'not_affected')
                OR challenged_cvss_vector IS NOT NULL
            )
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
    OR NEW.countersign_waived IS DISTINCT FROM OLD.countersign_waived
)
EXECUTE FUNCTION traust.reject_mutation();
