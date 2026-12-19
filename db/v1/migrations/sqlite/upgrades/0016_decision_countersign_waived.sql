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
-- carve-out and 0013's rowid comparison) so countersign_waived is covered: an update that
-- changes it aborts like every other judged column.
-- 0013's replace, reused-id and nonpositive-rowid guards are kept as they are, so no decision
-- can sit at a nonpositive rowid and none moves here: the recreated update guard compares the
-- rowid, as 0013's did.
ALTER TABLE decision
    ADD COLUMN countersign_waived BOOLEAN NOT NULL DEFAULT 0
    CHECK (countersign_waived IN (0, 1))
    CHECK (
        NOT countersign_waived OR (
            assessment_id IS NOT NULL
            AND (
                (validity IS NOT NULL AND validity = 'not_affected')
                OR challenged_cvss_vector IS NOT NULL
            )
        )
    );

DROP TRIGGER IF EXISTS decision_reject_update;

-- the rowid is compared too, so UPDATE OR REPLACE can't trade a decision's rowid for another's
CREATE TRIGGER decision_reject_update
BEFORE UPDATE ON decision
WHEN (
       NEW.id IS NOT OLD.id
    OR NEW.finding_id IS NOT OLD.finding_id
    OR NEW.assessment_id IS NOT OLD.assessment_id
    OR NEW.fixed_repository_ref_id IS NOT OLD.fixed_repository_ref_id
    OR NEW.repository_ref_id IS NOT OLD.repository_ref_id
    OR NEW.restates_id IS NOT OLD.restates_id
    OR NEW.artifact_id IS NOT OLD.artifact_id
    OR NEW.statement_key IS NOT OLD.statement_key
    OR NEW.validity IS NOT OLD.validity
    OR NEW.resolution IS NOT OLD.resolution
    OR NEW.evidence_grade IS NOT OLD.evidence_grade
    OR NEW.reason IS NOT OLD.reason
    OR NEW.severity IS NOT OLD.severity
    OR NEW.source_channel IS NOT OLD.source_channel
    OR NEW.actor IS NOT OLD.actor
    OR NEW.rationale IS NOT OLD.rationale
    OR NEW.ticket IS NOT OLD.ticket
    OR NEW.auto_accept_tier IS NOT OLD.auto_accept_tier
    OR NEW.occurred_at IS NOT OLD.occurred_at
    OR NEW.created_at IS NOT OLD.created_at
    OR NEW.challenged_cvss_vector IS NOT OLD.challenged_cvss_vector
    OR NEW.from_fingerprint_algo IS NOT OLD.from_fingerprint_algo
    OR NEW.from_fingerprint IS NOT OLD.from_fingerprint
    OR NEW.to_fingerprint_algo IS NOT OLD.to_fingerprint_algo
    OR NEW.to_fingerprint IS NOT OLD.to_fingerprint
    OR NEW.move_assessment_id IS NOT OLD.move_assessment_id
    OR NEW.countersign_waived IS NOT OLD.countersign_waived
    OR NEW.rowid IS NOT OLD.rowid
)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only outside the state projection');
END;
