-- A rebaseline move on the decision that confirms it: the fingerprint a finding had (from_*)
-- and the one it takes (to_*), each with its recipe id, recorded on the baseline_rewrite
-- decision traust-core's settle_move writes when a person accepts a rebaseline_mapping
-- review. A confirmed move is an event, so it is stored, as finding claims already are: a
-- report row whose stated identity was the old fingerprint still finds its finding by an
-- exact lookup of the current fingerprint or any recorded from (traust-core computes a row's
-- finding, D31 as restated 2026-12-09), and the moves are the finding's audit trail.
-- All four or none, and only on a baseline_rewrite decision: a move needs both ends, and no
-- other reason moves an identity. A move changes the fingerprint (from is never to). Set at
-- insert only, like every judged column: the decision is append-only. Existing decisions keep
-- them NULL (no move recorded); nothing is backfilled. traust-core's statement_key covers the
-- four when they are set, so two moves of one finding are two statements, not a retry.
--
-- destructive: recreate the decision append-only guard (0007's, with 0002's projection
-- carve-out) so the four move columns are covered: an update that changes one aborts like
-- every other judged column.
-- The store holds no decision at a nonpositive rowid, or this script stops here (abs() of the
-- smallest integer is SQLite's integer overflow error) and the runner applies nothing: such a
-- row would sit outside the replace guard below. Move it to a positive rowid first.
SELECT CASE WHEN EXISTS (SELECT 1 FROM decision WHERE rowid <= 0)
    THEN abs(-9223372036854775808) END;

ALTER TABLE decision
    ADD COLUMN from_fingerprint_algo TEXT CHECK (
        from_fingerprint_algo IS NULL OR (typeof(from_fingerprint_algo) = 'text' AND from_fingerprint_algo <> '')
    );

ALTER TABLE decision
    ADD COLUMN from_fingerprint TEXT CHECK (
        from_fingerprint IS NULL OR (typeof(from_fingerprint) = 'text' AND from_fingerprint <> '')
    );

ALTER TABLE decision
    ADD COLUMN to_fingerprint_algo TEXT CHECK (
        to_fingerprint_algo IS NULL OR (typeof(to_fingerprint_algo) = 'text' AND to_fingerprint_algo <> '')
    );

-- the move's rule, on its last column: all four or none, only on baseline_rewrite, from != to
ALTER TABLE decision
    ADD COLUMN to_fingerprint TEXT CHECK (
        to_fingerprint IS NULL OR (typeof(to_fingerprint) = 'text' AND to_fingerprint <> '')
    ) CHECK (
        (
            from_fingerprint_algo IS NULL AND from_fingerprint IS NULL
            AND to_fingerprint_algo IS NULL AND to_fingerprint IS NULL
        )
        OR (
            from_fingerprint_algo IS NOT NULL AND from_fingerprint IS NOT NULL
            AND to_fingerprint_algo IS NOT NULL AND to_fingerprint IS NOT NULL
            AND reason IS NOT NULL AND reason = 'baseline_rewrite'
            AND (from_fingerprint_algo <> to_fingerprint_algo OR from_fingerprint <> to_fingerprint)
        )
    );

DROP TRIGGER IF EXISTS decision_reject_update;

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
)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only outside the state projection');
END;

-- SQLite's REPLACE deletes a conflicting row without firing its delete guard (unless recursive
-- triggers are on). An insert conflicting with a recorded decision, on its id or its statement
-- (finding_id, statement_key), records nothing whatever its conflict clause: the outcome of
-- core's ON CONFLICT DO NOTHING, so a retry stays a no-op and a recorded move stands.
CREATE TRIGGER IF NOT EXISTS decision_reject_replace
BEFORE INSERT ON decision
WHEN EXISTS (
    SELECT 1 FROM decision
    WHERE id = NEW.id OR (finding_id = NEW.finding_id AND statement_key = NEW.statement_key)
)
BEGIN
  SELECT RAISE(IGNORE);
END;

-- A replacement keyed only on the hidden rowid is refused. SQLite hands a BEFORE INSERT trigger
-- rowid -1 when the writer names none, so only a positive rowid is compared, and no decision is
-- ever placed at a nonpositive rowid (the check above and the AFTER INSERT guard below).
CREATE TRIGGER IF NOT EXISTS decision_reject_rowid_replace
BEFORE INSERT ON decision
WHEN NEW.rowid > 0 AND EXISTS (SELECT 1 FROM decision WHERE rowid = NEW.rowid)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only: a recorded rowid is never replaced');
END;

CREATE TRIGGER IF NOT EXISTS decision_reject_nonpositive_rowid
AFTER INSERT ON decision
WHEN NEW.rowid <= 0
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only: no row is placed at a nonpositive rowid');
END;
