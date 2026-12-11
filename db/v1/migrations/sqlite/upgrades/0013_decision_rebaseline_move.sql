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
-- every other judged column. On SQLite, also drop the two connection-local tables that stage
-- the rowid relocation below (they hold no stored data).
-- A decision at a nonpositive rowid would sit outside the replace guard below (SQLite hands a
-- BEFORE INSERT trigger rowid -1 when the writer names none, so only a positive rowid can be
-- compared): each such row moves to a free positive rowid first, the smallest ones unused. With
-- N decisions of which n sit at nonpositive rowids, 1..N holds at least n free rowids, so every
-- row lands, with no arithmetic on rowids that could overflow. The mapping is staged in two connection-local tables numbered by their
-- own rowids, then applied with a correlated update: syntax every SQLite the channel runs on
-- accepts (no UPDATE ... FROM, no window functions). The rowid is the store's own handle, never
-- data: the row's declared id, its columns and every reference to it are unchanged. The update
-- guard below compares the rowid from here on.
CREATE TEMP TABLE decision_rowid_moving_0013 (
    k INTEGER PRIMARY KEY,
    old_rowid INTEGER NOT NULL UNIQUE
);

INSERT INTO decision_rowid_moving_0013 (old_rowid)
SELECT rowid FROM decision WHERE rowid <= 0 ORDER BY rowid;

CREATE TEMP TABLE decision_rowid_free_0013 (
    k INTEGER PRIMARY KEY,
    new_rowid INTEGER NOT NULL UNIQUE
);

-- The search walks rowids upward from 1, checks each with an indexed rowid lookup, and stops
-- once it has found as many free ones as there are rows to move: it never builds the set of
-- occupied rowids, and a store with no such row walks nothing.
WITH RECURSIVE candidate(rowid_value, found) AS (
    SELECT 0, 0 WHERE EXISTS (SELECT 1 FROM decision_rowid_moving_0013)
    UNION ALL
    SELECT
        rowid_value + 1,
        found + (NOT EXISTS (SELECT 1 FROM decision WHERE rowid = rowid_value + 1))
    FROM candidate
    WHERE found < (SELECT count(*) FROM decision_rowid_moving_0013)
)
INSERT INTO decision_rowid_free_0013 (new_rowid)
SELECT rowid_value FROM candidate
WHERE rowid_value > 0
  AND NOT EXISTS (SELECT 1 FROM decision WHERE rowid = candidate.rowid_value)
ORDER BY rowid_value;

UPDATE decision
SET rowid = (
    SELECT f.new_rowid
    FROM decision_rowid_moving_0013 AS m
    JOIN decision_rowid_free_0013 AS f ON f.k = m.k
    WHERE m.old_rowid = decision.rowid
)
WHERE rowid <= 0;

DROP TABLE decision_rowid_moving_0013;

DROP TABLE decision_rowid_free_0013;

ALTER TABLE decision
    ADD COLUMN from_fingerprint_algo TEXT CHECK (
        from_fingerprint_algo IS NULL
        OR (typeof(from_fingerprint_algo) = 'text' AND from_fingerprint_algo <> '')
    );

ALTER TABLE decision
    ADD COLUMN from_fingerprint TEXT CHECK (
        from_fingerprint IS NULL OR (typeof(from_fingerprint) = 'text' AND from_fingerprint <> '')
    );

ALTER TABLE decision
    ADD COLUMN to_fingerprint_algo TEXT CHECK (
        to_fingerprint_algo IS NULL
        OR (typeof(to_fingerprint_algo) = 'text' AND to_fingerprint_algo <> '')
    );

ALTER TABLE decision
    ADD COLUMN to_fingerprint TEXT CHECK (
        to_fingerprint IS NULL OR (typeof(to_fingerprint) = 'text' AND to_fingerprint <> '')
    );

-- the move's audit (a UUID-shaped text key, as the view's contract has it: SQLite's assessment
-- keys are text by affinity only), and the move's rule on its last column: all five or none,
-- only on baseline_rewrite, from != to
ALTER TABLE decision
    ADD COLUMN move_assessment_id TEXT REFERENCES assessment(id) ON DELETE RESTRICT CHECK (
        move_assessment_id IS NULL OR (
            typeof(move_assessment_id) = 'text'
            AND move_assessment_id GLOB replace(
                'XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX', 'X', '[0-9a-fA-F]'
            )
        )
    ) CHECK (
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
    OR NEW.rowid IS NOT OLD.rowid
)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only outside the state projection');
END;

-- SQLite's REPLACE deletes a conflicting row without firing its delete guard (unless recursive
-- triggers are on). An insert that is a recorded statement (finding_id, statement_key) records
-- nothing whatever its conflict clause: the outcome of core's ON CONFLICT DO NOTHING, so a
-- retry stays a no-op and a recorded move stands. One that reuses a recorded decision's id for
-- another statement is refused, never skipped as a retry. The two conditions never overlap.
CREATE TRIGGER IF NOT EXISTS decision_reject_reused_id
BEFORE INSERT ON decision
WHEN EXISTS (
    SELECT 1 FROM decision
    WHERE id = NEW.id
      AND (finding_id IS NOT NEW.finding_id OR statement_key IS NOT NEW.statement_key)
)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only: a recorded id is another statement''s');
END;

CREATE TRIGGER IF NOT EXISTS decision_reject_replace
BEFORE INSERT ON decision
WHEN EXISTS (
    SELECT 1 FROM decision
    WHERE finding_id = NEW.finding_id AND statement_key = NEW.statement_key
)
AND NOT EXISTS (
    SELECT 1 FROM decision
    WHERE id = NEW.id
      AND (finding_id IS NOT NEW.finding_id OR statement_key IS NOT NEW.statement_key)
)
BEGIN
  SELECT RAISE(IGNORE);
END;

-- A replacement keyed only on the hidden rowid is refused: only a positive rowid is compared,
-- and no decision is ever placed at a nonpositive one (moved above; refused below).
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
