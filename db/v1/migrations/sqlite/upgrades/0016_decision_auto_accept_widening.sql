-- The auto-accept stamp widened: decision.auto_accept_tier, which marks a machine verdict that
-- stands without a person's countersign, may now sit on an assessment's not_affected as well as
-- its false_positive, and on an assessment's decision carrying a challenged CVSS vector (0007's
-- challenged_cvss_vector). Countersign phase 2 lets an adopter's policy auto-accept a machine
-- not_affected and waive the countersign on a challenged vector that lowers the score; the stamp
-- is the record that the policy waived it, written once at insert like every judged column.
-- Whether a verdict met the bar stays traust-core's: its countersign policy
-- (review.countersign) decides, and only core's calculator knows whether a vector lowers the
-- score, so the store checks only that the stamp sits on an assessment's decision that could
-- carry it. An actor's (a person's) decision never carries the stamp: assessment_id is
-- required, and the decision already refuses an actor beside an assessment. A stamp with no
-- validity and no vector is still refused (written null-safe: a CHECK passes on NULL).
-- Existing decisions satisfy the widened rule (it admits everything the old one did), and
-- nothing is backfilled.
--
-- SQLite changes a CHECK only by rebuilding the table, its documented twelve-step procedure:
-- the runner applies this script as a declared rebuild (the sqlite-rebuild line below), with
-- foreign-key enforcement off around one transaction holding the script and its stamp, and
-- commits only when PRAGMA foreign_key_check reports nothing and decision keeps its row count,
-- columns, indexes and triggers. Every column keeps its definition, every row keeps its rowid
-- (the guards compare it), and decision_approver, decision_divergence, review_item and
-- ledger_events keep referencing decision(id) by name.
--
-- destructive: rebuild decision to widen its auto-accept CHECK - drop the old table once every
-- row is copied to decision_new, and recreate its four indexes and six append-only guards
-- (0013's, unchanged) on the rebuilt table.
-- sqlite-rebuild: decision
CREATE TABLE decision_new (
    id TEXT NOT NULL DEFAULT (uuid()),
    finding_id TEXT NOT NULL REFERENCES finding(id) ON DELETE RESTRICT,
    assessment_id TEXT REFERENCES assessment(id) ON DELETE RESTRICT,
    fixed_repository_ref_id TEXT REFERENCES repository_ref(id) ON DELETE RESTRICT,
    repository_ref_id TEXT REFERENCES repository_ref(id) ON DELETE RESTRICT,
    restates_id TEXT REFERENCES decision(id) ON DELETE RESTRICT,
    artifact_id TEXT REFERENCES artifact(id) ON DELETE RESTRICT,
    statement_key TEXT NOT NULL CHECK (statement_key <> ''),
    validity TEXT,
    resolution TEXT,
    evidence_grade TEXT,
    reason TEXT,
    severity TEXT,
    source_channel TEXT,
    actor TEXT,
    rationale TEXT,
    ticket TEXT,
    auto_accept_tier BOOLEAN NOT NULL DEFAULT 0 CHECK (auto_accept_tier IN (0, 1)),
    occurred_at TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    folded_state TEXT CHECK (
        folded_state IS NULL
        OR folded_state IN ('open', 'hardening', 'accepted', 'resolved', 'false_positive')
    ),
    folded_severity TEXT CHECK (
        folded_severity IS NULL
        OR folded_severity IN ('critical', 'high', 'medium', 'low', 'informational')
    ),
    folded_decided BOOLEAN CHECK (folded_decided IS NULL OR folded_decided IN (0, 1)),
    folded_proven BOOLEAN CHECK (folded_proven IS NULL OR folded_proven IN (0, 1)),
    folded_unverified BOOLEAN CHECK (
        folded_unverified IS NULL OR folded_unverified IN (0, 1)
    ),
    folded_policy_version TEXT,
    challenged_cvss_vector TEXT CHECK (
        challenged_cvss_vector IS NULL
        OR challenged_cvss_vector GLOB 'CVSS:3.[01]/?*'
        OR challenged_cvss_vector GLOB 'CVSS:4.0/?*'
    ),
    from_fingerprint_algo TEXT CHECK (
        from_fingerprint_algo IS NULL
        OR (typeof(from_fingerprint_algo) = 'text' AND from_fingerprint_algo <> '')
    ),
    from_fingerprint TEXT CHECK (
        from_fingerprint IS NULL OR (typeof(from_fingerprint) = 'text' AND from_fingerprint <> '')
    ),
    to_fingerprint_algo TEXT CHECK (
        to_fingerprint_algo IS NULL
        OR (typeof(to_fingerprint_algo) = 'text' AND to_fingerprint_algo <> '')
    ),
    to_fingerprint TEXT CHECK (
        to_fingerprint IS NULL OR (typeof(to_fingerprint) = 'text' AND to_fingerprint <> '')
    ),
    move_assessment_id TEXT REFERENCES assessment(id) ON DELETE RESTRICT CHECK (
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
    ),
    PRIMARY KEY (id),
    UNIQUE (finding_id, statement_key),
    CHECK (assessment_id IS NOT NULL OR actor IS NOT NULL),
    CHECK (assessment_id IS NULL OR actor IS NULL),
    CHECK (assessment_id IS NULL OR repository_ref_id IS NULL),
    CHECK (restates_id IS NULL OR (actor IS NOT NULL AND ticket IS NOT NULL
        AND reason IS NOT NULL AND rationale IS NOT NULL)),
    -- the widened rule: an assessment's false_positive or not_affected, or its challenged vector
    CHECK (NOT auto_accept_tier OR (assessment_id IS NOT NULL AND (
        (validity IS NOT NULL AND validity IN ('false_positive', 'not_affected'))
        OR challenged_cvss_vector IS NOT NULL
    )))
);

-- every row, at its own rowid: no trigger exists on decision_new yet, so none fires
INSERT INTO decision_new (
    rowid, id, finding_id, assessment_id, fixed_repository_ref_id, repository_ref_id,
    restates_id, artifact_id, statement_key, validity, resolution, evidence_grade, reason,
    severity, source_channel, actor, rationale, ticket, auto_accept_tier, occurred_at,
    created_at, folded_state, folded_severity, folded_decided, folded_proven, folded_unverified,
    folded_policy_version, challenged_cvss_vector, from_fingerprint_algo, from_fingerprint,
    to_fingerprint_algo, to_fingerprint, move_assessment_id
)
SELECT
    rowid, id, finding_id, assessment_id, fixed_repository_ref_id, repository_ref_id,
    restates_id, artifact_id, statement_key, validity, resolution, evidence_grade, reason,
    severity, source_channel, actor, rationale, ticket, auto_accept_tier, occurred_at,
    created_at, folded_state, folded_severity, folded_decided, folded_proven, folded_unverified,
    folded_policy_version, challenged_cvss_vector, from_fingerprint_algo, from_fingerprint,
    to_fingerprint_algo, to_fingerprint, move_assessment_id
FROM decision;

-- drops decision's indexes and triggers with it; enforcement is off, so the references to it
-- stay as written and nothing is deleted
DROP TABLE decision;

ALTER TABLE decision_new RENAME TO decision;

-- the indexes, as the baseline defines them (0002's same-named index never replaced it)
CREATE INDEX idx_decision_finding_occurred
    ON decision (finding_id, occurred_at);

CREATE INDEX idx_decision_occurred
    ON decision (occurred_at);

CREATE INDEX idx_decision_assessment
    ON decision (assessment_id)
    WHERE assessment_id IS NOT NULL;

CREATE INDEX idx_decision_nonmachine_recorded
    ON decision (created_at DESC)
    WHERE actor IS NOT NULL AND substr(actor, 1, 8) <> 'machine:';

-- the append-only guards, as 0013 left them
CREATE TRIGGER decision_reject_delete
BEFORE DELETE ON decision BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only');
END;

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

CREATE TRIGGER decision_reject_reused_id
BEFORE INSERT ON decision
WHEN EXISTS (
    SELECT 1 FROM decision
    WHERE id = NEW.id
      AND (finding_id IS NOT NEW.finding_id OR statement_key IS NOT NEW.statement_key)
)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only: a recorded id is another statement''s');
END;

CREATE TRIGGER decision_reject_replace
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

CREATE TRIGGER decision_reject_rowid_replace
BEFORE INSERT ON decision
WHEN NEW.rowid > 0 AND EXISTS (SELECT 1 FROM decision WHERE rowid = NEW.rowid)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only: a recorded rowid is never replaced');
END;

CREATE TRIGGER decision_reject_nonpositive_rowid
AFTER INSERT ON decision
WHEN NEW.rowid <= 0
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only: no row is placed at a nonpositive rowid');
END;
