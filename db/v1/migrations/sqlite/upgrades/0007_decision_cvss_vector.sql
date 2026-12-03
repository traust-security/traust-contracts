-- The challenged vector a decision admitted (D13), and the metrics a re-application dropped
-- (D18).
--
-- decision.cvss_vector is the CVSS vector a triage, validation or fuzz assessment proposed and
-- core admitted on the evidence its artifact (artifact_id) cites; a person's countersign of a
-- pending one (the same vector); or core's re-application of an Environmental one on a new
-- published Base vector. Never a score: core scores it with its calculator when it reads.
-- Existing decisions keep it NULL: no challenge. The decision service is the sole writer and
-- checks the vector and its evidence; the CHECK keeps only the version prefix.
--
-- decision_dropped_metric: on a re-application, each environmental metric whose evidence no
-- longer binds, with the value it had and why (cvss-metric-drop-reason). The record is the
-- trail; nothing is notified. Append-only, like decision_approver.
--
-- destructive: recreate the decision append-only guard (0002's projection carve-out) so
-- cvss_vector is covered: an update that changes it aborts like every other judged column.
ALTER TABLE decision
    ADD COLUMN cvss_vector TEXT CHECK (
        cvss_vector IS NULL
        OR cvss_vector GLOB 'CVSS:3.[01]/?*'
        OR cvss_vector GLOB 'CVSS:4.0/?*'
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
    OR NEW.cvss_vector IS NOT OLD.cvss_vector
)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only outside the state projection');
END;

CREATE TABLE IF NOT EXISTS decision_dropped_metric (
    id TEXT NOT NULL DEFAULT (uuid()),
    decision_id TEXT NOT NULL REFERENCES decision(id) ON DELETE RESTRICT,
    metric TEXT NOT NULL CHECK (metric <> ''),
    prior_value TEXT NOT NULL CHECK (prior_value <> ''),
    reason TEXT NOT NULL CHECK (reason <> ''),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (id),
    UNIQUE (decision_id, metric)
);

-- INSERT OR REPLACE would delete a conflicting row (by id or by decision and metric)
-- without firing the delete trigger
CREATE TRIGGER IF NOT EXISTS decision_dropped_metric_reject_replace
BEFORE INSERT ON decision_dropped_metric
WHEN EXISTS (
    SELECT 1 FROM decision_dropped_metric
    WHERE id = NEW.id OR (decision_id = NEW.decision_id AND metric = NEW.metric)
)
BEGIN
  SELECT RAISE(ABORT, 'decision_dropped_metric rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS decision_dropped_metric_reject_update
BEFORE UPDATE ON decision_dropped_metric BEGIN
  SELECT RAISE(ABORT, 'decision_dropped_metric rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS decision_dropped_metric_reject_delete
BEFORE DELETE ON decision_dropped_metric BEGIN
  SELECT RAISE(ABORT, 'decision_dropped_metric rows are append-only');
END;
