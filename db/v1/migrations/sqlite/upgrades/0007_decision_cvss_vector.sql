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
ALTER TABLE decision
    ADD COLUMN cvss_vector TEXT CHECK (
        cvss_vector IS NULL OR cvss_vector GLOB 'CVSS:[34].[01]/?*'
    );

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

CREATE TRIGGER IF NOT EXISTS decision_dropped_metric_reject_update
BEFORE UPDATE ON decision_dropped_metric BEGIN
  SELECT RAISE(ABORT, 'decision_dropped_metric rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS decision_dropped_metric_reject_delete
BEFORE DELETE ON decision_dropped_metric BEGIN
  SELECT RAISE(ABORT, 'decision_dropped_metric rows are append-only');
END;
