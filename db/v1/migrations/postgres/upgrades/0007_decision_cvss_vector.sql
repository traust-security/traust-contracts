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
ALTER TABLE traust.decision
    ADD COLUMN cvss_vector TEXT CHECK (
        cvss_vector IS NULL OR cvss_vector ~ '^CVSS:(3\.[01]|4\.0)/.'
    );

CREATE TABLE IF NOT EXISTS traust.decision_dropped_metric (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    decision_id UUID NOT NULL REFERENCES traust.decision(id) ON DELETE RESTRICT,
    metric TEXT NOT NULL CHECK (metric <> ''),
    prior_value TEXT NOT NULL CHECK (prior_value <> ''),
    reason TEXT NOT NULL CHECK (reason <> ''),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (id),
    UNIQUE (decision_id, metric)
);

CREATE TRIGGER decision_dropped_metric_reject_mutation
BEFORE UPDATE OR DELETE ON traust.decision_dropped_metric
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER decision_dropped_metric_reject_truncate
BEFORE TRUNCATE ON traust.decision_dropped_metric
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
