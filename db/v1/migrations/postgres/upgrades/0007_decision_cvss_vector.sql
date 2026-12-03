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
ALTER TABLE traust.decision
    ADD COLUMN cvss_vector TEXT CHECK (
        cvss_vector IS NULL OR cvss_vector ~ '^CVSS:(3\.[01]|4\.0)/.'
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
    OR NEW.cvss_vector IS DISTINCT FROM OLD.cvss_vector
)
EXECUTE FUNCTION traust.reject_mutation();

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
