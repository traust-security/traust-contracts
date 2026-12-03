-- A decision's challenged CVSS vector (D13), and how a re-applied one diverges from the
-- decision that admitted it (D18).
--
-- decision.challenged_cvss_vector is the adjudicated vector: one a triage, validation or fuzz
-- assessment proposed and core admitted on the evidence its artifact (artifact_id) cites; a
-- person's countersign of a pending one (the same vector); or core's re-application of an
-- Environmental one on a new published Base vector. Its home is decision because decision is
-- the judgement record (severity, validity and resolution are judged values of the same
-- class): the raw scanner vector already lives on occurrence.cvss_vector, and finding stores
-- no adjudicated state. Never a score: core computes the score from it when it reads.
-- Existing decisions keep it NULL: no challenge. The decision service is the sole writer and
-- checks the vector and its evidence; the CHECK keeps only the version prefix.
--
-- Score contract: when a decision carries challenged_cvss_vector, the score and band core's
-- calculator computes from that vector are what a consumer trusts. Core refuses a decision
-- carrying both a severity and a challenged_cvss_vector on every path that writes one (an
-- assessment's proposal, a person's countersign through the service or REST, a restatement,
-- core's re-application), so no stored severity can disagree with the vector. A lowering
-- still waits for a person's countersign before the finding counts at it (D17).
--
-- decision_divergence: for a re-application, each environmental metric of the admitting
-- decision's vector that it no longer carries, and why (divergence-reason). Only the reason
-- is a fact the stored vectors can't derive: the metric's prior value is read from the
-- admitting decision's vector. Core reads these rows (FindingFacts.dropped_metrics, serving
-- the finding views and REST, and state_history's re-application fold), which is why they
-- are a queryable table rather than an artifact. Append-only, like decision_approver.
--
-- destructive: recreate the decision append-only guard (0002's projection carve-out) so
-- challenged_cvss_vector is covered: an update that changes it aborts like every other judged
-- column.
ALTER TABLE traust.decision
    ADD COLUMN challenged_cvss_vector TEXT CHECK (
        challenged_cvss_vector IS NULL OR challenged_cvss_vector ~ '^CVSS:(3\.[01]|4\.0)/.'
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
)
EXECUTE FUNCTION traust.reject_mutation();

CREATE TABLE IF NOT EXISTS traust.decision_divergence (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    decision_id UUID NOT NULL REFERENCES traust.decision(id) ON DELETE RESTRICT,
    metric TEXT NOT NULL CHECK (metric <> ''),
    reason TEXT NOT NULL CHECK (reason <> ''),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (id),
    UNIQUE (decision_id, metric)
);

CREATE TRIGGER decision_divergence_reject_mutation
BEFORE UPDATE OR DELETE ON traust.decision_divergence
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER decision_divergence_reject_truncate
BEFORE TRUNCATE ON traust.decision_divergence
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
