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
ALTER TABLE decision
    ADD COLUMN challenged_cvss_vector TEXT CHECK (
        challenged_cvss_vector IS NULL
        OR challenged_cvss_vector GLOB 'CVSS:3.[01]/?*'
        OR challenged_cvss_vector GLOB 'CVSS:4.0/?*'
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
)
BEGIN
  SELECT RAISE(ABORT, 'decision rows are append-only outside the state projection');
END;

CREATE TABLE IF NOT EXISTS decision_divergence (
    id TEXT NOT NULL DEFAULT (uuid()),
    decision_id TEXT NOT NULL REFERENCES decision(id) ON DELETE RESTRICT,
    metric TEXT NOT NULL CHECK (metric <> ''),
    reason TEXT NOT NULL CHECK (reason <> ''),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (id),
    UNIQUE (decision_id, metric)
);

-- INSERT OR REPLACE would delete a conflicting row (by id, or by decision and metric)
-- without firing the delete trigger
CREATE TRIGGER IF NOT EXISTS decision_divergence_reject_replace
BEFORE INSERT ON decision_divergence
WHEN EXISTS (
    SELECT 1 FROM decision_divergence
    WHERE id = NEW.id OR (decision_id = NEW.decision_id AND metric = NEW.metric)
)
BEGIN
  SELECT RAISE(ABORT, 'decision_divergence rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS decision_divergence_reject_update
BEFORE UPDATE ON decision_divergence BEGIN
  SELECT RAISE(ABORT, 'decision_divergence rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS decision_divergence_reject_delete
BEFORE DELETE ON decision_divergence BEGIN
  SELECT RAISE(ABORT, 'decision_divergence rows are append-only');
END;
