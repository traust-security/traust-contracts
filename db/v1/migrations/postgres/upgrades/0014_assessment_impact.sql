-- What an impact assessment states: assessment_impact, the child of assessment for kind
-- 'impact'. A kind's structured facts live in its own child table, assessment_<kind>, one
-- table per registered assessment kind, never per read; assessment itself carries no
-- kind-specific column. One row per impact assessment: one package pin of one advisory at
-- one commit (the parent's repository_ref_id -> repository_ref.sha), written by core's
-- impact door in the parent's transaction, so every impact assessment has its row.
--
-- advisory_id: the advisory examined, the per-advisory reads' key. package_id + version:
-- the pin classified; version NULL = the producer could not resolve one (unknown, never
-- guessed). classification and evidence_level: the verdict and the deepest evidence that
-- reached it, as the producer stated them; evidence_level NULL = ungraded (CVSS D8a: never
-- defaulted). Both value lists are the contracts enums impact-classification and
-- dependency-evidence-level, pinned to them by tests/test_db_migrations.py.
--
-- Append-only like its parent: id, created_at and the reject-mutation triggers. That the
-- parent is an impact assessment is its sole writer's rule (core's impact door creates both
-- in one transaction), not a trigger. Additive only, so an unattended upgrade applies it.
CREATE TABLE IF NOT EXISTS traust.assessment_impact (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    assessment_id UUID NOT NULL REFERENCES traust.assessment(id) ON DELETE RESTRICT,
    advisory_id UUID NOT NULL REFERENCES traust.advisory(id) ON DELETE RESTRICT,
    package_id UUID NOT NULL REFERENCES traust.package(id) ON DELETE RESTRICT,
    version TEXT CHECK (version <> ''),
    classification TEXT NOT NULL CHECK (
        classification IN (
            'affected', 'likely_affected', 'not_observed',
            'version_not_in_range', 'not_imported', 'inconclusive'
        )
    ),
    evidence_level TEXT CHECK (
        evidence_level IS NULL
        OR evidence_level IN ('symbol', 'symbol-usage', 'binary', 'manifest', 'none')
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (id),
    CONSTRAINT uq_assessment_impact_assessment UNIQUE (assessment_id)
);

-- An advisory's verdicts: the per-advisory summary and the advisory answer
-- (WHERE advisory_id = ?), joined to the parent by assessment_id.
CREATE INDEX IF NOT EXISTS idx_assessment_impact_advisory
    ON traust.assessment_impact (advisory_id, assessment_id);

CREATE TRIGGER assessment_impact_reject_mutation
BEFORE UPDATE OR DELETE ON traust.assessment_impact
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();
CREATE TRIGGER assessment_impact_reject_truncate
BEFORE TRUNCATE ON traust.assessment_impact
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
