-- What an impact assessment states: assessment_impact, the child of assessment for kind
-- 'impact' (see the postgres script for the full contract; the two must stay equivalent).
-- One row per impact assessment, append-only (its parent's kind is its writer's rule); the value
-- lists are the contracts enums impact-classification and dependency-evidence-level.
CREATE TABLE IF NOT EXISTS assessment_impact (
    id TEXT NOT NULL DEFAULT (uuid()),
    assessment_id TEXT NOT NULL REFERENCES assessment(id) ON DELETE RESTRICT,
    advisory_id TEXT NOT NULL REFERENCES advisory(id) ON DELETE RESTRICT,
    package_id TEXT NOT NULL REFERENCES package(id) ON DELETE RESTRICT,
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
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (id),
    CONSTRAINT uq_assessment_impact_assessment UNIQUE (assessment_id)
);

CREATE INDEX IF NOT EXISTS idx_assessment_impact_advisory
    ON assessment_impact (advisory_id, assessment_id);

-- INSERT OR REPLACE would delete a recorded row without firing the delete guard: a conflict on
-- id, assessment_id or a recorded rowid aborts instead, and no row is placed at a nonpositive
-- rowid (where a rowid-keyed replacement could hide), as 0012 guards the advisory tables.
CREATE TRIGGER IF NOT EXISTS assessment_impact_reject_replace
BEFORE INSERT ON assessment_impact
WHEN EXISTS (
    SELECT 1 FROM assessment_impact WHERE id = NEW.id OR assessment_id = NEW.assessment_id
)
BEGIN
  SELECT RAISE(ABORT, 'assessment_impact rows are append-only: one row per assessment');
END;
CREATE TRIGGER IF NOT EXISTS assessment_impact_reject_rowid_replace
BEFORE INSERT ON assessment_impact
WHEN NEW.rowid > 0 AND EXISTS (SELECT 1 FROM assessment_impact WHERE rowid = NEW.rowid)
BEGIN
  SELECT RAISE(ABORT, 'assessment_impact rows are append-only: a recorded rowid is never replaced');
END;
CREATE TRIGGER IF NOT EXISTS assessment_impact_reject_nonpositive_rowid
AFTER INSERT ON assessment_impact
WHEN NEW.rowid <= 0
BEGIN
  SELECT RAISE(ABORT, 'assessment_impact rows are append-only: no row at a nonpositive rowid');
END;
CREATE TRIGGER IF NOT EXISTS assessment_impact_reject_update
BEFORE UPDATE ON assessment_impact BEGIN
  SELECT RAISE(ABORT, 'assessment_impact rows are append-only');
END;
CREATE TRIGGER IF NOT EXISTS assessment_impact_reject_delete
BEFORE DELETE ON assessment_impact BEGIN
  SELECT RAISE(ABORT, 'assessment_impact rows are append-only');
END;
