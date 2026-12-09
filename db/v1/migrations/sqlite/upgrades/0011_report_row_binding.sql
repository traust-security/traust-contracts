-- A report row's finding: for each row of a recorded report (the artifact and the row's
-- position in its findings array, from 0), the finding core's intake admitted it as, written
-- in the transaction that admits it. Reads of a retained report (its row's finding page and
-- remediation, the intake bindings doors, prepared triage items) take the row's finding from
-- here instead of rebuilding its identity from advisory links a later feed may have changed:
-- a multi-step change (an alias added, then a rename) can otherwise bind a row to another
-- row's finding. A row a re-audit holds for its rebaseline review is pending: review_item_id
-- names the review and finding_id stays NULL until settling admits it, once. Every column is
-- fixed at insert except that one step; a bound row never moves and is never deleted. The
-- guards are what only the store can keep: once written, no ordinary write corrects a row.
-- Reports recorded before this upgrade have no rows: core reads them as it did before.
-- Additive only, so an unattended upgrade applies it.
CREATE TABLE IF NOT EXISTS report_row_binding (
    id TEXT NOT NULL DEFAULT (uuid()),
    artifact_id TEXT NOT NULL REFERENCES artifact(id) ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL CHECK (typeof(ordinal) = 'integer' AND ordinal >= 0),
    finding_id TEXT REFERENCES finding(id) ON DELETE RESTRICT,
    review_item_id TEXT REFERENCES review_item(id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (id),
    UNIQUE (artifact_id, ordinal),
    CHECK (finding_id IS NOT NULL OR review_item_id IS NOT NULL)
) WITHOUT ROWID;

-- A finding's rows (its page's report row, newest report first).
CREATE INDEX IF NOT EXISTS idx_report_row_binding_finding
    ON report_row_binding (finding_id)
    WHERE finding_id IS NOT NULL;

-- The rows a rebaseline review holds (settling it).
CREATE INDEX IF NOT EXISTS idx_report_row_binding_review
    ON report_row_binding (review_item_id)
    WHERE review_item_id IS NOT NULL;

-- What a row is at insert, which no later write can correct (the guards below fix it): a row
-- of a document whose findings intake admits row by row and a rebaseline review can hold (a
-- report or a vuln scan), and either admitted (its finding) or held (its review), never both:
-- a held row takes its finding only by settling. An identical retry records nothing, whatever
-- its conflict clause; any other second row for the same position or id is refused, so
-- INSERT OR REPLACE never deletes a recorded row (it would, without firing the delete guard).
-- The table has no rowid (WITHOUT ROWID), so those two keys are every key a replacement
-- could collide on.
CREATE TRIGGER IF NOT EXISTS report_row_binding_insert
BEFORE INSERT ON report_row_binding
BEGIN
  SELECT RAISE(ABORT, 'report_row_binding rows are rows of a report or a vuln scan')
  WHERE (SELECT kind FROM artifact WHERE id = NEW.artifact_id)
      NOT IN ('report', 'vuln-findings');
  SELECT RAISE(ABORT, 'report_row_binding rows are recorded admitted or held, not both')
  WHERE NEW.finding_id IS NOT NULL AND NEW.review_item_id IS NOT NULL;
  SELECT RAISE(IGNORE)
  WHERE EXISTS (
      SELECT 1 FROM report_row_binding
      WHERE artifact_id = NEW.artifact_id AND ordinal = NEW.ordinal
        AND finding_id IS NEW.finding_id AND review_item_id IS NEW.review_item_id
  );
  SELECT RAISE(ABORT, 'report_row_binding rows are bound once')
  WHERE EXISTS (
      SELECT 1 FROM report_row_binding
      WHERE id = NEW.id OR (artifact_id = NEW.artifact_id AND ordinal = NEW.ordinal)
  );
END;

-- Bound once: the only update a row takes is a held row's finding, set from NULL.
CREATE TRIGGER IF NOT EXISTS report_row_binding_reject_update
BEFORE UPDATE ON report_row_binding
WHEN (
       NEW.id IS NOT OLD.id
    OR NEW.artifact_id IS NOT OLD.artifact_id
    OR NEW.ordinal IS NOT OLD.ordinal
    OR NEW.review_item_id IS NOT OLD.review_item_id
    OR NEW.created_at IS NOT OLD.created_at
    OR (OLD.finding_id IS NOT NULL AND NEW.finding_id IS NOT OLD.finding_id)
)
BEGIN
  SELECT RAISE(ABORT, 'report_row_binding rows are bound once');
END;

CREATE TRIGGER IF NOT EXISTS report_row_binding_reject_delete
BEFORE DELETE ON report_row_binding BEGIN
  SELECT RAISE(ABORT, 'report_row_binding rows are bound once');
END;
