-- A recorded hold: the row of a report or vuln-findings document (its artifact and its position
-- in the findings array, from 0) that a re-audit held for a rebaseline review instead of
-- admitting, recorded by traust-core's intake when the hold happens (owner decision 2026-12-11,
-- D31). A child of review_item, append-only, one per document row.
--
-- Why recorded, not derived: a row an older Core admitted while a review was pending can look
-- exactly like a row the new Core holds when "held" is re-derived from the current state. The
-- record says which rows a review held, and settling the review reads them back exactly.
--
-- The writer owns the rest: traust-core's intake, the sole writer, records holds only for a
-- report or vuln-findings document of the holding audit and a rebaseline_mapping review, and
-- records a retry once (ON CONFLICT DO NOTHING, then compares) at its own isolation level.
-- Holds from before this upgrade were never recorded; nothing is backfilled. Additive only.
--
-- SQLite: the table has no hidden rowid (WITHOUT ROWID), so a replacement can collide only on
-- its declared keys, and REPLACE (which deletes a conflicting row without firing the delete
-- guard unless recursive triggers are on) never erases a hold: an insert at a held position
-- records nothing, and one reusing another hold's id is refused. These are reject-mutation
-- guards: they keep a recorded hold from being replaced, nothing more.
CREATE TABLE IF NOT EXISTS review_item_row (
    id TEXT NOT NULL DEFAULT (uuid()),
    review_item_id TEXT NOT NULL REFERENCES review_item(id) ON DELETE RESTRICT,
    artifact_id TEXT NOT NULL REFERENCES artifact(id) ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL CHECK (typeof(ordinal) = 'integer' AND ordinal >= 0),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (id),
    UNIQUE (artifact_id, ordinal)
) WITHOUT ROWID;

-- The rows a rebaseline review holds (settling it).
CREATE INDEX IF NOT EXISTS idx_review_item_row_review
    ON review_item_row (review_item_id);

-- Two guards whose conditions never overlap, so their order never matters: an insert reusing
-- another hold's id is refused (reject_conflict), never skipped as a retry; any other insert at
-- a held position records nothing, whichever review it names (reject_replace) - the outcome of
-- the writer's ON CONFLICT (artifact_id, ordinal) DO NOTHING on either dialect, after which the
-- writer reads and compares the stored owner. traust-core enrolls a store by these names.
CREATE TRIGGER IF NOT EXISTS review_item_row_reject_conflict
BEFORE INSERT ON review_item_row
WHEN EXISTS (
    SELECT 1 FROM review_item_row
    WHERE id = NEW.id
      AND NOT (
          review_item_id IS NEW.review_item_id
          AND artifact_id IS NEW.artifact_id AND ordinal IS NEW.ordinal
      )
)
BEGIN
  SELECT RAISE(ABORT, 'review_item_row rows are append-only: the id is another hold''s');
END;

CREATE TRIGGER IF NOT EXISTS review_item_row_reject_replace
BEFORE INSERT ON review_item_row
WHEN EXISTS (
    SELECT 1 FROM review_item_row
    WHERE artifact_id = NEW.artifact_id AND ordinal = NEW.ordinal
)
AND NOT EXISTS (
    SELECT 1 FROM review_item_row
    WHERE id = NEW.id
      AND NOT (
          review_item_id IS NEW.review_item_id
          AND artifact_id IS NEW.artifact_id AND ordinal IS NEW.ordinal
      )
)
BEGIN
  SELECT RAISE(IGNORE);
END;

CREATE TRIGGER IF NOT EXISTS review_item_row_reject_update
BEFORE UPDATE ON review_item_row BEGIN
  SELECT RAISE(ABORT, 'review_item_row rows are append-only');
END;

CREATE TRIGGER IF NOT EXISTS review_item_row_reject_delete
BEFORE DELETE ON review_item_row BEGIN
  SELECT RAISE(ABORT, 'review_item_row rows are append-only');
END;
