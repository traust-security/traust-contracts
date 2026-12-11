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
CREATE TABLE IF NOT EXISTS traust.review_item_row (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    review_item_id UUID NOT NULL REFERENCES traust.review_item(id) ON DELETE RESTRICT,
    artifact_id UUID NOT NULL REFERENCES traust.artifact(id) ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (id),
    UNIQUE (artifact_id, ordinal)
);

-- The rows a rebaseline review holds (settling it).
CREATE INDEX IF NOT EXISTS idx_review_item_row_review
    ON traust.review_item_row (review_item_id);

CREATE TRIGGER review_item_row_reject_mutation
BEFORE UPDATE OR DELETE ON traust.review_item_row
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER review_item_row_reject_truncate
BEFORE TRUNCATE ON traust.review_item_row
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
