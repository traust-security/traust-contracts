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
CREATE TABLE IF NOT EXISTS traust.report_row_binding (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    artifact_id UUID NOT NULL REFERENCES traust.artifact(id) ON DELETE RESTRICT,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    finding_id UUID REFERENCES traust.finding(id) ON DELETE RESTRICT,
    review_item_id UUID REFERENCES traust.review_item(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (id),
    UNIQUE (artifact_id, ordinal),
    CONSTRAINT chk_report_row_binding_bound_or_held CHECK (
        finding_id IS NOT NULL OR review_item_id IS NOT NULL
    )
);

-- A finding's rows (its page's report row, newest report first).
CREATE INDEX IF NOT EXISTS idx_report_row_binding_finding
    ON traust.report_row_binding (finding_id)
    WHERE finding_id IS NOT NULL;

-- The rows a rebaseline review holds (settling it).
CREATE INDEX IF NOT EXISTS idx_report_row_binding_review
    ON traust.report_row_binding (review_item_id)
    WHERE review_item_id IS NOT NULL;

-- What a row is at insert, which no later write can correct (the guards below fix it): a row
-- of a document whose findings intake admits row by row and a rebaseline review can hold (a
-- report or a vuln scan), and either admitted (its finding) or held (its review), never both:
-- a held row takes its finding only by settling. An identical retry records nothing, as
-- ON CONFLICT DO NOTHING would; any other second row for the same position is refused.
-- Concurrent writers of one report serialize on its artifact row (FOR NO KEY UPDATE, which
-- the foreign-key checks of other tables' inserts don't wait on), and a row whose artifact
-- isn't committed yet (another writer's) is refused at once, so a retry racing the
-- admitting transaction compares against what it committed, never against a stale read. That
-- holds at READ COMMITTED, where each statement reads what has committed; at a stricter
-- isolation the comparison could read a snapshot without the winner, so the guard refuses
-- the insert there rather than decide on it.
CREATE OR REPLACE FUNCTION traust.report_row_binding_insert()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'report_row_binding: rows are recorded at read committed, not %',
            current_setting('transaction_isolation') USING ERRCODE = 'serialization_failure';
    END IF;
    PERFORM 1 FROM traust.artifact WHERE id = NEW.artifact_id FOR NO KEY UPDATE;
    IF NOT FOUND THEN
        -- no committed artifact to serialize on (none, or another writer's, uncommitted)
        RAISE EXCEPTION 'report_row_binding: artifact % is not recorded', NEW.artifact_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    IF (SELECT kind FROM traust.artifact WHERE id = NEW.artifact_id)
        NOT IN ('report', 'vuln-findings') THEN
        RAISE EXCEPTION 'report_row_binding: artifact % holds no findings rows', NEW.artifact_id
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.finding_id IS NOT NULL AND NEW.review_item_id IS NOT NULL THEN
        RAISE EXCEPTION 'report_row_binding: a row is recorded admitted or held, not both'
            USING ERRCODE = 'check_violation';
    END IF;
    IF EXISTS (
        SELECT 1 FROM traust.report_row_binding
        WHERE artifact_id = NEW.artifact_id AND ordinal = NEW.ordinal
          AND finding_id IS NOT DISTINCT FROM NEW.finding_id
          AND review_item_id IS NOT DISTINCT FROM NEW.review_item_id
    ) THEN
        RETURN NULL;
    END IF;
    IF EXISTS (
        SELECT 1 FROM traust.report_row_binding
        WHERE artifact_id = NEW.artifact_id AND ordinal = NEW.ordinal
    ) THEN
        RAISE EXCEPTION 'report_row_binding: row % of artifact % is already recorded',
            NEW.ordinal, NEW.artifact_id USING ERRCODE = 'unique_violation';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER report_row_binding_insert
BEFORE INSERT ON traust.report_row_binding
FOR EACH ROW EXECUTE FUNCTION traust.report_row_binding_insert();

-- Bound once: the only update a row takes is a held row's finding, set from NULL.
CREATE TRIGGER report_row_binding_reject_mutation
BEFORE UPDATE ON traust.report_row_binding
FOR EACH ROW
WHEN (
       NEW.id IS DISTINCT FROM OLD.id
    OR NEW.artifact_id IS DISTINCT FROM OLD.artifact_id
    OR NEW.ordinal IS DISTINCT FROM OLD.ordinal
    OR NEW.review_item_id IS DISTINCT FROM OLD.review_item_id
    OR NEW.created_at IS DISTINCT FROM OLD.created_at
    OR (OLD.finding_id IS NOT NULL AND NEW.finding_id IS DISTINCT FROM OLD.finding_id)
)
EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER report_row_binding_reject_delete
BEFORE DELETE ON traust.report_row_binding
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER report_row_binding_reject_truncate
BEFORE TRUNCATE ON traust.report_row_binding
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
