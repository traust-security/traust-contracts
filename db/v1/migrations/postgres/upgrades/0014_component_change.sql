-- The same table the baseline carries, added to a store that predates it (additive: one table,
-- its index and its append-only guards). Fresh stores bootstrap the guards with the
-- table, so OR REPLACE / IF NOT EXISTS adds only the stamp there.
CREATE TABLE IF NOT EXISTS traust.component_change (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    release_id UUID NOT NULL REFERENCES traust.release(id) ON DELETE RESTRICT,
    repository_id UUID NOT NULL REFERENCES traust.repository(id) ON DELETE RESTRICT,
    previous_repository_ref_id UUID REFERENCES traust.repository_ref(id) ON DELETE RESTRICT,
    new_repository_ref_id UUID NOT NULL REFERENCES traust.repository_ref(id) ON DELETE RESTRICT,
    actor TEXT NOT NULL CHECK (actor <> ''),
    changed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (id),
    CHECK (previous_repository_ref_id IS NULL
        OR previous_repository_ref_id <> new_repository_ref_id)
);

CREATE INDEX IF NOT EXISTS idx_component_change_component
    ON traust.component_change (release_id, repository_id, changed_at);

CREATE OR REPLACE TRIGGER component_change_reject_mutation
BEFORE UPDATE OR DELETE ON traust.component_change
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE OR REPLACE TRIGGER component_change_reject_truncate
BEFORE TRUNCATE ON traust.component_change
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
