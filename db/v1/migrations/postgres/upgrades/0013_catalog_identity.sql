-- The catalog's identity: one row, written once by traust-core when a store is created or first
-- enrolled, never changed. It names this database's incarnation of the data model, so state kept
-- outside the database - an object store bound to the catalog whose rows name its bytes - can
-- tell its own catalog from a restored or cloned copy that holds a different identity (or none
-- yet). A restore or clone never copies this row forward (db/v1/traust/README.md, Catalog
-- identity): the copy's traust-core writes a new identity, and whatever was bound to the
-- original is re-bound to the copy only by a deliberate act. `singleton` admits one row; the
-- standard reject-mutation guards forbid any update, delete or truncate. Additive only.
CREATE TABLE IF NOT EXISTS traust.catalog (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    singleton BOOLEAN NOT NULL DEFAULT TRUE CHECK (singleton),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (id),
    UNIQUE (singleton)
);

CREATE TRIGGER catalog_reject_mutation
BEFORE UPDATE OR DELETE ON traust.catalog
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER catalog_reject_truncate
BEFORE TRUNCATE ON traust.catalog
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
