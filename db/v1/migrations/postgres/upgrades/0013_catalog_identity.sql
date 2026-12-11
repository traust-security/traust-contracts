-- The catalog's identity: one row, written once by traust-core the first time it opens or
-- upgrades a store whose catalog is empty, never changed. It names this database's incarnation
-- of the data model, so state kept outside the database - an object store bound to the catalog
-- whose rows name its bytes - can tell its own catalog from a restored or cloned copy, which
-- holds a different identity (or none yet). A restore or clone never copies this row forward
-- (db/v1/traust/README.md, Catalog identity). `singleton` admits one row; the database always
-- generates the id, whatever a writer supplies; the standard reject-mutation guards forbid any
-- update, delete or truncate. Additive only.
CREATE TABLE IF NOT EXISTS traust.catalog (
    id UUID NOT NULL DEFAULT gen_random_uuid(),
    singleton BOOLEAN NOT NULL DEFAULT TRUE CHECK (singleton),
    created_at TIMESTAMPTZ NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (id),
    UNIQUE (singleton)
);

-- A supplied id would let a writer pin another database's identity: the database mints it.
CREATE OR REPLACE FUNCTION traust.catalog_generated_id()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.id := gen_random_uuid();
  NEW.created_at := statement_timestamp();
  RETURN NEW;
END
$$;

CREATE TRIGGER catalog_generated_id
BEFORE INSERT ON traust.catalog
FOR EACH ROW EXECUTE FUNCTION traust.catalog_generated_id();

CREATE TRIGGER catalog_reject_mutation
BEFORE UPDATE OR DELETE ON traust.catalog
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER catalog_reject_truncate
BEFORE TRUNCATE ON traust.catalog
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
