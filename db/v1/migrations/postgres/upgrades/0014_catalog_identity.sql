-- The catalog's identity: one row, written once by traust-core the first time it opens or
-- upgrades a store whose catalog is empty, never changed. It names this database's incarnation
-- of the data model, so state kept outside the database - an object store bound to the catalog
-- whose rows name its bytes - can tell its own catalog from a restored or cloned copy, which
-- holds a different identity (or none yet). A restore or clone never copies this row forward
-- (db/v1/traust/README.md, Catalog identity). `singleton` admits one row; the database always
-- generates the id, whatever a writer supplies; the standard reject-mutation guards forbid any
-- update, delete or truncate. Additive only.
-- No IF NOT EXISTS: a relation already named catalog is not this one, and the upgrade refuses
-- it (stamping nothing) rather than guard a table of another shape. The column types and
-- defaults name the built-ins outright, so no type, domain or function on the upgrading
-- session's search path binds in their place.
CREATE TABLE traust.catalog (
    id pg_catalog.uuid NOT NULL DEFAULT pg_catalog.gen_random_uuid(),
    singleton pg_catalog.bool NOT NULL DEFAULT TRUE CHECK (singleton),
    created_at pg_catalog.timestamptz NOT NULL DEFAULT pg_catalog.statement_timestamp(),
    PRIMARY KEY (id),
    UNIQUE (singleton)
);

-- A supplied id would let a writer pin another database's identity: the database mints it,
-- with the built-ins named outright (and a fixed search path) so no schema a session puts first
-- can stand in for them.
CREATE OR REPLACE FUNCTION traust.catalog_generated_id()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  NEW.id := pg_catalog.gen_random_uuid();
  NEW.created_at := pg_catalog.statement_timestamp();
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
