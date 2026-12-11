-- The catalog's identity: one row, written once by traust-core the first time it opens or
-- upgrades a store whose catalog is empty, never changed. It names this database's incarnation
-- of the data model, so state kept outside the database - an object store bound to the catalog
-- whose rows name its bytes - can tell its own catalog from a restored or cloned copy, which
-- holds a different identity (or none yet). A restore or clone never copies this row forward
-- (db/v1/traust/README.md, Catalog identity). `singleton` admits one row; the id is a
-- lowercase UUID and nothing after it (text functions stop at an embedded NUL, so its stored
-- length is checked, in the database's own encoding: UTF-8 or UTF-16); SQLite can't tell a
-- generated value from a supplied one, so a writer that
-- supplies one is trusted, as with every table; the reject-mutation guards forbid any update
-- or delete (SQLite has no truncate). Additive only.
-- No IF NOT EXISTS: a table or trigger already named so is not this one, and the upgrade
-- refuses it (stamping nothing) rather than guard a table of another shape.
CREATE TABLE catalog (
    id TEXT NOT NULL DEFAULT (uuid()) CHECK (
        typeof(id) = 'text' AND length(CAST(id AS BLOB)) = 36 * length(CAST('0' AS BLOB)) AND id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
    ),
    singleton INTEGER NOT NULL DEFAULT 1 CHECK (singleton = 1),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (id),
    UNIQUE (singleton)
);

CREATE TRIGGER catalog_reject_update
BEFORE UPDATE ON catalog BEGIN
  SELECT RAISE(ABORT, 'the catalog identity is written once and never changed');
END;

CREATE TRIGGER catalog_reject_delete
BEFORE DELETE ON catalog BEGIN
  SELECT RAISE(ABORT, 'the catalog identity is written once and never changed');
END;

-- SQLite's REPLACE conflict policy deletes a conflicting row without firing its delete guard
-- (unless recursive triggers are on), and a writer may name the hidden rowid: so once the row is
-- recorded, any further insert records nothing, whatever its conflict clause or rowid - the
-- outcome PostgreSQL's ON CONFLICT DO NOTHING gives the identity's first writer race.
CREATE TRIGGER catalog_reject_replace
BEFORE INSERT ON catalog
WHEN EXISTS (SELECT 1 FROM catalog)
BEGIN
  SELECT RAISE(IGNORE);
END;
