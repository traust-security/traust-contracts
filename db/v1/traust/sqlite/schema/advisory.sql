-- A published vulnerability: CVE / GHSA / OSV identifiers of one issue, one
-- canonical row plus aliases pointing at it.
--
-- Append-only from the upgrade channel's
-- migrations/<dialect>/upgrades/0012_advisory_append_only.sql, which adds the
-- reject-mutation guards this baseline predates (its touch trigger then never
-- fires). alias_of_id self-references the canonical advisory
-- (null = canonical). Affected-version ranges stay in the artifact, not here.
--
-- Its newest row (traust-core's recording clock check) is read through
-- idx_advisory_created on created_at, from the upgrade channel's
-- migrations/<dialect>/upgrades/0016_advisory_created_index.sql.
CREATE TABLE IF NOT EXISTS advisory (
    id TEXT NOT NULL DEFAULT (uuid()),
    alias_of_id TEXT REFERENCES advisory(id) ON DELETE RESTRICT,
    identifier TEXT NOT NULL CHECK (identifier <> ''),
    published_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (id),
    UNIQUE (identifier)
);

-- Aliases of a vulnerability (exposure dedupe, first discovery).
CREATE INDEX IF NOT EXISTS idx_advisory_alias_of
    ON advisory (alias_of_id)
    WHERE alias_of_id IS NOT NULL;

-- The database owns updated_at; the guard keeps it stable under recursive
-- triggers and respects a manually set value.
CREATE TRIGGER IF NOT EXISTS advisory_touch
AFTER UPDATE ON advisory FOR EACH ROW
WHEN NEW.updated_at IS OLD.updated_at BEGIN
  UPDATE advisory SET updated_at = (strftime('%Y-%m-%dT%H:%M:%fZ','now')) WHERE id = NEW.id;
END;
