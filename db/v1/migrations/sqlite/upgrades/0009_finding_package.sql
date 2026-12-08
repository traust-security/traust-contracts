-- The finding's package, recorded when it is filed: the one package row for its ecosystem
-- and name in core's canonical form (package_id), its package URL where the filing states
-- one (purl: core's canonical PURL without a version, since the finding spans versions), and
-- fork: the dependency is forked or vendored code, not an imported package (the report's
-- finding.dependency.fork). Written by core's intake from the report's finding.dependency
-- block (advisory, ecosystem, module, purl, fork), the same block that mints the exposure
-- fingerprint; read by core's vendor CVSS selection (a vendor's CSAF/VEX product matched by
-- package URL or CPE), its finding identity and its prepared triage items. A fork and an
-- import of one package hit by one advisory in one repository are two findings: their
-- fixes differ. A package URL and the fork marker need a package. Existing rows record no
-- package and are not forks (their identity was minted as an import); core's data channel
-- records the package of those whose report states one. Additive only, so an unattended
-- upgrade applies it: the three columns are the finding's own record, and a second touch
-- trigger stamps updated_at when one is set, beside finding_touch for its other own columns.
ALTER TABLE finding
    ADD COLUMN package_id TEXT REFERENCES package(id) ON DELETE RESTRICT;

ALTER TABLE finding
    ADD COLUMN purl TEXT CHECK (purl IS NULL OR (purl <> '' AND package_id IS NOT NULL));

ALTER TABLE finding
    ADD COLUMN fork BOOLEAN NOT NULL DEFAULT 0 CHECK (
        fork IN (0, 1) AND (fork = 0 OR package_id IS NOT NULL)
    );

-- A package's findings (a package delete's RESTRICT check, the findings a package reaches).
CREATE INDEX IF NOT EXISTS idx_finding_package
    ON finding (package_id)
    WHERE package_id IS NOT NULL;

CREATE TRIGGER IF NOT EXISTS finding_touch_package
AFTER UPDATE OF package_id, purl, fork ON finding FOR EACH ROW
WHEN NEW.updated_at IS OLD.updated_at BEGIN
  UPDATE finding SET updated_at = (strftime('%Y-%m-%dT%H:%M:%fZ','now')) WHERE id = NEW.id;
END;
