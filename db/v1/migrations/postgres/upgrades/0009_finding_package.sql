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
ALTER TABLE traust.finding
    ADD COLUMN package_id UUID REFERENCES traust.package(id) ON DELETE RESTRICT,
    ADD COLUMN purl TEXT CHECK (purl <> ''),
    ADD COLUMN fork BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT chk_finding_package_facts CHECK (
        package_id IS NOT NULL OR (purl IS NULL AND NOT fork)
    );

-- A package's findings (a package delete's RESTRICT check, the findings a package reaches).
CREATE INDEX IF NOT EXISTS idx_finding_package
    ON traust.finding (package_id)
    WHERE package_id IS NOT NULL;

CREATE TRIGGER finding_touch_package
BEFORE UPDATE OF package_id, purl, fork ON traust.finding
FOR EACH ROW EXECUTE FUNCTION traust.touch_updated_at();
