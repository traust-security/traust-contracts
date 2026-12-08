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
-- records the package of those whose report states one.
-- destructive: recreate finding_touch so the package, URL and fork marker stamp updated_at.
-- They are the finding's own record, as its other own columns are.
ALTER TABLE traust.finding
    ADD COLUMN package_id UUID REFERENCES traust.package(id) ON DELETE RESTRICT,
    ADD COLUMN purl TEXT CHECK (purl <> ''),
    ADD COLUMN fork BOOLEAN NOT NULL DEFAULT FALSE,
    ADD CONSTRAINT chk_finding_package_facts CHECK (
        package_id IS NOT NULL OR (purl IS NULL AND NOT fork)
    );

DROP TRIGGER IF EXISTS finding_touch ON traust.finding;

CREATE TRIGGER finding_touch
BEFORE UPDATE OF repository_id, advisory_id, advisory_match, fingerprint_algo, fingerprint, kind, title, package_id, purl, fork ON traust.finding
FOR EACH ROW EXECUTE FUNCTION traust.touch_updated_at();
