-- The finding's package and the rest of its exposure identity, un-hashed, recorded when it is
-- filed: package_id (the one package row for its ecosystem and name), distribution (a distro
-- package's - rpm, deb, apk - package URL namespace, which the package's name leaves out:
-- pkg:rpm/vendor-a/x and pkg:rpm/vendor-b/x share one package row; NULL for every other type,
-- whose namespace is part of the name, and for a filing that stated no package URL) and fork
-- (forked or vendored code kept in the repository, not an imported package: the report's
-- finding.dependency.fork). A fork and an import of one package hit by one advisory are two
-- findings. Written by core's intake from the report's finding.dependency block; read by its
-- vendor CVSS selection (a vendor product matches on the package URL's type, namespace and
-- name, derived from the package and the distribution; qualifiers stay in the artifact), its
-- rebaseline ladder and its prepared triage items. A distribution and the fork marker need a
-- package; a distribution is one PURL segment (no whitespace, no '/'). Existing rows record no
-- package and are not forks (their identity was minted as an import). Additive only, so an
-- unattended upgrade applies it. The columns are set at insert; finding_touch doesn't watch
-- them, so a writer that sets them on an existing row stamps updated_at in the same statement.
ALTER TABLE finding
    ADD COLUMN package_id TEXT REFERENCES package(id) ON DELETE RESTRICT;

ALTER TABLE finding
    ADD COLUMN distribution TEXT CHECK (
        distribution IS NULL OR (
            distribution <> ''
            AND distribution NOT GLOB ('*[' || char(9, 10, 11, 12, 13, 32, 47) || ']*')
            AND package_id IS NOT NULL
        )
    );

ALTER TABLE finding
    ADD COLUMN fork BOOLEAN NOT NULL DEFAULT 0 CHECK (
        fork IN (0, 1) AND (fork = 0 OR package_id IS NOT NULL)
    );

-- A package's findings (a package delete's RESTRICT check, the findings a package reaches).
CREATE INDEX IF NOT EXISTS idx_finding_package
    ON finding (package_id)
    WHERE package_id IS NOT NULL;
