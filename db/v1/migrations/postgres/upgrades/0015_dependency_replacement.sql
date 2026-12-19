-- What a manifest builds in a declared pin's place: dependency.replacement_package_id, the
-- package a replace directive points the pin at when that is another module (a Go replace onto
-- a fork: replace golang.org/x/net => example.test/net v0.29.1). The pin stays as the manifest
-- declares it (its identity never reads absent); the replacement is a link to the package that
-- builds instead, never a copied name or a yes/no flag, so the fork's package, its source
-- repository and that repository's upstream are reached through rows that already own them.
-- NULL when nothing replaces the pin, when a local path does (the checkout's own code) and
-- for an image SBOM. A replace onto the same module only moves its version, so a pin never
-- names its own package. Written by core's manifest ingest at insert (dependency is
-- append-only); read by its impact read, which never clears a replaced pin on the declared
-- version (contracts' fork rules: a fork is judged on its own code). Additive only, so an
-- unattended upgrade applies it.
ALTER TABLE traust.dependency
    ADD COLUMN replacement_package_id UUID REFERENCES traust.package(id) ON DELETE RESTRICT
    CHECK (replacement_package_id IS NULL OR replacement_package_id <> package_id);
