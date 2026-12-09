-- 0009's role is the report's marker (baseline or cumulative): no other kind of artifact
-- carries one. 0009's column check spells the vocabulary only; this adds the kind scope
-- beside it. Adding the constraint validates existing rows, so a store holding a role on a
-- non-report artifact fails this upgrade rather than having the row changed. Additive only.
ALTER TABLE traust.artifact
    ADD CONSTRAINT chk_artifact_role_report CHECK (role IS NULL OR kind = 'report');
