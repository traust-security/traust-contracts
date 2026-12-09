-- Repair for a store stamped with 0009_artifact_role's superseded bytes (sha256 c5feaff34672…):
-- it brings that store to the current 0009's rules, and the runner then re-stamps 0009 with the
-- current digest in the same transaction. The superseded 0009's role CHECK did not require
-- kind = 'report'; this named constraint adds that rule beside it. The runner refuses this
-- repair, before running it, when an artifact that is not a report already carries a role.
ALTER TABLE traust.artifact
    ADD CONSTRAINT artifact_role_report_only CHECK (role IS NULL OR kind = 'report');
