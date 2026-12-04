-- The finding's current validity: the fold's validity (Disposition.fold), stamped by core's
-- write doors beside current_state on every finding, decision and occurrence write. Since
-- not_affected joined the false_positive state, state alone cannot tell a refuted claim
-- from a real issue that does not apply. NULL is no answer: undecided, or a judgment
-- without validity. Existing rows arrive with core's data channel, which restamps every
-- finding from the fold; finding_touch already fires only on the finding's own columns.
ALTER TABLE traust.finding
    ADD COLUMN current_validity TEXT CHECK (
        current_validity IS NULL OR current_validity IN (
            'confirmed', 'corrected', 'false_positive', 'not_verified',
            'hardening', 'not_affected', 'true_positive'
        )
    );
