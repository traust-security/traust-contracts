-- The finding's current CVSS score: the score core's write-time fold picked for the
-- finding, stamped beside current_severity. NULL is unscored.
ALTER TABLE traust.finding
    ADD COLUMN current_cvss_score NUMERIC CHECK (
        current_cvss_score IS NULL OR current_cvss_score BETWEEN 0 AND 10
    );
