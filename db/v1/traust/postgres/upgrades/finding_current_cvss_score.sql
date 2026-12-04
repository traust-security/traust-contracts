-- Explicit additive upgrade for existing databases missing the CVSS column
-- (backport of contracts#207). The score the finding counts at: an applied
-- challenged vector's, else its published CVSS score (the selected
-- authority's, else the report's). It drives the effective severity, the SLA
-- and the risk weight. Existing findings are unscored: current_cvss_score
-- stays NULL until core's data channel stamps it; nothing is backfilled here.
ALTER TABLE traust.finding
    ADD COLUMN current_cvss_score NUMERIC CHECK (
        current_cvss_score IS NULL OR current_cvss_score BETWEEN 0 AND 10
    );
