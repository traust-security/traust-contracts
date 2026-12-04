-- The score the finding counts at: an applied challenged vector's, else its
-- published CVSS score (the selected authority's, else the report's). It drives the
-- effective severity, the SLA and the risk weight. NULL is unscored.
ALTER TABLE traust.finding
    ADD COLUMN current_cvss_score NUMERIC CHECK (
        current_cvss_score IS NULL OR current_cvss_score BETWEEN 0 AND 10
    );
