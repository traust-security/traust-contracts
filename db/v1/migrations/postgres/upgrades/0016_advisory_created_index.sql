-- An index on created_at for advisory and advisory_package, so traust-core reads the newest
-- row of each without scanning its table. The reader is core's recording clock check (the
-- recording lock, traust-core#647): a recording whose report rows read stored links reads the
-- newest advisory and package link (max(created_at)), waits until the database clock has passed
-- it, and compares its audit with it after. A range on created_at (rows dated at or after a
-- moment) rides the same index. Neither table had an index ordered by time, so each read scanned
-- a table that grows with every feed. The index records no fact and no derivation: it serves
-- that named read. Additive only (no row or column changes), so an unattended upgrade applies
-- it.
CREATE INDEX IF NOT EXISTS idx_advisory_created
    ON traust.advisory (created_at);

CREATE INDEX IF NOT EXISTS idx_advisory_package_created
    ON traust.advisory_package (created_at);
