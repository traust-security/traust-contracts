-- advisory and advisory_package become append-only: the standard reject-mutation guards (no
-- update, no delete, no truncate), as on occurrence, artifact and sbom. traust-core only ever
-- inserts their rows (get_or_add: an INSERT ... ON CONFLICT DO NOTHING), so a guard changes
-- no write it makes; it lets a reader trust that a row it reads is the row recorded at
-- created_at, which traust-core's computed report-row identity relies on (D31 as restated
-- 2026-12-09): an alias's canonical advisory and an advisory's package links, read as of a
-- report's admission, are never rewritten later. The baseline's touch triggers stay; with no
-- update admitted they never fire. A future correction or merge of these rows (a feed fix, a
-- case-fold of package names) lifts the guard inside its own upgrade transaction and
-- restores it there, as the channel allows. Additive only: no row changes.
CREATE TRIGGER advisory_reject_mutation
BEFORE UPDATE OR DELETE ON traust.advisory
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER advisory_reject_truncate
BEFORE TRUNCATE ON traust.advisory
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER advisory_package_reject_mutation
BEFORE UPDATE OR DELETE ON traust.advisory_package
FOR EACH ROW EXECUTE FUNCTION traust.reject_mutation();

CREATE TRIGGER advisory_package_reject_truncate
BEFORE TRUNCATE ON traust.advisory_package
FOR EACH STATEMENT EXECUTE FUNCTION traust.reject_mutation();
