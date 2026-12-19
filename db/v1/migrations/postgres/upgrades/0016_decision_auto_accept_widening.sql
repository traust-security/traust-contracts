-- The auto-accept stamp widened: decision.auto_accept_tier, which marks a machine verdict that
-- stands without a person's countersign, may now sit on an assessment's not_affected as well as
-- its false_positive, and on an assessment's decision carrying a challenged CVSS vector (0007's
-- challenged_cvss_vector). Countersign phase 2 lets an adopter's policy auto-accept a machine
-- not_affected and waive the countersign on a challenged vector that lowers the score; the stamp
-- is the record that the policy waived it, written once at insert like every judged column.
-- Whether a verdict met the bar stays traust-core's: its countersign policy
-- (review.countersign) decides, and only core's calculator knows whether a vector lowers the
-- score, so the store checks only that the stamp sits on an assessment's decision that could
-- carry it. An actor's (a person's) decision never carries the stamp: assessment_id is
-- required, and the decision already refuses an actor beside an assessment. A stamp with no
-- validity and no vector is still refused (written null-safe: a CHECK passes on NULL).
-- Existing decisions satisfy the widened rule (it admits everything the old one did), and
-- nothing is backfilled.
--
-- PostgreSQL alters the constraint in place, inside the runner's transaction: the baseline's
-- CHECK is unnamed, so the block below finds it by the one column only it reads
-- (auto_accept_tier: the column itself carries no CHECK on PostgreSQL) and refuses unless
-- exactly one CHECK matches, then the widened rule is added under a name,
-- chk_decision_auto_accept_tier. The append-only guards are untouched: no column changes.
--
-- destructive: drop the baseline's unnamed auto-accept CHECK on decision, replaced in the same
-- transaction by chk_decision_auto_accept_tier.
DO $$
BEGIN
    IF (
        SELECT count(*)
        FROM pg_constraint AS c
        JOIN pg_attribute AS a
            ON a.attrelid = c.conrelid AND a.attname = 'auto_accept_tier'
        WHERE c.conrelid = 'traust.decision'::regclass
          AND c.contype = 'c'
          AND a.attnum = ANY (c.conkey)
    ) <> 1 THEN
        RAISE EXCEPTION 'traust.decision: expected exactly one CHECK reading auto_accept_tier';
    END IF;
    EXECUTE (
        SELECT format('ALTER TABLE traust.decision DROP CONSTRAINT %I', c.conname)
        FROM pg_constraint AS c
        JOIN pg_attribute AS a
            ON a.attrelid = c.conrelid AND a.attname = 'auto_accept_tier'
        WHERE c.conrelid = 'traust.decision'::regclass
          AND c.contype = 'c'
          AND a.attnum = ANY (c.conkey)
    );
END
$$;

-- the widened rule: an assessment's false_positive or not_affected, or its challenged vector
ALTER TABLE traust.decision
    ADD CONSTRAINT chk_decision_auto_accept_tier CHECK (
        NOT auto_accept_tier OR (assessment_id IS NOT NULL AND (
            (validity IS NOT NULL AND validity IN ('false_positive', 'not_affected'))
            OR challenged_cvss_vector IS NOT NULL
        ))
    );
