-- Temporal team membership, mirrored from the deployment's one declared
-- ownership source.
--
-- Additive: a new table, so every existing row in every other table is
-- untouched and a database upgraded to here is indistinguishable from one
-- bootstrapped with the whole channel. Nothing backfills it. A separate traust
-- plugin architecture allows providers (the plugin) to map inventory items to
-- owning individuals and teams.
--
-- Ownership says which team answers for a repository; it does not say who
-- that is. A consumer routing a finding to someone who can act on it needs
-- the people, and the only alternative is every consumer re-reading the
-- org source for itself.
--
-- Mutable table, same temporal shape as ownership, for the same reason:
-- "who was accountable for this repository while the finding sat open" is a
-- question about a past instant, and it needs both repository-to-team and
-- team-to-person to be answerable as of a time.
--
-- Current members: valid_to IS NULL. As of t: valid_from <= t AND
-- (valid_to IS NULL OR valid_to > t).
--
-- `identity` is the actor ref: `<kind>:<identity>`, the one form every
-- row in this database names a person by, and the spelling
-- decision_approver.approver and the actor columns already carry.
-- A roster that stored a bare username instead would load without
-- complaint, and a join to those columns would return no rows rather
-- than fail — which reads as "nobody can act on this", the one answer
-- routing must never invent.
--
-- The identity part is whatever the deployment's `identity_claim` yields
-- for that person: an email on a default deployment, a bare account name
-- on one that claims a different field. So it is the provider and that
-- claim together that must name people the same way. Traust translates
-- between them nowhere, because it has no second source to check a guess
-- against.
--
-- `relationship` is the source's own word for how the person relates to
-- the team (manager, team lead, maintainer). Traust records it and does
-- not interpret it: authority is the consumer's policy, not a fact about
-- the org, and baking a role ladder in here would make every deployment
-- share one. A person with no stated relationship is 'member'. A person
-- the source gives several titles on one team is recorded under each.
CREATE TABLE IF NOT EXISTS team_member (
    id TEXT NOT NULL DEFAULT (uuid()),
    team_id TEXT NOT NULL REFERENCES team(id) ON DELETE RESTRICT,
    identity TEXT NOT NULL CHECK (identity <> ''),
    relationship TEXT NOT NULL DEFAULT 'member' CHECK (relationship <> ''),
    valid_from TEXT NOT NULL,
    valid_to TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (id),
    CHECK (valid_to IS NULL OR valid_to > valid_from)
);

-- One open row per (team, person, relationship); history stays side by
-- side. A title that ends closes its own row, so the change is dated
-- rather than overwritten.
--
-- Person and relationship rather than person alone: some people might have
-- multiple roles within a given team and keeping only one would be traust
-- ranking them — by the order the source happened to list them, which is
-- not a statement about authority at all. Recording both leaves the ladder
-- to the consumer, which is the same reason the title is not mapped here.
-- A roster is therefore a multiset: read it per (person, relationship).
CREATE UNIQUE INDEX IF NOT EXISTS uq_team_member_open
    ON team_member (team_id, identity, relationship)
    WHERE valid_to IS NULL;

CREATE INDEX IF NOT EXISTS idx_team_member_identity
    ON team_member (identity);

CREATE INDEX IF NOT EXISTS idx_team_member_team_valid_from
    ON team_member (team_id, valid_from);

-- The database owns updated_at; the guard keeps it stable under recursive
-- triggers and respects a manually set value.
CREATE TRIGGER IF NOT EXISTS team_member_touch
AFTER UPDATE ON team_member FOR EACH ROW
WHEN NEW.updated_at IS OLD.updated_at BEGIN
  UPDATE team_member SET updated_at = (strftime('%Y-%m-%dT%H:%M:%fZ','now')) WHERE id = NEW.id;
END;
