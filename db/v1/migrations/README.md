# Migrations v1 — the upgrade channel

Runner-owned SQL for upgrading an existing database: the `db_upgrade` stamp
table and the channel's upgrade scripts
(`<dialect>/upgrades/NNNN_slug.sql`). The current data model is the baseline
plus the channel: `0001_repository_disposition.sql` is the first script — the
unreachable-disposition columns, which the baseline schema files no longer
carry so fresh and upgraded databases take the same path.

The channel's contract — naming, ordering, additivity, hash stamps,
pre-channel stores stamped on at the head — is written down in
[db/v1/traust/README.md](../traust/README.md#upgrades); the runner is
`traust_contracts.v1.migrations`.

## Rolling out fenced leases (`0004_run_order_lease_generation.sql`)

- **Fresh database:** bootstrap the namespaces, then run the whole channel. The
  baseline does not contain `lease_generation` or `completed_by`.
- **Already stamped at `0003`:** stop old writers. With the new Core/contracts
  pair, run `traust-server --config traust.yaml db upgrade` and confirm only
  `0004_run_order_lease_generation` is pending; rerun with `--apply`.
- **Populated but not enrolled:** stamping establishes a presumed schema, it
  does not run SQL. If the store has the `0003` shape but no `db_upgrade`
  table, use the **`0003` Core/contracts pair** to plan and `--apply` enrollment
  first. Confirm `0001`–`0003` are stamped, then follow the
  preceding step. Do not stamp such a store with the `0004` pair: that would
  mark all four scripts applied without adding the lease columns.

The upgrade preserves every order and its lease expiry. Generation zero means
no fenced claim was issued: it cannot authorize writes, even for a legacy
order still marked `leased`. Let that lease expire and reclaim it; the new
claim issues a positive generation. Historical completions have no recorded
`completed_by` worker and cannot be replayed as that worker.

## Stores built from an unmerged pin

The channel's promises (immutable, gapless, data-preserving) cover scripts merged here. A
consumer that pins an unmerged contracts commit, such as a draft pull request's branch, can
stamp a script the merged channel renames, renumbers or never ships. The runner then refuses
the store as drift at open, naming the stamp, and applies nothing over it. What to do next
depends on what the store holds:

- **Nothing to keep** (a local or throwaway store): recreate it from the merged pair.
  Recreating deletes every row in it.
- **Data to keep** (a shared or staging store that ran the draft): keep it on the pair that
  stamped it, and raise it with the data-model owners, who decide on a forward script that
  carries its rows onto the merged channel.

Either way, never repair or re-stamp such a store by hand.

## Rolling out append-only advisories (`0012_advisory_append_only.sql`)

The script adds guards and no column, so nothing in a store's columns says whether it ran.

- **Fresh database:** bootstrap the namespaces, then run the whole channel: every shipped
  script, `0001` through `0012`, is pending and applies in order.
- **Already stamped at `0011`:** `0012` is the only pending script, and it declares no
  destructive work.
- **A SQLite row at a nonpositive rowid:** `0012` refuses to apply (SQLite reports an
  integer overflow from the script's check) and stamps nothing. Move each such row to an unused
  positive rowid (`UPDATE advisory SET rowid = ... WHERE rowid <= 0`, likewise
  `advisory_package`): its declared id, and every reference to it, are unchanged. Then upgrade.
- **Populated but not enrolled:** never stamp what the store doesn't carry.
  - traust-core's enrollment stamps only the scripts whose objects it verifies in the store
    and runs the rest. `0012`'s objects are triggers, not a column (four on PostgreSQL, ten on
    SQLite), so Core's check for `0012` must read the triggers, never a column.
  - `stamp_channel` presumes the store current and runs no SQL. Use it only on a store
    verified to carry every script's objects through the channel head: `0011`'s finding
    columns (`package_id`, `distribution`, `fork`) and `idx_finding_package`, and `0012`'s
    triggers. A store with an older or unknown shape is enrolled through Core, never stamped.

## Rolling out the advisory time indexes (`0016_advisory_created_index.sql`)

The script builds two indexes and changes no row, so it declares no destructive work.

- **Writers wait during the build.** The channel runs a script in one transaction, so
  `CREATE INDEX CONCURRENTLY` is out of scope. On PostgreSQL a plain build takes a `SHARE`
  lock on `advisory` and `advisory_package` until the upgrade commits: reads go on, but an
  insert into either table (a feed's advisory or package-link write) waits for the commit.
  Apply it with feed writers stopped: let the rollout's upgrade step commit before workers that
  run feeds start. A writer still running waits, and fails only if its `lock_timeout` or
  `statement_timeout` is shorter than the build. SQLite has one writer, so its build just
  queues behind that writer.
- **Populated but not enrolled:** the script's objects are indexes, not a column. traust-core
  stamps `0016` only when both indexes are present. With only one present, `0016` runs and its
  `IF NOT EXISTS` creates the missing one.

## Rolling out team membership (`0017_team_member.sql`)

- **Fresh database:** bootstrap the namespaces, then run the whole channel. The
  baseline does not contain `team_member`; the channel is what creates it.
- **Already stamped at `0016`:** run
  `traust-server --config traust.yaml db upgrade` and confirm only
  `0017_team_member` is pending; rerun with `--apply`. The script adds one
  table and touches no existing row.
- **Populated but not enrolled:** never stamp what the store doesn't carry
  (see the `0012` note above).
  - Verify the store's live schema first. Enroll it through traust-core,
    which stamps only the scripts whose objects it verifies and runs the rest.
  - `stamp_channel` through `0017` presumes the store current and runs no SQL.
    Use it only on a store verified to carry `team_member`,
    `uq_team_member_open`, `idx_team_member_identity`,
    `idx_team_member_team_valid_from` and the `team_member_touch` trigger.
    Otherwise every later upgrade skips the script, and the failure surfaces
    later, as a membership write against a table that is not there.

Nothing backfills the table. It stays empty until a sync runs, and an empty
`team_member` means "no roster recorded yet", not "these teams have nobody".

## Rolling back

There is no database rollback, by design. A deployment rolls back by
redeploying the previous traust-core and traust-contracts pair together:
the database stays forward, the older channel sees stamps beyond its head
as "ahead" (tolerated — nothing pending, nothing refused), and going
forward again later needs nothing. A change to be abandoned permanently is
a new forward script that removes it. A script that declared destructive
work is a one-way door: software rolled back past it may query a shape that
no longer has what it needs — don't.
