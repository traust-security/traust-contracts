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

## Rolling out the auto-accept widening (`0016_decision_auto_accept_widening.sql`)

The script changes a CHECK and adds no column. It declares destructive work on both dialects.

- **Fresh database or stamped at `0015`:** `0016` is the only pending script. On SQLite it is a
  declared rebuild of `decision`: it copies every decision under the write lock, so writers
  wait for it.
- **A SQLite store with a dangling reference anywhere:** the rebuild checks every foreign key
  in the database (`PRAGMA foreign_key_check`), not only the references to `decision`. A row
  written while enforcement was off that points at nothing makes it refuse and stamp nothing.
  Find the rows with `PRAGMA foreign_key_check`, repair them, then upgrade.
- **Populated but not enrolled:** the objects are a constraint, not a column. On PostgreSQL that
  is `chk_decision_auto_accept_tier`; on SQLite it is the `not_affected` in `decision`'s CHECK,
  read from `sqlite_master`. Core's check for `0016` must read the constraint. `stamp_channel`
  presumes it and runs nothing.

## Rolling back

There is no database rollback, by design. A deployment rolls back by
redeploying the previous traust-core and traust-contracts pair together:
the database stays forward, the older channel sees stamps beyond its head
as "ahead" (tolerated — nothing pending, nothing refused), and going
forward again later needs nothing. A change to be abandoned permanently is
a new forward script that removes it. A script that declared destructive
work is a one-way door: software rolled back past it may query a shape that
no longer has what it needs — don't.
