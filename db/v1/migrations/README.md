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

## Rolling out the catalog identity (`0014_catalog_identity.sql`)

The script creates the empty `catalog` table and its guards. It writes no row. traust-core
writes the identity the first time it opens or upgrades a store whose catalog is empty
([db/v1/traust/README.md](../traust/README.md#catalog-identity)).

- **Fresh database:** bootstrap the namespaces, then run the whole channel. traust-core's first
  open writes the identity.
- **Already stamped at `0013`:** `0014` is the only pending script, and it declares no
  destructive work. The upgrade (`traust-server db upgrade --apply`) or the next open writes
  the identity.
- **A table or trigger already named `catalog...`:** `0014` refuses to apply and stamps nothing.
  It never guards a relation of another shape. Raise it with the data-model owners, who decide
  how its rows move out of the way.
- **Populated but not enrolled:** never stamp what the store doesn't carry.
  - `0014`'s objects are the table with its `singleton` check and unique key, plus every
    guard: on PostgreSQL the `catalog_generated_id` function and the `catalog_generated_id`,
    `catalog_reject_mutation` and `catalog_reject_truncate` triggers; on SQLite the
    `catalog_reject_update`, `catalog_reject_delete` and `catalog_reject_replace` triggers.
  - An enrollment that treats `0014` as present must verify all of them. A store with the
    table but not every guard is refused, never stamped: a stamp installs nothing.
  - `stamp_channel` is only for a store verified to carry them all.
- **Restores and clones** never copy the row forward: exclude its data from a logical dump,
  restore into a database traust-core has never opened, and check the table is empty before
  it opens. A byte-level copy is the same incarnation; one that recovers an earlier point
  keeps the binding's destructive uses off until the bound state is reconciled (see the link
  above).

## Rolling back

There is no database rollback, by design. A deployment rolls back by
redeploying the previous traust-core and traust-contracts pair together:
the database stays forward, the older channel sees stamps beyond its head
as "ahead" (tolerated — nothing pending, nothing refused), and going
forward again later needs nothing. A change to be abandoned permanently is
a new forward script that removes it. A script that declared destructive
work is a one-way door: software rolled back past it may query a shape that
no longer has what it needs — don't.
