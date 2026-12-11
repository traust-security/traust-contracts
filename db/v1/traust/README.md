# Storage v1 — the one-owner data model (`traust` namespace)

SQL is the data model. Each concept has one owner, database-generated
identity (UUID v4 — `gen_random_uuid()` on Postgres, `uuid()` on SQLite from
`ext/misc/uuid.c` or a driver-registered function), and real constraints; the
same services run solo (SQLite) and at scale (PostgreSQL). Artifact bytes live
in the caller's object store; the database indexes and relates them. Order
comes from `created_at`, never from the id.

Each namespace of the model owns its own top-level directory and loader:

| Directory | Namespace | Plan sections |
|---|---|---|
| [storage/v1](.) (this directory) | `traust` — domain | 1–3: inventory, dependencies, assessments & findings |
| [db/v1/traust_ops](../traust_ops/) | `traust_ops` — operations | 4: runs, spend, feed snapshots |
| [db/v1/traust_ledger](../traust_ledger/) | `traust_ledger` — ledger | 5: append-only layers and events |
| [db/v1/migrations](../migrations/) | upgrade channel — runner-owned stamp table and the upgrade scripts | — |

| Database | Driver | Shape |
|---|---|---|
| [SQLite](sqlite/) | Standard-library `sqlite3` | plain core names here; `ops_` / `ledger_` prefixes in the same database file |
| [PostgreSQL 14+](postgres/) | `psycopg>=3` | schemas `traust`, `traust_ops`, `traust_ledger`, cross-schema FKs |

Consumers load each namespace through its own module and compose them:
`traust_contracts.v1.storage.sql`, `traust_contracts.v1.ops.sql`,
`traust_contracts.v1.ledger.sql` — each exposes `bootstrap_files(dialect)` /
`bootstrap_statements(dialect, path)`.

## Status

Landing table by table, one pull-request-sized part per plan section:

- [x] Part 1 — section 1, Inventory: `product`, `release`, `component`,
      `repository`, `repository_ref`, `team`, `ownership`
- [x] Part 2 — section 2, Dependencies: `package`, `sbom`, `dependency`,
      `advisory`, `image`, `advisory_package` — `sbom`, `dependency` and
      `image` are append-only (reject-mutation triggers); the Part 1
      `repository_ref.manifest_sbom_id` FK lands here
- [x] Part 3 — sections 3a/3b, Assessments & findings: `assessment`,
      `artifact`, `finding`, `occurrence`, `location`, `location_hash`,
      `cwe`, `finding_cwe`, `finding_label`, `finding_external_ref`,
      `decision`, `decision_approver`, `review_item`
- [x] Part 4 — section 4, Operations — landed in [db/v1/traust_ops](../traust_ops/):
      `run_batch`, `run_order`, `spend_event`, `feed_snapshot`,
      `assessment_input`
- [x] Part 5 — section 5, Ledger — reworked in [db/v1/traust_ledger](../traust_ledger/):
      `layers` + `events`, keyed by storage UUIDs

The DDL has landed. Contracts ships no Store: reads and writes are traust-core's
repositories and services, the tables' one owner. The previous projection model
(its schema, queries, migrations and Store) was removed with this revision;
databases created under it are recreated, not migrated.

Dashboard aggregates are not SQL views here. traust-core's Insight views build
them from its domain services and serve them at `GET /v1/insights/{name}`; each
view's stable shape is its `ViewModel` schema in
[`views_schema/v1`](../../../views_schema/v1/) (see the top-level README,
*Insight view contracts*).

### Bootstrap constraint corrections

The default-reference and auto-accept CHECKs explicitly reject NULL classification
values when their flags are true. A default reference must be a named branch;
auto-accept requires an assessor's `false_positive` validity. SQL CHECK accepts an
unknown result, so equality alone does not enforce either rule on nullable fields.

These definitions apply when creating tables. Re-running `CREATE TABLE IF NOT
EXISTS` does not replace CHECKs in an existing database. Before relying on these
guards there, arrange an explicit constraint upgrade (PostgreSQL) or a reviewed
table rebuild (SQLite) with the data-model owners. Existing violating rows must
be assessed first; do not silently change classifications or rewrite append-only
decisions to make an upgrade pass. This bootstrap correction does not bump the
database revision or perform a migration.

## Upgrades

The current schema files are the baseline: a change to an existing database's
shape lands as a script `migrations/<dialect>/upgrades/NNNN_slug.sql`
applied by the runner `traust_contracts.v1.migrations` on open — not as a
bootstrap edit readers can miss, and not as hand-applied ALTERs. The baseline
plus the channel is the current shape: fresh bootstraps run the whole channel,
existing databases the scripts they lack (`0001_repository_disposition.sql`
is the first).

The channel's rules:

- **Named and ordered.** `NNNN_slug.sql`, four-digit, gapless from `0001`,
  dialect-paired: the same names in `postgres/` and `sqlite/`.
- **Data-preserving; superseding and backfill allowed.** A script never loses
  data: it may backfill what a prior script added (`INSERT … SELECT`,
  `UPDATE … SET` of a channel-introduced column), and may supersede a shape
  only by carrying its rows forward and asserting count parity in-transaction
  before its stamp. A `DROP` of a superseded object lands in the same script
  as the successor holding its data.
- **Destructive SQL is declared, never casual.** `DROP`, `TRUNCATE`, `DELETE`
  (and `DROP COLUMN`) require a `-- destructive: <reason>` line - the runner
  refuses to load the script without one and warns with the reason when it
  applies. This is the tripwire against casually generated scripts, not a
  seal against a determined author: review is.
- **Guards lift only inside the transaction that restores them.** A script
  may drop an append-only or mutation-rejecting trigger to transform a table
  and must recreate it in the same script - transactional DDL means no other
  session ever sees the guard absent.
- **In-transaction only.** Scripts run inside one transaction with their
  stamp, so `CREATE INDEX CONCURRENTLY` (which postgres forbids there) is
  out of scope; use a plain `CREATE INDEX`.
- **Whole, once, transaction-free.** A script carries no `BEGIN`/`COMMIT` of
  its own; the runner applies each script whole with its stamp in one
  transaction, and a dry run plans without touching the database.
- **Immutable once shipped.** The stamp table `db_upgrade` records each
  applied script's sha256 — the only record of what ran. A script whose hash
  no longer matches its stamp is refused; fix forward with a new script.
- **Version 0 is stamped on.** A database with no stamp table predates the
  runner and is brought on by `stamp_channel`: presumed current, every
  shipped script stamped as applied, nothing run.

## Catalog identity

`catalog` (upgrade `0013_catalog_identity`) holds one row: this database's identity, a UUID.

- **Written once.** traust-core writes the row the first time it opens or upgrades a store whose
  catalog is empty: a fresh store, a store upgraded through `0013`, or a logical restore that
  left the row out. Every later open finds the row and keeps it. Concurrent first writers
  record one row (PostgreSQL's `ON CONFLICT DO NOTHING`; SQLite records nothing after the
  first), and each reads back the one that won.
- **Database-minted.** On PostgreSQL the database generates the id whatever a writer supplies
  (the built-in `pg_catalog.gen_random_uuid()`, never a function a session's search path
  resolves first).
  On SQLite the id must be a lowercase UUID, but SQLite can't tell a generated value from a
  supplied one, so a writer that supplies an id is trusted, as with every table. traust-core
  never supplies one.
- **Never changed.** Reject-mutation guards refuse any update, delete or (PostgreSQL)
  truncate, and a further insert records nothing.

The identity names the incarnation, not the data. State kept outside the database is bound to
it, so that state can tell its own catalog from a copy. The first binding is traust-core's
object store, whose orphan pass deletes bytes only while the store is bound to the catalog
that names them.

**A restore or clone never copies the identity forward.**

- **Logical restore or clone** (`pg_dump` / `pg_restore`, a SQLite `.dump`):
  - Leave the row out: `pg_dump --exclude-table-data=traust.catalog`, or drop the catalog's
    `INSERT` from a SQLite dump whatever its quoting (`INSERT INTO catalog`,
    `INSERT INTO "catalog"`).
  - Restore into a database traust-core has never opened, never data-only into an enrolled
    one, which would keep that database's identity.
  - Before traust-core opens the copy, check the table is empty: `SELECT count(*) FROM
    traust.catalog` on PostgreSQL (schema-qualified, whatever the session's search path),
    `SELECT count(*) FROM catalog` on SQLite, is 0. traust-core then writes a new identity, so whatever was bound to the
    original stays bound to the original. Binding the copy is a deliberate act.
- **Byte-level copy** (a volume snapshot, a copied SQLite file, point-in-time recovery, a
  `CREATE DATABASE ... TEMPLATE` clone): it can't leave the row out, so it carries the
  identity and is the same incarnation.
  - Use one only to replace the original, never beside it.
  - If it recovers an earlier point, it is an older state of that incarnation. Anything bound
    to the identity may hold state newer than the recovered rows: for example, store bytes
    written after the recovery point that the recovered rows don't name. Stopping the original
    avoids concurrent use but restores none of those rows.
  - Keep every destructive use of the binding off (traust-core's orphan pass `--apply`) until
    that state is reconciled: restore the bound store to the same point, or unbind it and
    re-bind it deliberately once it is reconciled.
- **Never edit, delete or re-insert the row by hand.** The guards lift only inside an upgrade
  script that restores them.

## Views

Landed in `views/` (both dialects), load-ordered by `VIEW_ORDER`:

- `unowned` — repositories with no current owner
- `ownership_current` — the open ownership row per repository
- `finding_primary_cwe` — primary CWE (drop prohibited/discouraged, most
  specific abstraction, lowest number)

### Retired: the disposition views

`decision_at`, `current_decision`, `current_resolution`, `finding_status` and
`finding_clock` were retired on 2026-10-28. A finding's state is a policy
(evidence-ranked precedence, two-person sign-off, restatements, per-line
resolution with a comparison's baseline line), so it has one owner: traust-core's
`Disposition.fold`, read through the findings service (`get`, `list`,
`open_count`, `clocks`). Two implementations had drifted (the views ranked
resolution by latest only). `views/retired.sql` drops them from databases an
older contract created; nothing reads them.
