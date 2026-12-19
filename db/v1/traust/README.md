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
- **A SQLite table rebuild is declared.** SQLite changes a table's CHECK only
  by rebuilding it, following
  [its twelve-step procedure](https://www.sqlite.org/lang_altertable.html#otheralter):
  create `<table>_new`, copy every row (with its rowid), drop the old table,
  rename, then recreate the table's indexes and triggers. Dropping a table that
  others reference needs foreign-key enforcement off, and SQLite only changes
  that outside a transaction. A SQLite script that rebuilds a table declares it
  with a `-- sqlite-rebuild: <table>` line, beside its `-- destructive:` reason
  (the loader refuses a rebuild without one). The runner then:
  1. sets `PRAGMA foreign_keys = OFF`, and refuses if that didn't take (the
     connection was already inside a transaction);
  2. applies the script and its stamp in one `BEGIN IMMEDIATE` transaction;
  3. before the commit, checks that `PRAGMA foreign_key_check` reports
     nothing (over the whole database) and that the table keeps its row
     count and every column, index and trigger it had, by name. A failed
     check rolls everything back and refuses, naming it;
  4. restores the connection's own enforcement setting, whatever happened.

  Scripts never set `PRAGMA foreign_keys` themselves: the loader refuses one.
  PostgreSQL alters constraints in place, inside the usual transaction, and
  ignores the line. No shipped script rebuilds a table yet; see
  [db/v1/migrations](../migrations/README.md#declared-sqlite-table-rebuilds).
- **Whole, once, transaction-free.** A script carries no `BEGIN`/`COMMIT` of
  its own; the runner applies each script whole with its stamp in one
  transaction, and a dry run plans without touching the database.
- **Immutable once shipped.** The stamp table `db_upgrade` records each
  applied script's sha256 — the only record of what ran. A script whose hash
  no longer matches its stamp is refused; fix forward with a new script.
- **Version 0 is stamped on.** A database with no stamp table predates the
  runner and is brought on by `stamp_channel`: presumed current, every
  shipped script stamped as applied, nothing run.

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
