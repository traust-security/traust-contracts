# Traust Contracts

Source of truth for JSON schemas and enums shared across the Traust ecosystem,
plus generated Python bindings, **the configuration contract** (the one place
that knows what config exists and how it loads), and **storage/v1** (the SQL-first
relational contract for the one-owner data model).

## Before adding anything to the data model

Placement first — where each kind of thing lives, and the delete test — is
[AGENTS.md](AGENTS.md); the questions below gate the change itself.

**Question zero — is the change needed at all?** The six questions below gate
a change that is already designed. Before designing one:

- **The model usually already has the fact.** This repo's own DDL comments
  state intent and mark planned vocabularies ("contracts to add") — read the
  schema files for the table you'd touch and its neighbours before proposing
  anything. Placement guidance is in [AGENTS.md](AGENTS.md) ("Data-model
  changes"), which also asks you to list the existing tables, columns and
  artifact fields you checked for the same concept.
- **The live schema is ground truth.** Query `information_schema` /
  `pg_indexes` before claiming something is absent — partial indexes and
  CHECK constraints hide from truncated `\d` output, and row data settles
  semantics prose cannot. Never infer mutability from an `updated_at`
  column.
- **Derivations stay in readers.** If a reading service could recompute it
  from stored rows without re-parsing documents, no column, no table. A
  producer emits it? That's the only thing that lands here.
- When in doubt, ask the owner — an invented structure that later comes off
  costs more review than a question.


Six questions gate every change to this repo's schemas, enums and DDL. If a
change can't answer all six, it isn't ready — reviewers will ask, so answer
them in the PR description:

1. **Is it a fact or a derivation?** If a value can be computed from what's
   already stored (e.g. `publication_revision` = `ORDER BY kind, created_at`),
   it doesn't get a column. Derivations live in the services that read them.
   Store events (a person's decision, an outside observation) and facts a hash
   hides; compute everything else. "Recomputing gives the wrong answer later"
   means an input is unstable: fix the input (append-only guards, a versioned
   recipe), don't cache the output. Rows that collide on identity need a
   sharper fingerprint (a stacked child of the base), not a table recording
   which row matched which finding.
2. **Is there a named producer?** A concept exists when a producer emits it —
   a merged producer, not a planned one. If the only producer is an unmerged
   PR, the column waits (`schema-concepts-need-producers`).
3. **Does it already exist, or does core already do this work?** Check before
   modeling. List the tables, columns and artifact fields that already carry
   the concept, and the domain that owns it: a package's identity belongs to
   `package`, a row's stated dependency to its report artifact, a fork signal
   to the code facts. Join to the owner or extend it there; a copy on another
   table (a package's purl copied onto `finding`) is a second source that drifts. If
   traust-core's service layer already derives it (e.g. `SqlSpendEventRepository`
   `.sum_by(REPOSITORY)` joins `run_order` for repository attribution), a
   stored copy needs a *hot-path reader* to justify itself — a dashboard
   query is not one.
4. **Is this the smallest additive change?** It should land as additive
   bootstrap statements only. If the change needs to mutate existing rows,
   rewrite history, disable append-only guards, or reach into
   already-bootstrapped databases in-place — stop: that is a mechanism to
   design, not a script to write.
5. **Where does the invariant live?** Triggers are for what only the database
   can enforce — append-only guards, mutation rejection, and consistency that
   must hold for every concurrent writer (the existing
   `spend_event_lane_of_order` and `run_order_work_item_of_repository` guards
   are the precedent). A join predicate between two stored columns, written
   by a single service, is an `EXISTS` check in that service's write path.
   Every *new* trigger must answer: "why can't the sole writer enforce
   this?"
6. **What's the blast radius?** One PR = one contract change. If a change
   touches artifact ordering, spend attribution, tracker scoping, evidence
   schemas, and views at once, it's several changes — split it, and review
   each against the six questions above on its own.

## Configuration contract

Contracts owns the configuration *mechanism* for the whole stack — mechanism
only, never estate data:

- **MANIFEST** — the authoritative list of config files (name, required/optional,
  schema, typed model). The single source of truth for “what config exists.”
- **Schemas** — `config/v1/*.schema.json`, applied at load time (versioned
  separately from the `artifacts_schema/v1` schemas).
- **Typed sections + `HarnessContext`** — each file parses into a typed model;
  `HarnessContext` is the frozen bundle of them all.
- **The loader** — `load_context()` (resolve the whole context at an entry point)
  and `load_section()` (one file, for narrow feature-gated readers). Resolution is
  `$TRAUST_CONFIG_HOME`, else the documented default `~/.traust/config` — no env
  overrides, no cwd scanning, no second root.

The config home holds two files: `traust.yaml` (`config/v1/traust.schema.json`:
everything an adopter sets: database, artifacts, identity, ledger key paths,
budgets, forge hosts and tokens, `locations`, `feeds.osv_access`, `feeds.api_keys`,
`execution.sandbox`, logging outputs, `remediation`, `campaign`, `overrides`; secrets only by the
name of an environment variable) and `model-registry.yaml`. An absent
`traust.yaml` keeps traust-core's zero-config defaults. traust-core's `Config`
is the typed reader of `traust.yaml`; product data (tool pins, safe-exec
profiles, feeds, rule packs) ships with traust and is checked against its
`config/v1` schema where it is read. `config_completeness_audit()` checks the
two files.
End-to-end architecture: `traust/docs/architecture.md` → *Configuration & context*.

`review.countersign` sets when a machine verdict stands without a person's countersign, as a
`default` and per registered product and repository UUID. traust-core resolves a repository's
policy condition by condition. Each product's value is its own setting, else `default`, else
core's shipped defaults (today's rules); the strictest of those among the products that include
the repository is its floor (`default`, else shipped, for a repository in no product). A
repository's own value may only tighten that floor: a looser one never takes effect (fail
closed), and traust-core's preflight reports it, as it does an unregistered UUID. The first slice covers
the false-positive auto-accept bar, the audit sample rate and `validation_refutation.auto_accept`
(shipped false: whether a validation run's false positive stands without a person, still subject
to the audit sample); a machine `not_affected` still
always waits for a person (the `decision` DDL keeps `auto_accept_tier` to `false_positive`; the
phase-2 waiver is a column of its own, see
[A waived countersign on its decision](#a-waived-countersign-on-its-decision)).

`compliance.docs_targets` binds registered product UUIDs to explicit official
documentation slugs, versions and optional guide names. These are adopter facts,
not values inferred from product labels. Omitted guides use the provider's actual
landing-page discovery; missing product coordinates are an explicit refusal.

## Install

```bash
uv add "traust-contracts @ git+https://github.com/traust-security/traust-contracts.git"
```

Go SDK: see [traust-sdk](https://github.com/traust-security/traust-sdk).

## Versioning

Two axes:

- **Data-contract version** (`v1`, `v2`, ...) — the shape of schemas/enums
  and everything generated from them. Lives as a real directory; `v2` sits
  beside `v1` once it exists.
- **Commit SHA** — the only release identifier. No package versions or tags:
  traust-core pins this repo by commit (`[tool.uv.sources] rev = "<sha>"`).

`traust_contracts.models` / `.enums` / `.paths` alias the current major
(`v1` today). Pin to `traust_contracts.v1.*` directly if the shape must
never move under you.

Finding DTO serialization preserves schema-valid classifier aliases, dependency
provenance and `fingerprint_algo`. Absent, empty defaults for the optional
nonempty-only isolation/PEACH lists stay omitted; explicit values remain
available to the final schema gate, including invalid explicit nulls. These
models are not a new-write admission policy: core validates the final artifact
bytes and owns canonical persistence.

Layer DTO construction and field reassignment require lowercase 64-character
hexadecimal values in root `baseline_claims`, and at least one character in each
event `evidence_refs` item. Absent empty collections remain omitted; explicitly
empty maps and lists remain valid and present. The root map stays independent of
`metadata.claim_hashes`. Final artifact schema validation is still required,
including after in-place edits to mutable collections; semantic preservation is
not a byte-identical reserialization guarantee for signed historical payloads.

`adapter-result` carries scanner observations, not authored audit findings.
Its adapter-local finding schema preserves shared field validation while
allowing unreported CWEs, description and remediation, and opaque native IDs.
It does not invent classifications or verdicts. `report.schema.json` keeps its
full authored-finding requirements unchanged.

## Database bootstrap boundary

`bootstrap_files()` / `bootstrap_statements()` define the static starting DDL
(the baseline). Reaching a database bootstrapped before a shape change is the
upgrade channel's job: `db/v1/migrations/<dialect>/upgrades/NNNN_slug.sql`,
applied whole and hash-stamped by the runner `traust_contracts.v1.migrations`
on open. A shape change lands there — never as a bootstrap edit existing
databases never see, and never as a hand-applied ALTER. The per-namespace
`upgrades/` folders and `*_upgrade()` helpers are deleted; do not recreate
them. The channel's contract — naming, ordering, additivity, immutability —
is [db/v1/traust/README.md](db/v1/traust/README.md), Upgrades.

## Stored census observations

`insight-builds` requires a fresh `built_at` observation timestamp, a nullable
pre-fold `folded_after` decision watermark and the view documents. Reobserving
unchanged or returning views must publish a new document; serving age still uses
the artifact row's database `created_at`, not either document timestamp.
The additive `idx_decision_nonmachine_recorded` index covers actor-bearing
statements outside the canonical `machine:` namespace, including legacy spellings.
This is conservative cache invalidation, not identity verification or decision authority.

## Manifest SBOM coverage

`manifest-coverage.schema.json` binds a checkout's unresolved manifests to native
`sbom_id` and `assessment_id` UUIDs. The assessment identifies the scan, independently
of deduplicated SBOM package content. Core records the SBOM, coverage and
`repository_ref.manifest_sbom_assessment_id` pointer atomically; readers verify both
IDs against the current reference and owning assessment, never a timestamp-selected
historical document. A direct SBOM replacement clears the scan pointer, including
when its normalized package content is unchanged.

`unresolved` is keyed by ecosystem, then canonical repository-relative manifest
path, with one `manifest-coverage-reason` value per path. Duplicate JSON members
are rejected before decoding can discard an identical or conflicting declaration.
An empty object is a complete read only for the matching scan. Missing coverage is
unknown, not complete; mismatched bindings are rejected.


## Scheduled fork facts

`run_order.fork_scheduled_at` records when the scheduling door set an order's
fork facts, after its fork-policy and branch checks: the order's own proof that
they were checked, so a later policy change never unvouches them. A stamp
vouches only with both `fork_url` and `fork_branch` set. Older orders carry no
stamp and are checked against the current policy.

## Artifact recording order

`artifact.run_order_id` names the order whose run recorded the document, so a run
can tell its own report from an earlier one on the same assessment; null means it
was recorded outside an order or imported. An insert guard requires the order to
own the artifact's assessment: the work item it runs, or an assessment it
produced. Existing artifacts name no order.

## Spend declaration attribution

`spend_event` retains nullable `repository_id`, raw `repository_label`, nonnegative integer
`loc`, `batch` and `note`. Canonical repository identity is a foreign key, not a slug inferred
from a label. Historical metadata stays null; unresolvable labels still retain their cost.
`repository_id` is only for order-less imported declarations: a CHECK rejects
storing it alongside `run_order_id`, even when both would name the same repository.
Ordered spend derives its repository by joining `run_order`; a repository-less
order stays unattributed. The existing lane/order guard remains unchanged.

## Reviewed claim and advisory replay artifacts

`finding-claim` pins the finding, repository, source assessment and label, retained replacement
claim, prior fingerprint/title/accepted decision and complete original occurrence-ID set.
Core verifies the snapshot under review; acceptance appends decisions, not rewritten occurrences.
`finding-intake` retains native scanner label/fingerprint bindings for the exact repository
and commit. Unretained historical sources cannot authorize a correction by guessed label.

`cve-replay` snapshots bind one real audit and its exact report artifact, per-audit watermark,
revision and advisory checks. Structural validation is not authority: only a verified human
with evidence can confirm historical presence. Discovery alone never establishes a missed
vulnerability or admits benchmark truth. A `detected` advisory can retain unknown presence
when named in the original report, but cannot contradict human-confirmed absence.
`not_applicable` requires human-confirmed absence or recorded source withdrawal.
A `detected` verdict names at least one advisory matched in the bound report; a `missed`
verdict names none - verdicts never contradict the report's own matches.
Candidates retain the source `withdrawn` boolean (optional, default false) so withdrawal
does not invent historical absence or require fabricated human presence evidence.


## Default-head naming time

`repository_ref.default_named_at` records when the row was last named the default
head (an import or an observation). A line is immutable once recorded, so the
row's creation time cannot order competing namings: a re-import of a previously
recorded head must still win over an earlier observation. A line already flagged
before it was named keeps an unknown naming time until the line is named again.

## A finding's fingerprint is an identity key, not an integrity check

A report's `findings[].fingerprint` is optional, with or without
`metadata.additional.harness_version`. traust-core computes every finding's identity
itself when it records a report (`services/findings/identity.py`); when a report states a
fingerprint, traust-core compares it with that identity and refuses the report on a
mismatch. A consumer never stamps one. A `fingerprint_algo` never comes alone: a
harness-versioned report, and every canonical write, refuses one without its `fingerprint`.
A triage verdict copies its finding's identity from the item traust-core prepared, so its
`fingerprint_algo` is one traust-core issues: a path recipe (`v1`, `v2`, `v3`) or an
advisory-keyed one (`exposure-v1`).

The fingerprint is an identity key (repository, locations, CWE, ...) that anyone holding
those inputs can compute, so it says nothing about whether a report changed. traust-core's
SHA-256 digest of the report bytes is what guards a report against change: it is recorded
when the report is published (`ArtifactPublisher`), checked on every read (`stored_bytes`,
`verify()`, `attach()`), and consumers re-check it on the bytes they read.

## Algorithm-free finding identity

Exact finding reads that omit `fingerprint_algo` use the schema-owned
`idx_finding_repository_fingerprint` index on `(repository_id, fingerprint)`,
on both SQLite and PostgreSQL. The existing unique `(repository_id,
fingerprint_algo, fingerprint)` constraint remains the identity owner; multiple
matching recipes remain ambiguous, not merged or ranked.

## A finding's package and fork marker

A finding records its package when it is filed (upgrade `0011_finding_package`), which is
the un-hashed rest of its exposure identity beside `advisory_id`:

- `finding.package_id`: the one `package` row for its ecosystem and name, in traust-core's
  canonical form. Two packages hit by one advisory in one repository stay two findings.
- `finding.distribution`: for a distro package (rpm, deb, apk), its package URL's namespace,
  which the package's name leaves out, so `pkg:rpm/vendor-a/x` and `pkg:rpm/vendor-b/x` share
  one `package` row but are two findings. NULL for every other type (its namespace is part of
  the name: a Maven group, an npm scope) and for a filing that stated no package URL.
- `finding.fork`: the filing's `finding.dependency.fork` (below).

The finding stores no package URL. A vendor's CSAF/VEX product matches a finding's package
by the URL's type, namespace and name, which derive from the package and the distribution.
Qualifiers (an architecture, a distro release, a classifier) are not matched. Among a vendor's
products that match the finding, the finding's selection takes the highest score; a container
row still selects among those matched products by their relationships' platform (*Insight view
contracts*, below). The row's full `dependency.purl` stays in the artifact.

- **Types that share an ecosystem are one package.** `package` is keyed by ecosystem and name,
  so purl types that name one ecosystem (`docker` and `oci`; `github` and `githubactions`) are
  one package here, and a matcher treats those types as one.
- **The writer owns the cross-table rules.** traust-core's intake, the sole writer, sets
  `distribution` only for a package whose ecosystem is rpm, deb or apk, and writes the three
  columns from the report's `finding.dependency` block, the block that already mints the
  exposure fingerprint. The store checks only what one row can: a distribution or a fork needs
  a package, and a distribution is one PURL segment (no whitespace, no `/`).

`finding.dependency.fork` (report, vuln-findings, adapter-result and `not_affected` entries,
which share the block) is `true` when the dependency is forked or vendored code kept in the
repository, or another module the build uses in its place, not an imported package: `module`
and `ecosystem` name the upstream it was copied from or stands in for.

- **A replace onto another module is a fork.** A Go `replace` whose target is another module
  path builds that module's code, not the upstream's: impact-analysis evidence names the target
  in `replaced_by`, and the finding is the fork's.
- **A manifest records what builds in a replaced pin's place.** `dependency.replacement_package_id`
  (`0015`) links a declared pin to the package a replace onto another module builds instead.
  It is a link, never a copied name or a flag: the fork's package, its source repository and
  that repository's upstream are reached through the rows that own them. A replaced pin is
  never cleared on its declared version; an analysis of the copy decides. Empty means "not
  replaced" only on rows recorded after `0015`; on older rows (dependency rows are never
  updated) it means unknown, never defaulted (as an empty evidence level, CVSS D8a). Core's
  manifest probe 5 marks scans from before it: their Go answers read `coverage_unknown` until
  the regular scan pass rescans them.
- **A replace onto a local path is not marked a fork.** Its target is code in the checkout. When
  that is the repository's own module (a monorepo's staging directories) there is no dependency
  to mark; a third-party module copied into the tree is vendored code by the definition above,
  but impact analysis does not yet tell the two apart, so `replaced_by` stays null and no fork is
  filed. Scanners that read the code (govulncheck follows the replace) analyse the copy itself. traust-core's finding identity includes it, its rebaseline ladder never moves a fork's
finding onto an import's, and its prepared triage items carry it. So a repository that forks a
package and also imports it gets two findings for one advisory: the fork's fix is a change to
the copy, the import's a version bump. A distribution and the fork marker need a package;
existing rows record no package and are not forks, since their identity was minted as an
import.

- **A fork names its upstream.** With `fork: true` the block requires `ecosystem` and a
  nonblank `module`, the package the finding is recorded against.
- **A fork is never `not_imported`.** The code is in the repository whatever the dependency
  graph says, so a `not_affected` entry may eliminate a fork by an out-of-range row or a vendor
  reference for the copy, never as `not_imported`.
- **Consumers keep a fork and an import apart.** A consumer that collapses findings by advisory,
  ecosystem, module and installed version (triage's dedupe) adds `fork` to that key.
- **The upgrade is additive.** `0011` declares no destructive work, so an unattended upgrade
  applies it. The columns are set at insert and no trigger watches them: a writer that sets
  them on an existing row (a backfill) stamps `updated_at` in the same statement.
  `idx_finding_package` serves a package's findings, a package delete's RESTRICT check
  included.
- **Rollout.** A consumer that validates reports against an embedded copy of this schema
  (source-code-intelligence, through the SDK) rejects `dependency.fork` until it carries this
  revision. Its pin is live before any producer emits the field. So is traust-core's
  fork-aware intake (traust-core#592, with `0011` applied): a Core that only re-pins this
  schema would accept the marker but file a fork and an import of one package as one finding.

## Append-only advisories

`advisory` and `advisory_package` are append-only (upgrade `0012_advisory_append_only`): the
standard reject-mutation guards refuse an update, a delete and (PostgreSQL) a truncate, as on
`occurrence`, `artifact` and `sbom`. traust-core only inserts their rows (`get_or_add`, an
`INSERT ... ON CONFLICT DO NOTHING`), so no write it makes changes. A reader can then trust a
row as recorded at its `created_at`: an alias's canonical advisory and an advisory's package
links never move after a report was admitted, which traust-core's computed report-row identity
reads (D31). A correction or merge of these rows (a feed fix, a case-fold of package names)
lifts the guard inside its own upgrade transaction and restores it there.

On SQLite an insert that conflicts with a recorded row, on its id or natural key, records
nothing whatever its conflict clause (a `RAISE(IGNORE)` guard): `REPLACE` would otherwise delete
the recorded row without firing its delete guard. A `REPLACE` keyed only on SQLite's hidden
`rowid` (the writer naming a recorded row's rowid) is refused, and no row is ever placed at a
nonpositive rowid, which a trigger can't compare (SQLite hands it -1 when the writer names
none); the upgrade refuses a SQLite store that already holds one. Enrolling a store
from before the channel follows [db/v1/migrations](db/v1/migrations/README.md), so the guards
are created, never presumed.

## A rebaseline move on its decision

When a person accepts a `rebaseline_mapping` review, traust-core's settlement writes a
`baseline_rewrite` decision. Upgrade `0013_decision_rebaseline_move` lets that decision record
the move it confirms: `from_fingerprint_algo` and `from_fingerprint` (the identity the finding
had), `to_fingerprint_algo` and `to_fingerprint` (the one it takes), and the move's audit,
`move_assessment_id` (the assessment the move was settled from). A confirmed move is an event,
so it is stored, as finding claims already are. A report row whose stated identity was the old
fingerprint then finds its finding by an exact lookup of the current fingerprint or a recorded
`from` (traust-core computes a row's finding, D31), and the moves are the audit trail.

- **All five or none, only on `baseline_rewrite`.** A CHECK refuses a partial move (its audit
  included), a move on any other reason (or none), a blank field, an unknown assessment, and a
  move to the same fingerprint. Existing decisions, and `baseline_rewrite` decisions that
  confirm no move, keep all five NULL. The audit is its own column: a decision refuses
  `assessment_id` beside an actor, and settlement's decision is a person's.
- **Set at insert.** The decision's append-only guard covers the five like every judged column
  (the script recreates it, declared destructive); the state projection still updates.
- **Statement identity.** traust-core's `statement_key` covers the five when they are set, so two
  moves of one finding are two statements, never a retry of one. A key with no move is unchanged.
- **Never deleted or replaced.** A decision has a delete guard on both dialects (on PostgreSQL
  since this upgrade: `0002` had left only the update guard). On SQLite, an insert repeating a
  recorded statement records nothing, one reusing a recorded decision's id for another
  statement is refused, a replacement naming a recorded rowid is refused, the update guard
  compares the rowid, and no decision is placed at a nonpositive rowid (the upgrade moves any
  such row to a fresh positive rowid; its id and columns are unchanged). SQLite's move columns
  hold text only, so a bytes binding never stores an unmatchable BLOB.
- **Which finding an old identity names.** `(repository_id, fingerprint_algo, fingerprint)` is
  unique among current identities only: after finding A moves off X, finding B may take X, and
  two findings may swap identities through a third. The store records what binding a report's
  rows needs: each move's `from` and `to`, its audit (`move_assessment_id`) and its decision's
  time, beside the report's occurrences. The binding itself is traust-core's (traust-core#592):
  it never picks between two findings for one row, and a row held for a rebaseline review binds
  no finding until the review settles.
- **The audit is the finding's repository's.** The move's assessment must be one of the
  finding's repository, as a decision's `repository_ref_id` must: the rule crosses tables, so
  traust-core's decision service, the sole writer, enforces it (README question 5), and the
  store checks only that the assessment exists (and, on SQLite, that its key is UUID-shaped).
- **Views.** `finding-records`' decision serializes the five, null when no move; its schema holds
  the same rule as the CHECK, as a condition on the first field (all set on a `baseline_rewrite`
  decision, or all null). The move to the same fingerprint is the store's check alone: JSON
  Schema can't compare two fields' values.

## A waived countersign on its decision

Countersign phase 2 lets an adopter's `review.countersign` policy auto-accept a machine
`not_affected`, and waive the countersign on a CVSS-lowering challenged vector. Upgrade
`0016_decision_countersign_waived` records that outcome where it happens, on the decision,
when traust-core writes it: `countersign_waived` (boolean, `FALSE` by default). The policy that
waived it can change later; the stamp is the event, so it is stored, never re-derived from
today's policy.

- **Only an assessment's `not_affected` or challenged vector.** A CHECK refuses a waiver on an
  actor's decision (a person needs no waiver), and on an assessment's decision that is neither a
  `not_affected` nor carrying `challenged_cvss_vector`, so a `false_positive` with no vector is
  refused. Whether the vector lowers the score is traust-core's check (its calculator scores
  the vector; the store never does), as is the policy that waived it.
- **`auto_accept_tier` is unchanged.** It stays the false-positive stamp, and its CHECK still
  keeps it to an assessment's `false_positive`. Widening that CHECK would rebuild `decision` on
  SQLite, which the channel can't do on a populated store (`review_item`, `decision_approver`,
  `decision_divergence`, `ledger_events` and `decision` itself reference it `ON DELETE
  RESTRICT`), so the phase-2 conditions get a column of their own.
- **Two columns now say "stands without a person".** A reader treats a decision as standing
  unreviewed when `auto_accept_tier OR countersign_waived`, and reads which policy applied from
  the column that is set (the false-positive bar, or a phase-2 condition). Both can hold only on
  an assessment's `false_positive` that carries a challenged vector. The overlap is the cost of
  not rebuilding the table: one column would read more simply.
- **Set at insert.** The decision's append-only guard covers the column like every judged
  column (the script recreates it, declared destructive, as `0007` and `0013` did). On SQLite the
  recreated guard still compares the rowid, and `0013`'s replace and nonpositive-rowid guards
  stand. Existing decisions keep `FALSE`; nothing is backfilled. traust-core's `statement_key`
  must cover the column when it is set, so a waived and an unwaived statement of one verdict are
  two statements, never a retry.

## Attempt-scoped external references

`finding_external_ref.assessment_id` optionally attributes an external link to one
assessment, including a remediation work item's PR. Finding-wide historical Jira
links remain null; the contract does not infer an attempt from a shared finding.
Core's write boundary validates pairing on inserts and scope changes, including
remediation assessments with no occurrence, and keeps a finding's repository
identity immutable. These are Core-owned invariants, not promises that independent
foreign keys reject arbitrary SQL writes. The schema's one scope guard rejects
repository-ref moves that invalidate existing links. Existing
`(system, ref, finding_id)` identity remains unchanged.

## An assessment kind's facts: `assessment_<kind>`

`assessment` is the supertype of every run: who examined what, when, with what outcome. It
carries no kind-specific column. A kind's structured facts, the ones a named read queries,
live in that kind's own child table, `assessment_<kind>`. Everything else a kind produces
stays in its artifact.

- **One table per registered kind, never per read.** `<kind>` is an `assessment-kind`
  value. A new fact of that kind is a column on its table (one value per assessment) or
  stays in the artifact. It is never a second table (`assessment_impact_cvss`, an
  `impact_summary` rollup).
- **Producer facts only.** Each column is what the kind's producer states (its subject and
  outcome), never a derivation (question 1).
- **Shape.** `id` PK, `assessment_id` FK `UNIQUE` (one row per assessment), `created_at`,
  append-only like its parent. Classifying columns spell their contracts enum as a CHECK,
  pinned to the enum by a test.
- **One writer.** The kind's door in core writes the row in its parent's transaction, so
  every assessment of the kind has its row. That the parent is of the kind is that writer's
  rule (question 5), not a trigger.
- **History stays; current is a read.** A new run adds rows. Readers take a branch's
  current head (`repository_ref` is one immutable row per repository, name and sha).

`assessment_impact` (upgrade `0014_assessment_impact`) is the first: one row per impact
assessment, which is one package pin of one advisory at one commit.

| Column | Fact |
|---|---|
| `advisory_id` | the advisory examined (FK `advisory`). The per-advisory reads ride `idx_assessment_impact_advisory (advisory_id, assessment_id)` |
| `package_id`, `version` | the pin classified (FK `package`). `version` NULL = unresolved, never guessed |
| `classification` | `impact-classification` |
| `evidence_level` | `dependency-evidence-level`. NULL = ungraded, never defaulted (CVSS D8a) |

Additive only, so an unattended rollout applies it.

## A finding's advisory match

`finding.advisory_match` (`confirmed | probable`) is registered as `advisory-match`: an
operational vocabulary (`schema_enforced: false`), loaded by name at core's intake, with
historical stored values kept readable. It shares a value set with `external-ref-confidence`,
a separate concept. The registry allows that for operational vocabularies, which are never
matched to schema sites by value set. No DDL value list: the column already holds rows, and
SQLite cannot gain a table constraint without a rebuild.

## Pack spec

`config/v1/pack.schema.json` is the shape of a workload pack's `assets.yaml` (the
security pack lives in traust as `packs/security/assets.yaml`). traust-engine plans and
admits from `deps`, `partitions`, `trigger`, `priority`, `freshness` and `admission`;
runners execute from `run`, `params`, `runner`, `model`, `writes`, `riders` and
`outcomes` in their pinned copy. The schema is strict, so a key one reader doesn't know
fails for both.

## Insight view contracts

`views_schema/v1/` contains data-only JSON Schemas for ephemeral, derived
Insight `ViewModel` output. This category is separate from persisted
`artifacts_schema/v1` documents and SQL storage: it introduces no artifact
discriminator, stored projection, table, migration or generated model binding.
The schemas ship as package data in wheels and source distributions.

`views_schema/v1/critical-misses.schema.json` is the Draft 2020-12 contract for
the critical-misses view. It requires an explicit `window` (`start` and `end`
RFC3339 timestamps) and a `misses` array, including when that array is empty.
Each row preserves the existing finding and repository IDs, raw untrusted title,
discovering and missed producer IDs, discovery time, reason and nullable validity.
`missed` denotes an actual miss; `area_reported` requires adjudication. Validity
remains an arbitrary historical string or null, not a newly closed vocabulary.
Empty output does not establish clean coverage or a detection rate.

Traust-core is the consumer and owns the typed `ViewModel`, the schema-validation
facade, timezone-aware increasing-window checks, Insight registration and
structured human-readable rendering. The producer remains
`DetectionQualityService.critical_misses(TimeWindow)` using current recorded
dispositions, not a historical `as_of` claim. Consumers reach this contract
through Core; they do not add detection logic or import rendering internals.
Use JSON Schema format checking to enforce UUID and date-time fields; the schema
does not compare window endpoints. The legacy CLI JSON array remains a consumer
compatibility surface, separate from this `{window, misses}` view contract.

`views_schema/v1/pqc-worklist.schema.json` is the Draft 2020-12 contract for
Core's ephemeral PQC worklist. Its required wrapper fields are `product_id`,
`repository_ref_ids`, `chokepoints` and `entries`. A null ref scope means all
refs in scope; an empty array means none. Core intersects explicit ref scope
with the selected product's shipped refs. Chokepoints are caller-supplied URL
fragments, not persisted configuration.

Entries preserve the legacy repository/ref IDs, raw repository and SHA strings,
priority tier (`chokepoint`, `crypto-cwe`, `tail`), route (`source`, `sbom-only`,
`access-request`), nested liveness, reason, nullable scan state and cursor.
Liveness requires `status` from the artifact liveness vocabulary, including `unknown`;
register the local artifact schemas alongside the view schema to resolve this reference offline.
Liveness preserves nullable observations, optional nullable `status_since` and `canonical_url`,
and historical `pushed_at`, `unobserved` and reason strings. Scan currency and liveness
booleans distinguish unknown null from measured false; neither establishes readiness.
Objects are strict and all other serialized fields are required, including nullable fields.
Use format checking for UUIDs and observation/status timestamps; raw repository, SHA,
scope and historical strings have no invented URL, hash or markup restrictions.

Core owns `PqcService.worklist`, scope intersection, representative-ref choice,
ranking, routing, cursor ordering, validation and safe human-readable rendering.
Building this view uses recorded state only: it does not scan, check out code
or write storage. The legacy CLI JSON array remains separate from this canonical
wrapper, and raw untrusted strings remain data rather than authored Markdown
or HTML.

`views_schema/v1/compliance-precision.schema.json` wraps the native
`DetectionQualityService.calibrate_compliance(framework, gate=...)` result as
`{calibration: {framework, assessments, checks, gate}}`. Framework IDs reuse the
packaged compliance-assessment schema's framework-id vocabulary via `$ref`;
validators must provide a local artifact-schema registry, not fetch the reference
over the network. Each check contains the raw untrusted `check_id`, nonnegative
`fired` and `dismissed` counts, `gate`, nullable `precision` and boolean `flagged`.
Gates and measured precision are numbers in [0, 1]. Unknown fields are rejected
at the view, calibration and check boundaries.

This is review precision for recorded automatic `not_satisfied` compliance check
firings and attributed human dismissals, **not evaluator calibration**, a
compliance score or a coverage claim. The producer considers recorded assessment
documents deduplicated by digest for the requested framework; `assessments` is
not a coverage denominator. With no firings, precision is null (unmeasured), not
perfect; an empty population likewise establishes no precision or coverage.
Core derives `(fired - dismissed) / fired` and flags measured precision
`<= gate`, inclusively, for review only. JSON Schema checks structure and ranges,
not arbitrary count arithmetic, derived flag correctness or cross-field gate
equality. No check demotion, evaluator mutation, scan or persistence is implied.
Core owns the typed wrapper, validation, Insight registration and shared human
rendering. The CLI's flat native calibration JSON remains a separate compatibility
surface rather than this canonical wrapper.

`views_schema/v1/benchmark-scorecards.schema.json` is the contract for the
benchmark-scorecards view: a `scorecards` array, oldest auditor version first and
empty when no benchmark audit is recorded. Each scorecard carries overall recall,
recall by CWE, severity, target provenance, language and split, near misses (review-tier
matches, counted here; identities live in the run's Expected-finding matches table, and
they never count as detected), the injection summary, mean run-to-run stability, targets
scored and skipped, and its auditor versions. A recall is `detected` over `expected`,
`null` when nothing was expected
(never 0). The producer is `DetectionQualityService.scorecards` over the recorded
benchmark audits against the newest answer key; held-out targets are release scoring
and never in this view. Scoring a directory of unrecorded runs stays a Core door,
not a view.

`views_schema/v1/inventory-export.schema.json` defines the ephemeral global inventory
view as `{rows: [...]}`. Each row requires the eight existing inventory columns:
`Repository`, `URL`, `Host`, `Organization/Group`, `Repo Name`, `Owner Team`,
`Products` and `Accountable Contacts`. The first five are strings; the last three
are string arrays, including empty arrays. Unknown fields and null lists are refused.
Raw text has no new URL or markup restrictions; Core owns safe rendering, bounded
composition and ordering. No inventory declaration, stored projection or new artifact
kind is introduced. The CLI retains its legacy bare JSON array separately from this
canonical wrapper, with CSV produced by Core's shared renderer.

`views_schema/v1/findings-rollup.schema.json` is the contract for Core's findings-rollup
view: disposition-aware finding counts for a scope at a point in time. It requires every
serialized field, nullable ones included (`as_of` null means current recorded state). `total`
counts each finding in scope once. `products` has one row per product the filter names, and a
finding in a repository several products ship counts under each, so product rows can sum to
more than `total`. `repositories` has one row per repository in scope, including those with
no findings. A tally separates `open` (exposure, by severity) from hardening, resolved,
risk-accepted, false-positive and not-affected findings; `tracked` is everything but false
positives and not-affected findings (`not_affected` counts real issues judged inapplicable here,
apart from `false_positive`, in the tally and in each category row).
`top` lists the open critical and high findings. `cvss_score` is an exact decimal string from
0 to 10 in its shortest fixed-point form (compare as decimals), or null when unscored. `categories` counts findings per category label (null key =
unlabelled); its `open_by_severity` always carries the five rated keys and carries `unrated`
only when counted. `attack_scenarios` is filled only for a product or team scope. Severity keys
match the `scanner-severity` registry. JSON Schema checks structure and ranges, not count
arithmetic. Core owns the typed `FindingsRollup` model, the scoping and disposition fold,
validation and rendering; titles, URLs, labels and narrative steps are raw untrusted data.

`views_schema/v1/findings-trend.schema.json` is the contract for Core's findings-trend view:
the scope's findings replayed bucket by bucket to `as_of` and summed over its repositories,
each metric's direction, and the accepted-risk register. Every serialized field is required,
nullable ones included. A point's open counts, accepted, hardening and risk indexes stand at
the bucket's end; new, resolved, regressions, false positives and decisions happened within
it. A risk index is the CVSS sum (else severity-band midpoints) and is null, unknown, when any
standing finding has neither; a metric unknown in the compared buckets has no direction,
because unknown is not zero. `open_by_severity` carries the five rated keys and `unrated` only
when counted. A direction with no baseline has no change and no rising/falling, and a flat one
is never worsening. The register's severity is null for an unrated finding, which ranks last;
a CVSS score of 0 still ranks above an unscored one, and `cvss_score` is an exact decimal
string in its shortest fixed-point form. JSON Schema checks structure and ranges, not
arithmetic across fields. Core owns the replay, policy and rendering; titles, URLs,
principals and rationales are raw untrusted data.

`views_schema/v1/coverage.schema.json` is the contract for Core's coverage view (the census):
for a scope, what each repository had assessed by `population.as_of` (one row per repository
and kind, with the newest default-line assessment, or null when every one ran on another
branch, and the default-line and branch run counts), the repositories never assessed, and the
coverage gaps the latest default-line secure-code audits report. Every serialized field is
required, nullable ones included. An embedded assessment is a recorded row (`id`,
`created_at` and times always present). `kind` is served in its canonical spelling and
`status` is any non-empty recorded value: the `assessment-kind` registry is named, not
enforced, because historical stored values are preserved, and `assessment-status` has no
registry yet. The gap figures are read from the latest audits as currently recorded, not as
of `population.as_of`. A gap family counts at least one repository, at least one recording
signal (`structured`, `steps`, `text`) and up to eight unique example repositories. JSON
Schema checks structure and ranges, not arithmetic across fields. Core owns the census, gap
extraction and rendering; tools, systems and assessors are raw untrusted data.

`views_schema/v1/remediation-index.schema.json` is the contract for Core's remediation-index
view: every remediation work item of the scope's repositories as it stands now (there is no
`as_of`), grouped per named product in the filter's order or in one group whose `product` is
null, repositories by URL and each repository's items oldest first. A row carries the
product slug, repository URL, work item ID, status, covered finding count, HTTPS fork URL,
fix branch and tracker reference, the last three null until they exist. Statuses come from
the `remediation-status` registry, tied by test. `by_status` counts rows per status seen, so
a work item under several products counts once per product. Core owns the work-item fold and
rendering; URLs, branches and tracker references are raw untrusted data.

`views_schema/v1/census.schema.json` is the contract for Core's census view, the denominator
authority: for a scope as of `as_of`, the repository counts (in scope, reported,
dispositioned, never assessed), one cut per corpus ownership class present (registry order,
then the unregistered cut whose `ownership` is null; at most one each), the scope's products
by slug, and the declared-IaC and container findings counted apart from the cuts. A cut's
distinct vulnerabilities are default-line findings that are neither false positives nor
hardening; `occurrences`, `hardening`, `false_positives`, `branch_confirmed` and `branch_only`
say how the rest were counted. Severity counts always carry all six keys, `unrated` included.
Ownership classes use the `ownership` registry, tied by test. Every serialized field is
required. JSON Schema checks structure and ranges, not arithmetic across fields. Core owns the
corpus registry, the population and the fold; product names, business units and URLs are raw
untrusted data.

`views_schema/v1/attack-coverage.schema.json` is the contract for Core's attack-coverage
view: the scope's MITRE ATT&CK coverage as of `as_of` against the pinned ATT&CK release, with
modeled evidence (techniques the latest threat models cite) and weakness-derived candidates
(finding categories through the pack's category map) counted apart, never blended. Each
technique has at least one piece of evidence and a score: exactly 2 when modeled, else 1; 3
(observed) is refused until confirmed validation chains are recorded. Technique ids are ATT&CK
technique or sub-technique ids; `dropped` counts the raw citations that are not live in the
release, malformed references included.
`navigator_layer` is an ATT&CK Navigator layer (format 4.5): this contract checks its
envelope, MITRE's own schema governs the rest. Every serialized field is required. Core owns
the catalog, the category map and rendering.

`views_schema/v1/executive-summary.schema.json` is the contract for Core's executive-summary
view, the leadership roll-up. It composes the component view contracts by `$ref`, never by
copying a shape: the findings rollup (`findings-rollup`), and when the filter asks for them
the ATT&CK panel (`attack-coverage`), the PQC panel (`pqc-portfolio`), the isolation panel's
threat register (`threat-register`) and the IaC panel's census layer (`census`); fleet-wide,
the top 10 advisory rows of `exposure` (null for a product or team scope). Panels not asked
for are null; a PQC panel asked for at an `as_of` is explained in `pqc_unavailable`, never
built. Credential leaks have their own row (any severity or unrated; the rollup's top
findings are critical or high only). A validator resolves the references through a registry
of the view schemas by `$id`. Every serialized field is required; lists are never null
except `exposure`, null for a product or team scope.
Core owns the composition and rendering; titles, URLs, themes and flags are raw data.

`views_schema/v1/compliance.schema.json` is the contract for Core's compliance view: posture
per framework and per boundary over every declared (boundary, framework) pair, each assessed
by its newest recorded compliance assessment, as two lists of the same row. A row's coverage
is kept per framework, never blended, and each framework's counts are the compliance
assessment's own coverage block (referenced, not copied), summed over the group. Framework
rows are keyed by their framework and cover exactly it (a boundary key may be empty, as a
declaration may name one so); frameworks use the
`compliance-framework` registry, tied by test. The view reads posture as it stands, so Core
refuses an `as_of`, and a product or team scope.
Every serialized field is required. Boundary names are raw data.

`views_schema/v1/insecure-patterns.schema.json` is the contract for Core's insecure-patterns
view: the scope's findings as of `as_of` (false positives dropped) grouped by primary CWE
within each corpus ownership class, ranked by distinct repositories, then occurrences (one
occurrence per repository and path). Ownership is the census's definition and severity
counts the findings rollup's, both referenced; a cut is listed only when it has a pattern or
a finding without a CWE, and a pattern carries at most six examples. CWE ids, ASVS labels,
paths and symbols are raw data, as Core records them. Every serialized field is required;
lists are never null.

`views_schema/v1/privileges.schema.json` is the contract for Core's privileges view: each
repository's latest operator priv-profile as of `as_of`, one row of declared-privilege
posture (never finding counts), ranked by tier-2 surplus, wildcard rules, then privileged
workloads. Counts the artifact bounds are non-negative; a flag counts at least one matching
rule; container posture is listed with its containers or not at all. The profile's own
`no_scc_request_recorded` flag is kept, so "asked for no SCC" never reads as "could not
tell". Install modes are the names the profile marks supported. SCC request names,
namespaces and the tier-2 marker and surplus counts are raw, as the profile states them. Every serialized field is required; lists are never null.

`views_schema/v1/dependency-reach.schema.json` is the contract for Core's dependency-reach
view: what the scope's latest default-branch manifest SBOMs hold, per ecosystem, with the 25
most shared packages and how many repositories have no manifest SBOM (not measured, not
dependency-free). It reads the latest manifests, so Core refuses an `as_of`. Ecosystems and
package names are non-empty, as the store keeps them; the ecosystem registry is applied at
intake, not re-checked here. One row per ecosystem and per (ecosystem, name) package is
Core's grouping (JSON Schema cannot check a field unique across rows; Core's tests pin it).
Every serialized field is required; lists are never null.

`views_schema/v1/validation-fuzz.schema.json` is the contract for Core's validation-fuzz view:
each target's latest recorded fuzz run as of `as_of`, its crashers ranked by CVSS then
proposed severity, the surfaces it left unfuzzed, and each repository's validated findings
by latest verdict. Fuzz fields (target and harness names, engines, outcomes, crash classes,
gap reasons, CWEs, reproducer digests, the proposed severity and CVSS score) reference the
fuzz-report and report artifacts' own definitions rather than copy them: Core parses each
report against its schema. Verdicts use the `validation-verdict` registry, tied by test.
Every serialized field is required; lists are never null.

`views_schema/v1/finding-records.schema.json` is not a view: it defines, once, Core's finding
records as its views serialize them (the finding, an occurrence, a location, a label, the
folded disposition, the finding view and a decision), for every view that embeds them. A
location is a recorded one (all eight fields) or a finding claim's (path, lines, symbol), never
part of a recorded one; a stored record's id and timestamps are never null. A CVSS score is
Core's canonical 0-10 decimal string (the findings rollup's definition). A finding view carries
its CVSS as a block: the occurrence's score and vector, the severity the vector computes
(FIRST's qualitative rating, "None" reading informational), and which source won the effective
severity — `computed` (the vector's band; the score, never a word, labels what was scored),
`scanner` (the report's word for an unscored finding), `judgement` (a re-rating), or `unrated`.
The block is null when no occurrence reported the finding; a computed basis always carries the
severity it computed, and an effective severity never rides beside an unrated one. For an
advisory-backed finding the block also carries every authority's kept statement
(`authority_scores`: source, version, vector, score, band, scorer, document, when fetched, the
vendor `publisher`, and the `product_scope` of a vendor's CSAF/VEX score as it bears on the
finding), the one `selected` by traust-core's precedence, and `conflict` when two authorities'
same-version 3.x bands differ. Precedence (`reason: precedence` either way): a vendor's score
with a product that matched the finding's package comes first; when several vendor scores
matched, the score for the finding's platform (its image or product CPE) when traust-core knows
it, otherwise the highest matching vendor score, never a lower one. Otherwise NIST, the
GitHub-reviewed advisory, the CNA, an ADP, the vendor, then the scanner among the statements
scoped to no product; 3.x before 4.0. A vendor score that matched nothing is kept but never
selected, and `selected` is null when no statement is eligible. The `vendor` source is any
publisher's own statement (its CVE record or CSAF/VEX document); `publisher` names it as CSAF's
`document.publisher` does (`name`, and the absolute `namespace` URL that identifies it), never
null for the vendor and always null for every other source. `conflict` compares only the
statements eligible for the finding (scoped to no product, or with a product that matched its
package), and two vendor statements are two authorities when their namespaces differ.
A `product_scope` carries only what matched, never the vendor's whole scope: one vendor
document can score tens of thousands of products, and every finding of its advisory would
repeat them. It holds `matched`, the ids of the scored products whose package URL, their own
or their component's (a relationship's `product_reference`, never its platform end), matched the
finding's package; a CPE names a platform, which picks among matched products, and never matches
the package itself; `products`, every product those name, keyed by id (the matched
ones and every product their relationships reference, down to the leaves), each once with its
package URL, CPE and the relationship (category and both ends' ids) that defines it; and
`scored_count`, how many products the score covers, matched or not. The full scope stays in
traust-core's stored authority build. A vendor score that matched nothing keeps its scope with
`matched` and `products` empty and its `scored_count`: never null, since null is a statement
scoped to no product, which is eligible. A selected product-scoped vendor statement always has
a matched product; a vendor's CVE-wide statement (`product_scope: null`) can still be selected
by the normal order. The match is against the finding's package, so every occurrence and
container row of the finding shares one scope: a row's selection for its image picks among the
matched products by their relationships' platform, and anything that needs an unmatched product
reads traust-core's stored authority build, never a view's `authority_scores`. A product's
package URL matches the finding's only with the same type, namespace and name, so a
distribution's package never takes another distribution's score: `pkg:rpm/vendor-a/x` never
matches `pkg:rpm/vendor-b/x`, though the two share the name `x`. Only an advisory-backed finding
carries authority statements, and traust-core identifies one by its advisory and package (its
exposure key), whose package carries the package URL's namespace where the URL names a
distribution; so a finding that carries a vendor's scope never spans two distributions, and the
same name from another distribution is another finding. That every id
resolves, that `products` names nothing else, that `scored_count` is
at least the matched count, and whether a scored product matches the finding's package, are
traust-core's. Each identifier is null when the tree gives
none; a CPE is checked as CSAF 2.0 checks it (anchored at both ends) and a purl needs a name;
neither takes whitespace, a trailing newline included. `product_scope` is null for a statement
scoped to no product, and always null for a source other than the vendor.
A selected statement always has a score and band. A
basis of `authority` means the effective severity equals the selected statement's band, so it
requires that statement (an authority's, never the scanner's) and at least one kept statement;
that the selected one is among them is Core's to keep, since a schema can't compare the two. The
findings rollup's top findings and the trend's accepted register name their score's source
(`cvss_source`), null exactly when the score is. Enums Core
types are tied to their registries by test; what Core keeps raw (a decision's validity,
resolution, reason and channel, which may hold historical values) stays raw.

`views_schema/v1/container-findings.schema.json` is the contract for Core's container-findings
view: one image repository's container report family's cumulative findings as of `as_of`,
asked for by a container assessment and its `<image>-container-audit` report stem; absence
never closes a finding. Each row is a finding view, its occurrences in the family and its
decisions, all from `finding-records`; the total is the findings rollup's tally. Every
serialized field is required; lists are never null.

`views_schema/v1/pqc.schema.json` is the contract for Core's pqc view: the latest PQC readiness
of each commit, per named product (else one scope over every commit), rolled up by readiness
bucket and by dominant provenance. Bucket rows are keyed by a `pqc-readiness-bucket` value or
`unbucketed`, provenance rows by a `pqc-dominant-provenance` value, and remediation counts by
`pqc-remediation-category`, each tied by test; a mean overall score is 0-100. It reads
readiness as it stands, so Core refuses an `as_of`, and a team scope. Every serialized field
is required; lists are never null.

`views_schema/v1/pqc-vendors.schema.json` is the contract for Core's pqc-vendors view: the
latest recorded `pqc-vendor-claims`, worst status first, each claim with the count of
repositories whose latest default-branch manifest SBOM holds its packages (null exactly when the
claim names no package), the fleet's repository and unmeasured counts, and the sorted URLs of
repositories whose newest readiness is blocked-external. Claims are Core's projection of the
artifact with every optional field present (null when absent); each field references the
artifact's own definition, so the vocabularies cannot drift. It reads the latest claims and
manifests, so Core refuses an `as_of`, and a product or team scope. Every serialized field is
required; lists are never null, and `vendors` never empty (the artifact holds at least one
claim). Names, claims and URLs are raw untrusted data.

`views_schema/v1/exposure.schema.json` is the contract for Core's exposure view: fleet-wide
dependency exposure as of `as_of` (carried in the view), from the analysis standing for each
commit and advisory (its latest complete run, else its latest partial run, else, before
preparation scopes, the latest of each package and version), as three lists of the same row
(by advisory, by product, by verdict). A row counts each commit and advisory pair once at its
worst verdict and has at least one verdict count; verdicts use the `impact-classification`
registry, tied by test. Advisory rows are keyed by an advisory id and verdict rows by a
verdict; only product rows have a null key (commits no product ships). Core refuses a product
or team scope. Every serialized field is required. Core owns the verdict ranking and
rendering; keys are raw data.

`views_schema/v1/spend-records.schema.json` is not a view: it defines, once, a spend rollup
(spend events summed over one group, its key null for spend without that dimension) and a
non-negative US-dollar amount (a Python decimal string, exponent form included), for every
view that rolls up recorded spend. The `spend_event` table guarantees non-negative tokens and
cost; a group is never empty.

`views_schema/v1/program.schema.json` is the contract for Core's program view: what the program
spent and ran over an explicit window, derived from spend events and run orders. Spend splits
into what run orders claim and what none claims, and rolls up by month (a `YYYY-MM` key), model
(a non-empty key), lane (a non-empty key, or null for spend without one) and skill (a raw key),
from `spend-records`; throughput counts each registered asset's finished run orders per bucket,
every finished `run-order-state` outcome present and zero-filled (an idle asset has a point per
bucket, all zero), tied by test; asset names are never empty. Core needs the window and does
not order its bounds, so a series is empty only over an empty window. Decimal strings and month
keys carry no whitespace. Every serialized field is required; lists are never null.
Keys and asset names are raw recorded text.

`views_schema/v1/spend.schema.json` is the contract for Core's spend view
(financial-tracking): list-priced spend per UTC calendar month the window touches, split by
skill, lane, model and business unit (from `spend-records`; a business unit is the corpus
registry's, null when none claims the spend), with the estimate's limits named: models whose
rate the registry does not confirm and their cost, models it does not know, invoices
reconciled (a variance may be negative; its percentage is null against a zero estimate), and
the latest month with spend over all-time counts (null when no month has spend). A month's
`total` is its own row (null key); an idle month is all zeros with no rows to split, and one
with spend has a row in every split (a null-key row at least); business-unit coverage is a
0-100 percentage exactly when the month cost something. Core needs the window, refuses a product or team scope
and does not order the window's bounds. Every serialized field is required, nullable ones
included; lists are never null. Keys, models and notes are raw recorded text.

`views_schema/v1/loc.schema.json` is the contract for Core's loc view: the lines of code the
scope's repositories hold at their observed default-branch commit as of `as_of` (carried in the
view), by language and by repository, largest first; `code` excludes documentation languages,
`total` includes them. A repository is measured exactly when it gives no `unmeasured` reason:
then it has its commit and counts, a primary language exactly when languages were measured,
and both deltas or neither; an unmeasured one has none of them. Language counts reference the
`code-facts` artifact's `language` definition. An optional comparison with an earlier moment
is null when not asked for, and then no repository carries a delta. A first-party estimate
(measured code over an explicitly supplied divisor, an estimate, never a measurement) is
present exactly when a divisor was supplied and at least one repository was measured. Decimals are Python decimal
strings, exponent form included. Every serialized field is required; lists are never null.
URLs and reasons are raw untrusted data.

`views_schema/v1/freshness.schema.json` is the contract for Core's freshness view
(drift-watch): every checked input (feeds, providers, tool databases) and assessment cadence,
worst status first, the toolchain that would run, and the scope's audit coverage (the coverage
view's `coverage` definition, by `$id`), derived now, so Core refuses an `as_of`. The
secure-code and threat-model cadences are always present, once each. A stale item says how to
refresh it; a fresh or unavailable one has nothing to refresh; a pending one may or may not.
The toolchain is null exactly when one `toolchain` item, unavailable and with a non-empty
detail, explains why. A tool
database's `max_age` is an ISO 8601 duration. Every serialized field is required, nullable
ones included; item names, details, hints, versions and paths are raw text.

`views_schema/v1/scoreboard.schema.json` is the contract for Core's scoreboard view: the
leadership scoreboard's headline counts read off the executive summary, findings trend and
threat register as of `as_of` (carried in the view), plus the findings filed in Jira; it
authors none. Open severities are the findings rollup's `severity_counts`, the top three risk
themes the executive summary's `theme_counts`, and the trend the findings trend's latest
`point` (null without one), each referenced by `$id`. A repository with an open critical (or
high) means an open critical (or high); no threat models means no threats, and no threats no
open ones. Every serialized field is required, nullable ones included. JSON Schema checks
counts and shapes, not sums across fields; theme labels are raw data.

`views_schema/v1/sla.schema.json` is the contract for Core's sla view: owner-response SLA
clocks over the scope's findings (false positives and hardening excluded) as of `as_of`, one
block per profile of the deployment's SLA policy, default first. Every serialized field is
required, nullable ones included. Each profile's nine counts place every in-scope finding in
exactly one bucket. Compliance is a 0–100 percentage or null when nothing resolved was
clocked. `overdue_by_severity` and `median_days_to_resolve` carry only the severities seen;
a median can be negative when a finding was resolved before its clock started. Team rows have
at least one overdue finding. The escalation digest holds at most 100 overdue findings, with
a null severity for an unrated one in scope through the CVSS floor and a title truncated to
120 characters. `clock_start` uses the `sla-clock-start` registry, tied by test. JSON Schema
checks structure and ranges, not arithmetic across fields. Core owns the policy resolution,
the clock ladder and rendering; names, titles and URLs are raw untrusted data.

`views_schema/v1/pqc-portfolio.schema.json` is the contract for Core's pqc-portfolio view:
post-quantum readiness worklists as recorded now (no `as_of`), one scope per named product or
a single scope with a null `product_id`, and a product index (worst first) when no product is
named. A scope lists its assessed commits worst first with their readiness records, the crypto
decision sites with their facts, the crypto packages in its manifest SBOMs, and the commits
without an SBOM. Readiness records and facts are Core's projections of the `pqc-readiness` and
`pqc-facts` documents with every optional field present (null when absent), so they are
defined here rather than referenced. Scores are 0–100; every PQC vocabulary is tied to its
registry by test. Every serialized field is required; lists are never null. Named products
mean every scope is a product's and the index is empty. Core owns the readiness projection,
ranking and rendering; URLs, actions, primitives and file paths are raw untrusted data.

`views_schema/v1/threat-register.schema.json` is the contract for Core's threat-register view:
the scope's threats from each repository's latest completed threat model as of `as_of`,
ranked by band then status, with class-closing xs/s quick wins over unmitigated critical and
high threats, tenant boundaries weakest first and the open doc variances. Threats,
mitigations and boundaries are Core's projections of the threat-model documents. Fields Core
types (status, actor, bands, legacy likelihood and impact, isolation dimensions, interface
complexity, variance kind) are tied to their registries by test; fields Core serves as the
model states them (mitigation size and class closure, boundary kind, exposure and dimension
results, cited technique ids) stay raw. Every serialized field is required; lists are never
null. Core owns the ranking, the rating crosswalk and rendering; titles, URLs, claims and
evidence anchors are raw untrusted data.

## Run manifest

`artifacts_schema/v1/run-manifest.schema.json` is the per-order detail that
`run_order.artifact_id` points at: config digests in force (the pack file's digest is the
pack version), the budget verdict at admission, the approval, progress and degraded keys.
Each change is a new artifact; the manifest doesn't name its order, so orders in the same
state share one artifact.

## Artifact-only sessions

`artifacts_schema/v1/session-task.schema.json` declares a runner's staged input files,
resolved models and one schema-named output. All paths are relative to the task directory;
`run_id` is the order UUID, or null for a manual session. An ordered task must
include the positive `lease_generation` issued to the claim that staged it, so the
task digest binds its output to that claim. Do not fill in a missing generation
from the current order: restage older ordered tasks under a new claim. Manual
tasks omit `lease_generation` or set it to null. The executor's identity,
measured usage and optional error use `artifacts_schema/v1/session-result.schema.json`.
New run-manifest session entries record the staging generation. Historical
entries without it remain readable but do not prove ownership of a claim.

The run manifest's optional `sessions` list records runner-computed task and input digests,
input sizes, and the declared output's digest and recorded artifact UUID. Missing output has
a null digest; unrecorded output has a null artifact UUID. A recorded output always has a
digest. Orders without sessions retain their existing manifest shape. The operational
`session-output-invalid` reason identifies missing output or failed schema/recording lint.
The recording boundary checks unique input paths in linear time; object-level array
uniqueness is deliberately not a schema check for potentially large staged source trees.

## Validation plan

`artifacts_schema/v1/validation-plan.schema.json` is a strict structural contract for the
`validate-findings` plan emitted by `plan.py`: target, scope-binding mode, ordered steps and
chains. Its allowed keys come from `Step.to_dict()`, `Chain.to_dict()` and `write_plan()`;
techniques, adapters, classifications and scope modes reuse the validation report's vocabularies.
Unknown fields and invalid types fail, including agent-supplied approval or scope grants.

This schema **does not authorize execution**. A caller must bind the approved artifact digest
to a verified principal and current scope, classify each command against its actual operands,
and re-check the target immediately before dispatch. Browser plans use a different envelope and
object-valued payloads; they are not accepted by this initial contract. Duplicate step IDs,
precondition references and chain links also need service checks: JSON Schema validates each
item, not relationships among items. An edited or recon-extended plan is a new artifact and
needs a new authorization decision.

## Complete impact preparation snapshots

`impact-analysis` metadata may name a `preparation_scope`: a content digest and
the complete ecosystem/module/installed-version member set prepared for one
advisory and commit. Every package packet carries that same scope. Core validates
membership and consistent member sets, then promotes a replacement only after all
members have recorded evidence. A partial newer run cannot clear a prior affected
snapshot; a complete corrected snapshot can replace obsolete package versions.
Historical queries use the latest complete snapshot at their cutoff. The field
remains optional so historical single-packet reports retain their defined meaning.

## Below-range packets and verdicts

`artifacts_schema/v1/below-range-packets.schema.json` is one commit's below-range evidence:
installed versions an advisory's stated ranges leave out, each as a packet (the advisory, the
chosen fix and why, the installed source's registry URL and sha256, per-hunk presence) or a
coverage gap with its reason. An `impact` assessment of the commit holds it (not `tool_scan`,
whose latest document readers take to be `code-facts`). Source trees are
not stored: review refetches each by URL and checks the digest.

`artifacts_schema/v1/below-range-verdicts.schema.json` is the review of one packets document,
held by a second `impact` assessment of the same commit: two blind reviews per packet, a judge on a
split or an `undetermined` review, the final verdict, and the coverage gaps carried unchanged.
Only `applicable` becomes a finding. Row consistency (every packet reviewed once, the judge
exactly when needed, the verdict the agreed one or the judge's) is checked by the recording
service, not the schema.

## Fuzz report

`artifacts_schema/v1/fuzz-report.schema.json` is the document a `fuzz` assessment holds
(run-bound: the assessment owns repository, commit, producer and time). It records the
target's harnesses (engine, duration, execs, outcome), every crasher that is a candidate
finding (signature, reproducer sha256, sanitizer, CWEs, proposed severity, optionally the
existing finding it confirms), measured coverage (null when not measured) and the surfaces
left unfuzzed with a reason. Crashers enter the finding lane through intake; static or
grep-sweep confirmations are not fuzz crashers and a clean run records none. Run counts
derive from the harness outcomes. Harness-name references are checked by the recording
service, not the schema.

Optional batch and tested-pattern associations preserve per-target measurements;
unknown outcomes stay null. Per-crasher analysis carries supplied narratives,
fixes, priorities and negative-control references without changing intake validity.
`fuzz-campaign.schema.json` is a separate supplied scope reference: it preserves
legacy aggregate counts and analyst Markdown verbatim, not fabricated run evidence
or target-level associations. The content gate enforces vulnerable counts no
greater than tested counts.

`repo-liveness.schema.json` is the forge observation owner's latest reference
snapshot keyed by registered repository UUID. It records availability, observation
time and the start of an unchanged status without inventing a commit for a missing
repository. Unqueried has no entry; unknown is not evidence of deletion. No new
database table is introduced.

## Challenged vector

`triage.schema.json#/$defs/challenged_vector` is how triage, live validation and fuzzing
challenge a finding's CVSS vector, up or down: the whole proposed vector plus, for each
metric it changes, a rationale and its evidence (`metric_evidence`). Triage findings,
validation's `validated_findings[]` and fuzz `crashers[]` (only those naming the
`finding_id` they confirm) carry it. For an advisory-backed finding the proposal is an
Environmental vector over the selected authority's Base vector, which stands; for a finding
with no advisory it is a corrected Base vector. An audit never writes one.

It carries no score or band. traust-core scores the vector with its calculator and admits
it only on evidence bound to the same finding, commit and dependency version. Each producer
cites only its own kinds, and its challenged-vector definition enforces that:

- triage (`triage_challenged_vector`): a `citation` the verdict-citations lint verifies, or an
  `impact_row` (`impact_artifact`, `module`, `installed_version`). Its `impact_artifact` is the
  recorded impact-analysis artifact's id, which traust-core binds the row by: a lowercase,
  hyphenated UUID v4, never a path or other reference;
- validation (`validation_challenged_vector`): a `validation_step` of the same run;
- fuzzing (`fuzz_challenged_vector`): the crasher's `fuzz_reproducer` (`crasher` id and its
  reproducer `sha256`).

A source `citation` is triage-only: validation and fuzzing record against no checkout to
verify one in. That every changed metric is listed is an intake check in traust-core, not a
schema rule. KEV, EPSS, vote and precondition counts and threat-model matches are never evidence.
Triage's `severity` and validation's `severity_validation` scores stay readable as
narrative and never change a severity. A validation `proposal` is still queued for a person,
who countersigns an evidenced challenge rather than typing its severity. A fuzz crasher's
`severity_proposal` is required, except beside a `challenged_vector`: there it may be absent, so
the crash need state no severity beside the vector traust-core scores.

traust-core records an admitted vector on `decision.challenged_cvss_vector`, and what a
re-application on a new published Base vector no longer carries in `decision_divergence`
(`divergence-reason`). **Score contract:** when a decision carries `challenged_cvss_vector`,
the score and band traust-core's calculator computes from that vector are what a consumer
trusts. traust-core refuses a decision carrying both a `severity` and a
`challenged_cvss_vector` on every path that writes one: an assessment's proposal, a person's
countersign through the service or REST, a restatement and its own re-application. A lowering
still waits for a person's countersign before the finding counts at it. When no eligible
published Base remains (no authority statement selected and no vector of the report's own, which
traust-core otherwise takes as the Base, as the scanner's selected statement: no source has a score, or every scored statement is a
vendor's that matched nothing), the finding view keeps an environmental challenge recorded with
status `awaiting_base`: it is not applied, nothing is selected, no eligible scored authority
statement (scoped to no product, or a vendor's with a matched product) is kept, no band is
computed, and the finding is unscored at the published
level (a score the report stated with no vector stays visible; a scanner word or a judgement may
still label it).
When a Base returns, traust-core re-applies it and checks its direction again.

## Advisory-backed findings

A report or vuln-findings finding that files a scanner-matched advisory (a CVE, GHSA or
other OSV id matched to a dependency, package or image) sets `advisory_backed: true` and
carries the `finding.dependency` block; a finding the audit found in the code itself omits
the marker. The marker, never the finding's prose, decides: the report, vuln-findings and
adapter-result schemas (and the Python models) refuse an advisory-backed finding without the
block, as traust-core's report checks do at intake.

A filed match whose impact row says `version_not_in_range` or `not_imported` would be a
`not_affected` entry, unless the evidence doesn't settle it: the sources' affected ranges
disagree on the installed version, the advisory's other ecosystems have no coverage rule, or
the row's verdict contradicts the in-range installed version. Its `dependency.gap` is then
`undetermined` (one of traust-core's impact gap states), beside the row's `classification`
and `impact_artifact`; the schema refuses a gap anywhere else, and a `not_affected` entry
never carries one. The producer that files the match writes it.

## PQC vendor claims

`artifacts_schema/v1/pqc-vendor-claims.schema.json` is a declared reference document
(scope-ref, like `sla-policy` or `org-parameters`): curated, dated claims about the
post-quantum roadmap of vendors and dependencies the fleet cannot fix locally. Each claim
names its vendor class, the packages that carry it, a status, at least one source URL,
`last_reviewed` and the reviewer. It is imported whole with no assessment; a review is a
successor version with a higher `version`, and readers take the latest. Fleet counts are
derived by the reader, never stored.

## Storage contract

`artifacts_schema/v1/code-facts.schema.json` defines recorded symbols, measured
language/LoC counters, package module/import/export facts and service-interface
observations for `tool_scan` assessments. The assessment identifies the scanned ref
and producer. Null sections are unmeasured; empty collections are measured empty
results. Locations stay relative to the scanned ref. These artifacts add no
database tables or columns.

`db/v1/traust` is the one-owner data model: readable, authored
SQLite/PostgreSQL SQL — each concept one owner, database-generated UUID v4
identity (`gen_random_uuid()` / SQLite's `uuid()`), real constraints. Namespaces:
`traust` (domain), `traust_ops` (operations), `traust_ledger` (ledger)
— each owns its top-level directory
(`db/v1/traust`, `db/v1/traust_ops`, `db/v1/traust_ledger`) and loader, with Postgres schemas and
cross-schema FKs, and SQLite table prefixes in one database file. See the
[model README](db/v1/traust/README.md).

```python
import sqlite3

from traust_contracts.v1.storage.sql import bootstrap_files, bootstrap_statements

conn = sqlite3.connect("traust.db")
conn.execute("PRAGMA foreign_keys = ON")
for path in bootstrap_files("sqlite"):
    for statement in bootstrap_statements("sqlite", path):
        conn.execute(statement)
```

SQLite is complete with stdlib; the caller-selected database file is its
physical namespace. PostgreSQL >=14 uses the optional `postgres` extra
(`psycopg>=3`, requiring libpq or separately installed `psycopg[binary]`).

The model lands part by part (see the [status table](db/v1/traust/README.md));
queries, views and the write protocol (Store) follow once the DDL has landed.
The previous projection model was removed with this revision — databases
created under it are recreated, not migrated.

## Ledger relational contract

`db/v1/traust_ledger` is the `traust_ledger` namespace of the one-owner data model:
append-only proof of decisions. `layers` — one per repository, or one per
branch line — carry the Merkle root, epoch, size and signature; `events` —
one per decision, `UNIQUE (decision_id)` — carry the opaque, signed payload
and the layer sequence. The traust-ledger library computes and signs; the
app stores. Optional: off means no proof, never broken queries.

Contracts owns the authored DDL — tables, constraints, indexes and
append-only enforcement triggers — plus deterministic bootstrap order.
Bootstraps after `db/v1/traust`: layers and events reference `repository`,
`repository_ref` and `decision` there. SQLite: `ledger_` table prefixes in
the same database file. `CONTRACT_VERSION = "v1"`, `REVISION = 1`;
databases created under the earlier ledger are recreated, not migrated.

## Enum registry

`enums/v1/` holds one file per controlled vocabulary. Every string `enum` in
`artifacts_schema/v1` and `config/v1` must match a registry file by its exact set of
values; `tests/test_enum_registry.py` enforces this. `ci/enum_registry.py
--write` derives each file's `used_in_schemas`, and `--check` verifies the
rest.

Operational DDL vocabularies are registered in `run-order-state`, `run-order-reason`,
`work-lane` and `rescan-event-source`. Their existing registry representation uses an
empty `source_schema`, `schema_enforced: false` and `used_in_schemas: []`: the values
classify live `traust_ops.run_order` columns, not a JSON Schema site. Core loads these
files and checks new writes; historical rows are not rewritten. Asset names remain
pack vocabulary rather than work lanes. Reason codes are stored on orders; diagnostic
detail belongs in structured logs.

`degraded-key` binds the run manifest's key node without closing historical JSON
over an incomplete set of subjects. It declares common comparison/database causes
and ledger counters; registered feed and view identifiers retain their own names
and counts. Core enforces new completion keys against those owners before manifest
publication. The schema keeps its existing lowercase key shape and positive-integer
counts so imported manifests remain readable; no serialized namespace or version
field is introduced.

A registry file has `name`, `source_schema`, `description`, `values` and
`used_in_schemas`, plus these optional fields:

| Field | Meaning |
|---|---|
| `definitions` | What each value means; one entry per value |
| `standard` | The standard followed: `name`, `relationship` (`exact` or `adapted`, where adapted needs a `note`) and an optional `url`. Or `{"none": "<why>"}` |
| `deprecated` | For each deprecated value, `replaced_by`: the registry values (`{enum, value}`) that replace it. Several entries split a value across vocabularies; an empty list is a one-way drop, where readers keep the original string. A replacement is never itself deprecated. `"retired": true` marks a value that a major release removed from `values`. |

Vocabulary changes are made in place: new values are added (a minor
release). An old value then goes through two stages:

1. **Deprecated.** It stays in `values`, so the schema still accepts it.
   Readers normalise it to its replacement, and writers stop emitting it.
2. **Retired**, in a major release. It is removed from `values`, so the
   schema rejects new writes. Its `deprecated` entry stays, with
   `"retired": true`, because ledger events keep their original strings for
   good and readers must always be able to normalise them. Rules that depend on other fields, and moves
between fields, are not registry data; they belong in the code or schema
change that needs them.

### Historical classifier mappings

`mappings/v1/classifiers.json` records field-specific historical projections for
classifier plan 04. It ships as package data; `enums/v1` still owns the vocabulary.
The table does not change schemas, activate writers, migrate a database or rewrite
historical reports. Core's registry normalizer remains unchanged.

The offline audit consumes typed observations rather than guessing JSON types from
the old tally's string keys:

```json
{"fields":{"security-audit|finding.severity":{"total":2,"raw_values":[{"raw":"HIGH","count":1},{"raw":"urgent","count":1}]}}}
```

```bash
python ci/classifier_mappings.py --inventory typed-inventory.json --out coverage.json
python ci/classifier_mappings.py --inventory typed-inventory.json --out coverage.json --check
```

Exit 0 means the audit ran successfully; `--check` instead exits 1 when observations
remain explicitly unmapped. Malformed input, incomplete declared totals or invalid
mapping targets exit 2. Output includes every typed observation, its disposition,
counts and source/mapping/registry hashes. Inventory examples and coverage can
contain private portfolio data: keep them with their source, not in this repository.

Aliases are exact and field-specific. Approved severity/size/priority spellings
project to existing values; durations, deadlines and ordinal priorities are not
guessed. Legacy effort with no approved size projects to null; only explicit
external-blocking evidence sets `blocked_external`, independently of size.
`not_verified` supplies no validity answer; `corrected` remains an operation, not
a verdict. A target is not a complete Decision or Assessment import payload.
Target-free `unmapped` aliases can block unconditional registry fallthrough:
historical review status `rejected` needs the individual `resolution_note` to
distinguish an actual rejection from `bulk-closed` → `closed_unreviewed`.
The scalar inventory and aggregate note cross-tab cannot supply that context.
Inventory `nullable` permits observed null/absence, not schema or write acceptance;
the string `"null"` remains distinct. Existing OWASP ratings are preserved.

## Validate an artifact

```bash
python validate.py --schema report myreport.json
python validate.py --list
```

Report `validation_status` remains optional and non-null. Newly authored unjudged
findings omit it; Core's new-report admission checks any explicit value against
the canonical members of the installed validity registry. The base schema keeps
historical members readable and does not rewrite stored artifacts. Revision
context is not a validity answer, and finding kind does not establish proof.

Triage findings may carry the same optional, non-null `kind` as report findings:
`vulnerability` or `weakness`. Omission keeps the kind unknown; it never defaults
to vulnerability. A verified defense-in-depth gap is `verdict: true_positive`
with `kind: weakness`, not `verdict: confirmed`. Kind alone does not establish
confirmation. Historical `verdict: hardening` remains readable without rewriting
stored reports; the triage `#/$defs/canonical_write` profile rejects it for new writes.
That profile also retains the existing claimed-severity vocabulary/null constraint.
For true-positive weaknesses it requires exclusion rule `13` (integer or string)
and rejects non-null severity; omitted severity remains valid. Conversely, a true
positive carrying rule `13` must explicitly declare `kind: weakness`. These
cross-field constraints apply only to canonical writes, not historical reads.

Triage verdicts map to validity: `true_positive` → `confirmed`, `false_positive` →
`false_positive` (the reported claim is wrong) and `not_affected` → `not_affected` (the
issue is real but does not apply to this repository, version or deployment, e.g. a
vendor not-affected statement for this release or a cited path that never reaches the
vulnerable code). Both refutations need the same bound evidence; the canonical-write
profile requires a `not_affected` verdict to state it in `rationale` and to carry no
severity or exclusion rule. `summary.not_affected` and the `not_affected` vote counter
are optional, so triage documents written before the verdict existed stay valid, and the
findings-rollup tally counts `not_affected` separately from `false_positive`.

Summary keys and verifier vote counters are unchanged. `summary.hardening` counts
historical hardening verdicts or true positives with kind weakness;
`summary.true_positives` counts the remaining true positives. The buckets are
disjoint, and `summary.by_severity` includes only actionable non-weakness true
positives. Confirmed weaknesses have null severity and exclusion rule 13.
Legacy `hardening` verifier vote labels/counters remain valid; they are not a new
final triage verdict.

### Canonical-write review candidate

Default schemas preserve historical effort values, free-text roadmap fields
and open extra-property values. The optional `blocked_external` fact is
independent of effort size. Canonical sizes and priority labels are defined in
[`effort`](enums/v1/effort.json) and
[`roadmap_priority`](enums/v1/roadmap-priority.json); no duration thresholds,
urgency policy or automatic legacy-size mappings are defined.

Explicitly select the stricter contract without adding serialized fields:

```bash
python validate.py --schema 'report#/$defs/canonical_write' myreport.json
```

The same `#/$defs/canonical_write` selector exists for `adapter-result`,
`validation`, `pqc-blockers`, `pqc-readiness`, `threat-model`, `triage` and
`refuted-register`.
The decision tree follows its existing definitions convention:
`pqc-decision-tree#/definitions/canonical_write`.
These fragments preserve existing requiredness and permit only actual boolean
blocking flags, not strings or null. On formerly open objects the default reader
properties remain unconstrained so historical extra values stay readable.
Mitigation and decision-tree rule effort remains required even when blocked;
unknown-size omission is not an approved policy.

This is an unreleased, known-size review candidate, not a producer switch.
Default validator selection is unchanged. Reader normalization, event-identity
gates and affected-contract review still precede writer activation/publication.
Existing report, baseline and event bytes are never rewritten.

## Test

```bash
make setup    # uv sync + enable .githooks
make test     # SQLite + schema tests; PG tests included when db-up
```

PostgreSQL e2e:

```bash
make db-up    # start local Postgres container
make test     # includes PG storage + ledger schema tests
make db-down
```

`make schema-diff` reports artifact, configuration and derived-view schema changes vs
`origin/development` that traust-core may need to absorb.
PostgreSQL tests run automatically when `psycopg` and the database are available;
otherwise they skip.

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
