"""The upgrade channel: ordered, hash-stamped, additive, data-preserving.

Rules a bad change could break: scripts run in filename order, whole, once;
a changed or removed script is refused rather than re-run; a dry run plans
without touching the database; and an applied upgrade never loses a row.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sqlite3
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import bootstrap_namespaces_sqlite, skip_postgres

from traust_contracts.v1 import migrations
from traust_contracts.v1.ledger import sql as ledger_sql
from traust_contracts.v1.ops import sql as ops_sql
from traust_contracts.v1.storage import sql as storage_sql

MODULES = (storage_sql, ops_sql, ledger_sql)
SHIPPED = [
    "0001_repository_disposition",
    "0002_finding_state_columns",
    "0003_run_order_input",
    "0004_run_order_lease_generation",
    "0005_component_target_purl",
    "0006_finding_current_validity",
    "0007_decision_challenged_cvss_vector",
    "0008_finding_current_cvss_score",
    "0009_artifact_role",
]
# the next script after the shipped channel
FUTURE = f"{len(SHIPPED) + 1:04d}_add_note"
NOTE = "-- a future additive upgrade\nALTER TABLE {table} ADD COLUMN note TEXT;\n"


def _sqlite() -> sqlite3.Connection:
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    return conn


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_channel(root: Path, name: str, body: str) -> Path:
    """One script in both dialects of a channel rooted at ``root``."""
    for dialect, table in (("sqlite", "repository"), ("postgres", "traust.repository")):
        upgrades = root / dialect / "upgrades"
        upgrades.mkdir(parents=True, exist_ok=True)
        (upgrades / name).write_text(body.format(table=table), encoding="utf-8")
    return root


@pytest.fixture
def channel(tmp_path: Path) -> Path:
    """A channel carrying one future additive upgrade, dialect-paired."""
    return _write_channel(tmp_path, "0001_add_note.sql", NOTE)


def test_a_fresh_bootstrap_applies_the_shipped_channel_whole() -> None:
    conn = _sqlite()
    applied = migrations.run_upgrades(conn, "sqlite")
    assert [u.name for u in applied] == SHIPPED
    assert migrations.run_upgrades(conn, "sqlite") == []
    stamps = conn.execute("SELECT name, sha256 FROM db_upgrade ORDER BY name").fetchall()
    assert stamps == [(path.stem, _sha256(path)) for path in migrations.upgrade_files("sqlite")]
    columns = [row[1] for row in conn.execute("PRAGMA table_info(repository)").fetchall()]
    assert {"disposition", "gone_streak"} <= set(columns)


def test_an_order_carries_its_inputs_as_one_document() -> None:
    """run_order gains one generic column for its asset's input document, indexed with the
    order's age so an asset's latest order for the same inputs is one lookup."""
    conn = _sqlite()
    migrations.run_upgrades(conn, "sqlite")
    columns = [row[1] for row in conn.execute("PRAGMA table_info(ops_run_order)").fetchall()]
    assert "input_artifact_id" in columns
    indexes = [row[1] for row in conn.execute("PRAGMA index_list(ops_run_order)").fetchall()]
    assert "idx_ops_run_order_input" in indexes


def test_the_shipped_state_script_adds_the_projection_columns() -> None:
    conn = _sqlite()
    migrations.run_upgrades(conn, "sqlite")

    # the decision row carries the folded state, set at insert, never updated
    columns = [row[1] for row in conn.execute("PRAGMA table_info(decision)").fetchall()]
    assert {
        "folded_state",
        "folded_severity",
        "folded_decided",
        "folded_proven",
        "folded_unverified",
        "folded_policy_version",
    } <= set(columns)

    conn.execute("INSERT INTO repository (url, public) VALUES (?, 1)", ("https://example.com/r1",))
    repo = conn.execute("SELECT id FROM repository").fetchall()[0][0]
    conn.execute(
        "INSERT INTO finding (repository_id, fingerprint_algo, fingerprint, title)"
        " VALUES (?, 'sha256', 'a1', 't')",
        (repo,),
    )
    finding = conn.execute(
        "SELECT id, current_state, current_severity, current_decided, category FROM finding"
    ).fetchall()
    assert finding[0][1:] == ("open", None, 0, None)  # identified: open, undecided, unrated
    with pytest.raises(sqlite3.IntegrityError):  # the stamped vocabulary is checked
        conn.execute("UPDATE finding SET current_state = 'bogus'")

    # the state vocabulary is checked; the columns are optional (NULL until stamped)
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO decision (finding_id, statement_key, occurred_at, actor, folded_state)"
            " VALUES (?, 'k', '2026-01-01T00:00:00Z', 'human:a', 'closed')",
            (finding[0][0],),
        )
    conn.execute(
        "INSERT INTO decision (finding_id, statement_key, occurred_at, actor, folded_state,"
        " folded_decided, folded_proven, folded_unverified, folded_policy_version)"
        " VALUES (?, 'k', '2026-01-01T00:00:00Z', 'human:a', 'open', 1, 0, 1, 'v1')",
        (finding[0][0],),
    )

    # the latest-decision-per-finding index the one-query read rides
    indexes = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'decision'"
    ).fetchall()
    assert "idx_decision_finding_occurred" in {row[0] for row in indexes}
    ops_indexes = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'ops_run_order'"
    ).fetchall()
    assert "idx_ops_run_order_asset_state" in {row[0] for row in ops_indexes}


VALIDITY = json.loads((Path(__file__).parents[1] / "enums/v1/validity.json").read_text())


def test_an_existing_finding_keeps_its_row_and_has_no_current_validity_until_stamped(
    tmp_path: Path,
) -> None:
    """0006 on a store that already holds findings: the rows survive unchanged, the new
    column is NULL (no answer) until core's data channel stamps it, and only the validity
    registry's values are accepted."""
    conn = _sqlite()
    shipped = {path.stem: path for path in migrations.upgrade_files("sqlite")}
    script = shipped["0006_finding_current_validity"]
    upgrades = tmp_path / "sqlite" / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < script.stem:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, "sqlite", root=tmp_path)
    conn.execute("INSERT INTO repository (url, public) VALUES (?, 1)", ("https://example.com/r1",))
    repo = conn.execute("SELECT id FROM repository").fetchone()[0]
    conn.execute(
        "INSERT INTO finding (repository_id, fingerprint_algo, fingerprint, title, current_state)"
        " VALUES (?, 'sha256', 'a1', 't', 'false_positive')",
        (repo,),
    )
    before = conn.execute("SELECT * FROM finding").fetchall()

    (upgrades / script.name).write_bytes(script.read_bytes())
    applied = migrations.run_upgrades(conn, "sqlite", root=tmp_path)

    assert [u.name for u in applied] == ["0006_finding_current_validity"]
    after = conn.execute("SELECT * FROM finding").fetchall()
    assert [row[:-1] for row in after] == before
    assert [row[-1] for row in after] == [None]
    updated = conn.execute("SELECT updated_at FROM finding").fetchone()
    for value in VALIDITY["values"]:  # the registry's vocabulary, historical values included
        conn.execute("UPDATE finding SET current_validity = ?", (value,))
    assert conn.execute("SELECT updated_at FROM finding").fetchone() == updated  # a stamp
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE finding SET current_validity = 'refuted'")


def test_an_existing_artifact_keeps_its_row_and_admits_only_the_role_stamp(tmp_path: Path) -> None:
    """0009 on a store that already holds artifacts: the rows survive unchanged with
    no role (NULL - no answer) until core's data channel stamps them, the role column is
    checked against the kind-scoped baseline/cumulative vocabulary, the append-only guard
    admits a role-only update and nothing else, a delete stays refused, and the hidden
    rowid cannot be traded away by UPDATE OR REPLACE."""
    conn = _sqlite()
    shipped = {path.stem: path for path in migrations.upgrade_files("sqlite")}
    script = shipped["0009_artifact_role"]
    upgrades = tmp_path / "sqlite" / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < script.stem:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, "sqlite", root=tmp_path)
    conn.execute(
        "INSERT INTO artifact (digest, kind, uri) VALUES ('"
        + "a" * 64
        + "', 'report', 'file:///a')"
    )
    conn.execute(
        "INSERT INTO artifact (digest, kind, uri) VALUES ('"
        + "b" * 64
        + "', 'triage', 'file:///b')"
    )
    before = conn.execute("SELECT * FROM artifact ORDER BY digest").fetchall()

    (upgrades / script.name).write_bytes(script.read_bytes())
    applied = migrations.run_upgrades(conn, "sqlite", root=tmp_path)

    assert [u.name for u in applied] == ["0009_artifact_role"]
    after = conn.execute("SELECT * FROM artifact ORDER BY digest").fetchall()
    assert [row[:-1] for row in after] == before
    assert [row[-1] for row in after] == [None, None]
    columns = [row[1] for row in conn.execute("PRAGMA table_info(artifact)")]
    assert "role" in columns
    report_id = conn.execute("SELECT id FROM artifact WHERE kind = 'report'").fetchone()[0]
    triage_id = conn.execute("SELECT id FROM artifact WHERE kind = 'triage'").fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError):  # the vocabulary is kind-scoped
        conn.execute("UPDATE artifact SET role = 'baseline' WHERE id = ?", (triage_id,))
    with pytest.raises(sqlite3.IntegrityError):  # a non-report cannot arrive carrying a role
        conn.execute(
            "INSERT INTO artifact (digest, kind, uri, role)"
            " VALUES (?, 'triage', 'file:///c', 'baseline')",
            ("c" * 64,),
        )
    conn.execute("UPDATE artifact SET role = 'baseline' WHERE id = ?", (report_id,))
    assert conn.execute("SELECT role FROM artifact WHERE id = ?", (report_id,)).fetchall() == [
        ("baseline",)
    ]
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("UPDATE artifact SET role = 'standard' WHERE id = ?", (report_id,))
    conn.execute("UPDATE artifact SET role = 'cumulative' WHERE id = ?", (report_id,))
    assert conn.execute("SELECT role FROM artifact WHERE id = ?", (report_id,)).fetchall() == [
        ("cumulative",)
    ]
    with pytest.raises(sqlite3.IntegrityError):  # the guard still refuses any other column
        conn.execute("UPDATE artifact SET uri = 'file:///elsewhere' WHERE id = ?", (report_id,))
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute("DELETE FROM artifact")
    conn.execute("UPDATE artifact SET role = NULL WHERE id = ?", (report_id,))  # revisable
    # rowid is compared: the update guard itself must refuse the move, so match its message -
    # neither a uniqueness error nor the delete guard (which an OR REPLACE delete fires only
    # with recursive triggers on) may stand in for it. Pinned for both settings.
    guard = "append-only outside the role stamp"
    victim = conn.execute("SELECT rowid FROM artifact WHERE id = ?", (triage_id,)).fetchone()[0]
    free = conn.execute("SELECT max(rowid) + 1 FROM artifact").fetchone()[0]
    for recursive in ("OFF", "ON"):
        conn.execute(f"PRAGMA recursive_triggers = {recursive}")
        with pytest.raises(sqlite3.IntegrityError, match=guard):  # free rowid: nothing unique
            conn.execute("UPDATE artifact SET rowid = ? WHERE id = ?", (free, report_id))
        with pytest.raises(sqlite3.IntegrityError, match=guard):  # occupied: no OR REPLACE trade
            conn.execute(
                "UPDATE OR REPLACE artifact SET rowid = ? WHERE id = ?", (victim, report_id)
            )
        assert conn.execute("SELECT id FROM artifact WHERE rowid = ?", (victim,)).fetchall() == [
            (triage_id,)
        ]


DIVERGENCE = json.loads((Path(__file__).parents[1] / "enums/v1/divergence-reason.json").read_text())


def test_an_existing_decision_keeps_its_row_and_has_no_challenged_vector(tmp_path: Path) -> None:
    """0007 on a store that already holds decisions: the rows survive unchanged with no
    challenged vector, the column keeps only a CVSS version prefix (never a score) and is
    append-only, and a re-application's divergence rows carry only the metric and the reason
    (its prior value is read from the admitting decision's vector)."""
    conn = _sqlite()
    shipped = {path.stem: path for path in migrations.upgrade_files("sqlite")}
    script = shipped["0007_decision_challenged_cvss_vector"]
    upgrades = tmp_path / "sqlite" / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < script.stem:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, "sqlite", root=tmp_path)
    conn.execute("INSERT INTO repository (url, public) VALUES (?, 1)", ("https://example.com/r1",))
    repo = conn.execute("SELECT id FROM repository").fetchone()[0]
    conn.execute(
        "INSERT INTO finding (repository_id, fingerprint_algo, fingerprint, title)"
        " VALUES (?, 'sha256', 'a1', 't')",
        (repo,),
    )
    finding = conn.execute("SELECT id FROM finding").fetchone()[0]
    insert = (
        "INSERT INTO decision (finding_id, statement_key, actor, validity, occurred_at{})"
        " VALUES (?, ?, 'machine:test', 'confirmed', '2026-12-02T00:00:00Z'{})"
    )
    conn.execute(insert.format("", ""), (finding, "k0"))
    before = conn.execute("SELECT * FROM decision").fetchall()

    (upgrades / script.name).write_bytes(script.read_bytes())
    applied = migrations.run_upgrades(conn, "sqlite", root=tmp_path)

    assert [u.name for u in applied] == ["0007_decision_challenged_cvss_vector"]
    after = conn.execute("SELECT * FROM decision").fetchall()
    assert [row[:-1] for row in after] == before
    assert [row[-1] for row in after] == [None]
    columns = [row[1] for row in conn.execute("PRAGMA table_info(decision)")]
    assert "challenged_cvss_vector" in columns and "cvss_vector" not in columns
    with_vector = insert.format(", challenged_cvss_vector", ", ?")
    for key, vector in enumerate(
        ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N")
    ):
        conn.execute(with_vector, (finding, f"k{key + 1}", vector))
    for bad in ("7.5", "AV:N/AC:L", "CVSS:3.1", "CVSS:4.1/AV:N", "CVSS:3.2/AV:N", ""):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(with_vector, (finding, f"bad-{bad}", bad))
    reapplied = conn.execute("SELECT id FROM decision WHERE statement_key = 'k1'").fetchone()[0]
    for metric, reason in zip(("MAV", "MPR", "CR"), DIVERGENCE["values"], strict=True):
        conn.execute(
            "INSERT INTO decision_divergence (decision_id, metric, reason) VALUES (?, ?, ?)",
            (reapplied, metric, reason),
        )
    divergence = [row[1] for row in conn.execute("PRAGMA table_info(decision_divergence)")]
    assert divergence == ["id", "decision_id", "metric", "reason", "created_at"]  # no copy
    for verb in ("INSERT", "INSERT OR REPLACE"):  # one row per metric, never replaced
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                f"{verb} INTO decision_divergence (decision_id, metric, reason)"
                " VALUES (?, 'MAV', 'version_mismatch')",
                (reapplied,),
            )
    assert conn.execute(
        "SELECT reason FROM decision_divergence WHERE metric = 'MAV'"
    ).fetchall() == [("commit_mismatch",)]
    kept = conn.execute("SELECT id FROM decision_divergence WHERE metric = 'MAV'").fetchone()[0]
    with pytest.raises(sqlite3.IntegrityError):  # nor replaced by its id under another metric
        conn.execute(
            "INSERT OR REPLACE INTO decision_divergence (id, decision_id, metric, reason)"
            " VALUES (?, ?, 'MZZ', 'metric_absent')",
            (kept, reapplied),
        )
    assert conn.execute(
        "SELECT metric, reason FROM decision_divergence WHERE id = ?", (kept,)
    ).fetchall() == [("MAV", "commit_mismatch")]
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):  # the vector is judged
        conn.execute(
            "UPDATE decision SET challenged_cvss_vector = 'CVSS:3.1/AV:L'"
            " WHERE statement_key = 'k1'"
        )
    for statement in (
        "UPDATE decision_divergence SET reason = 'metric_absent'",
        "DELETE FROM decision_divergence",
    ):
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(statement)


@pytest.fixture(params=["sqlite", "postgres"])
def store(request: pytest.FixtureRequest) -> Iterator[tuple[Any, str, type[Exception]]]:
    if request.param == "sqlite":
        conn: Any = _sqlite()
        try:
            yield conn, request.param, sqlite3.IntegrityError
        finally:
            conn.close()
    else:
        yield from _postgres_store(request.getfixturevalue("postgres_dsn"))


def _postgres_store(postgres_dsn: str) -> Iterator[tuple[Any, str, type[Exception]]]:
    import psycopg

    conn = _postgres(postgres_dsn)
    try:
        for module in MODULES:
            for path in module.bootstrap_files("postgres"):
                for statement in module.bootstrap_statements("postgres", path):
                    conn.execute(statement)
        yield conn, "postgres", psycopg.IntegrityError
    finally:
        conn.close()
        _drop_postgres(postgres_dsn)


def test_an_existing_finding_keeps_its_row_and_is_unscored_until_stamped(
    store: tuple[Any, str, type[Exception]], tmp_path: Path
) -> None:
    conn, dialect, error = store
    shipped = {path.stem: path for path in migrations.upgrade_files(dialect)}
    script = shipped["0008_finding_current_cvss_score"]
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < script.stem:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)
    if dialect == "sqlite":
        finding, repository, mark, true = "finding", "repository", "?", 1
    else:
        finding, repository, mark, true = "traust.finding", "traust.repository", "%s", True
    conn.execute(
        f"INSERT INTO {repository} (url, public) VALUES ({mark}, {true})",
        ("https://example.com/r1",),
    )
    repo = conn.execute(f"SELECT id FROM {repository}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {finding} (repository_id, fingerprint_algo, fingerprint, title,"
        f" current_state) VALUES ({mark}, 'sha256', 'a1', 't', 'false_positive')",
        (repo,),
    )
    before = conn.execute(f"SELECT * FROM {finding}").fetchall()

    (upgrades / script.name).write_bytes(script.read_bytes())
    applied = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert [u.name for u in applied] == ["0008_finding_current_cvss_score"]
    after = conn.execute(f"SELECT * FROM {finding}").fetchall()
    assert [row[:-1] for row in after] == before
    assert [row[-1] for row in after] == [None]
    for score in (0, 5.5, 10):
        conn.execute(f"UPDATE {finding} SET current_cvss_score = {mark}", (score,))
    for bad in (-0.1, 10.1):
        with pytest.raises(error):
            conn.execute(f"UPDATE {finding} SET current_cvss_score = {mark}", (bad,))


def test_a_failed_bootstrap_still_drops_the_test_database(
    postgres_dsn: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import psycopg

    monkeypatch.setattr(storage_sql, "bootstrap_statements", lambda dialect, path: ("not sql",))
    with pytest.raises(psycopg.Error):
        next(_postgres_store(postgres_dsn))
    admin = psycopg.connect(postgres_dsn, autocommit=True)
    try:
        leaked = admin.execute(
            "SELECT 1 FROM pg_database WHERE datname = 'traust_migrations_test'"
        ).fetchone()
    finally:
        admin.close()
    assert leaked is None


def test_stamp_channel_brings_a_pre_channel_store_on_at_the_head() -> None:
    """A store from before the channel - current shape, no stamps - is stamped
    as having run everything shipped: nothing runs, nothing is re-run, and the
    store is on the routine from the head."""
    conn = _sqlite()  # the baseline, as a pre-channel store would have it
    # Model a store whose schema is known to be current but whose stamps are absent.
    migrations.run_upgrades(conn, "sqlite")  # a current store for reference
    conn.execute("DROP TABLE db_upgrade")  # ...minus the channel's bookkeeping

    stamped = migrations.stamp_channel(conn, "sqlite")

    # the stamps are checked against digests computed independently of stamp_channel:
    # everything shipped, whatever the channel holds (nothing applied = all pending)
    shipped = [
        (upgrade.name, upgrade.sha256) for upgrade in migrations.pending_upgrades("sqlite", {})
    ]
    assert [upgrade.name for upgrade in stamped] == SHIPPED
    assert [(upgrade.name, upgrade.sha256) for upgrade in stamped] == shipped
    assert migrations.stamp_channel(conn, "sqlite") == []  # idempotent: known store
    assert migrations.run_upgrades(conn, "sqlite") == []  # nothing pending, nothing runs
    stamps = conn.execute("SELECT name, sha256 FROM db_upgrade ORDER BY name").fetchall()
    assert stamps == shipped


def test_stamp_channel_refuses_drift_like_the_runner() -> None:
    conn = _sqlite()
    migrations.run_upgrades(conn, "sqlite")
    # a stamp whose script changed after it was recorded: fix forward, never re-stamp
    conn.execute(
        "UPDATE db_upgrade SET sha256 = ? WHERE name = '0001_repository_disposition'",
        (("0") * 64,),
    )
    with pytest.raises(migrations.MigrationError, match="changed after"):
        migrations.stamp_channel(conn, "sqlite")


def test_stamp_channel_never_stamps_over_an_enrolled_behind_store(tmp_path: Path) -> None:
    """A store on the channel with pending work is the runner's to advance,
    never the stamping's to presume: stamping it would mark unrun scripts done."""
    root = _write_channel(tmp_path, "0001_add_note.sql", NOTE)
    conn = _sqlite()
    migrations.run_upgrades(conn, "sqlite", root=root)  # on the channel, at its head
    _write_channel(root, "0002_add_note2.sql", NOTE.replace("note", "note2"))  # later ship

    with pytest.raises(migrations.MigrationError, match="on the channel and behind"):
        migrations.stamp_channel(conn, "sqlite", root=root)
    # and the pending script is still pending: nothing was stamped over
    assert [u.name for u in migrations.run_upgrades(conn, "sqlite", root=root, dry_run=True)] == [
        "0002_add_note2"
    ]


def test_a_failed_stamp_leaves_no_stranded_empty_table(tmp_path: Path) -> None:
    """A stamp that fails without a concurrent winner must not strand the
    store behind an empty stamp table - the next open would read it as
    enrolled and run scripts against an already-current shape."""
    root = _write_channel(tmp_path, "0001_add_note.sql", NOTE)
    conn = _sqlite()
    real = conn.execute

    class failing:  # an insert error with no concurrent winner
        def execute(self, sql: str) -> Any:
            if sql.startswith("BEGIN") or sql in ("COMMIT", "ROLLBACK"):
                return None
            if sql.startswith("INSERT INTO db_upgrade"):
                raise sqlite3.OperationalError("disk I/O error")
            return real(sql)

    with pytest.raises(sqlite3.OperationalError):
        migrations.stamp_channel(failing(), "sqlite", root=root)

    # the empty bookkeeping is gone: the store is still pre-channel, and a retry stamps
    assert (
        conn.execute("SELECT count(*) FROM sqlite_master WHERE name = 'db_upgrade'").fetchone()[0]
        == 0
    )
    stamped = migrations.stamp_channel(conn, "sqlite", root=root)
    assert [upgrade.name for upgrade in stamped] == ["0001_add_note"]


def test_a_comment_apostrophe_cannot_conceal_a_transaction_statement(tmp_path: Path) -> None:
    """Comments are stripped before literals, so apostrophes in two -- lines
    cannot pair up and swallow an intervening COMMIT from the scan."""
    sneaky = (
        "-- don't do this by hand\nCOMMIT;\n-- it's committed now\n"
        "ALTER TABLE {table} ADD COLUMN note TEXT;\n"
    )
    root = _write_channel(tmp_path, "0001_sneaky.sql", sneaky)
    conn = _sqlite()

    with pytest.raises(migrations.MigrationError, match="carries its own transaction statement"):
        migrations.run_upgrades(conn, "sqlite", root=root)


def test_a_quoted_literal_is_never_mistaken_for_a_transaction_statement(tmp_path: Path) -> None:
    """A value's text is not a statement: 'text; COMMIT' inside a literal
    passes the scan."""
    literal = (
        "-- a value that looks like a transaction\n"
        "INSERT INTO {table} (url, public) VALUES ('text; COMMIT', 1);\n"
    )
    root = _write_channel(tmp_path, "0001_literal.sql", literal)
    conn = _sqlite()

    assert [u.name for u in migrations.run_upgrades(conn, "sqlite", root=root)] == ["0001_literal"]


def test_an_older_channel_opens_a_newer_stamped_database(tmp_path: Path) -> None:
    """The rollback story: redeploy the older pair, the database stays
    forward. A stamp beyond the shipped channel's head is ahead - tolerated,
    nothing pending, nothing refused - and going forward again needs nothing."""
    v4 = _write_channel(tmp_path / "v4", "0001_add_note.sql", NOTE)
    _write_channel(v4, "0002_add_note2.sql", NOTE.replace("note", "note2"))
    v3 = _write_channel(tmp_path / "v3", "0001_add_note.sql", NOTE)
    conn = _sqlite()
    migrations.run_upgrades(conn, "sqlite", root=v4)  # the v4 deployment stamped both

    assert migrations.run_upgrades(conn, "sqlite", root=v3) == []  # v3 opens: ahead, no-op
    assert (
        migrations.pending_upgrades("sqlite", migrations.applied_upgrades(conn, "sqlite"), root=v3)
        == []
    )
    assert migrations.stamp_channel(conn, "sqlite", root=v3) == []  # known, ahead and current

    assert migrations.run_upgrades(conn, "sqlite", root=v4) == []  # forward again: nothing to do


def test_a_stamp_within_the_span_is_still_drift(tmp_path: Path) -> None:
    """Ahead-tolerance loosens nothing within the channel's span: a stamp for a
    script the channel no longer ships - removed or renamed - still refuses."""
    root = _write_channel(tmp_path, "0001_add_note.sql", NOTE)
    _write_channel(root, "0002_add_note2.sql", NOTE.replace("note", "note2"))
    conn = _sqlite()
    migrations.run_upgrades(conn, "sqlite", root=root)
    (root / "sqlite" / "upgrades" / "0002_add_note2.sql").unlink()
    _write_channel(root, "0002_renamed.sql", NOTE.replace("note", "note2"))  # renamed in place

    with pytest.raises(migrations.MigrationError, match="no longer ships"):
        migrations.pending_upgrades(
            "sqlite", migrations.applied_upgrades(conn, "sqlite"), root=root
        )


def test_an_inline_comment_apostrophe_cannot_conceal_a_commit(tmp_path: Path) -> None:
    """The scanner walks comments, blocks and literals in one pass: an
    apostrophe in an inline -- comment never pairs with a later value's and
    swallows an intervening COMMIT."""
    sneaky = (
        "SELECT 1; -- don't commit by hand\n"
        "COMMIT;\n"
        "INSERT INTO {table} (url, public) VALUES ('later', 1);\n"
    )
    root = _write_channel(tmp_path, "0001_sneaky.sql", sneaky)
    conn = _sqlite()

    with pytest.raises(migrations.MigrationError, match="carries its own transaction statement"):
        migrations.run_upgrades(conn, "sqlite", root=root)


def test_destructive_work_inside_a_literal_is_still_destructive(tmp_path: Path) -> None:
    """Dynamic SQL is destructive work: EXECUTE '… DROP …' is flagged at plan
    time even though the drop lives in a string literal."""
    dynamic = "DO $$ BEGIN EXECUTE 'ALTER TABLE {table} DROP COLUMN public'; END $$;\n"
    root = _write_channel(tmp_path, "0001_dynamic.sql", dynamic)

    with pytest.raises(migrations.MigrationError, match="without a"):
        migrations.pending_upgrades("sqlite", {}, root=root)


def test_a_stamp_that_is_not_an_upgrades_name_refuses(tmp_path: Path) -> None:
    """The stamp table is the channel's bookkeeping: a name that is not an
    upgrade's refuses as such - never a ValueError, never silently ahead."""
    root = _write_channel(tmp_path, "0001_add_note.sql", NOTE)
    sha = _sha256(root / "sqlite" / "upgrades" / "0001_add_note.sql")
    for name in ("future", "0002"):
        with pytest.raises(migrations.MigrationError, match="not an upgrade's name"):
            migrations.pending_upgrades("sqlite", {name: sha}, root=root)


def test_an_ahead_database_with_an_in_span_gap_refuses(tmp_path: Path) -> None:
    """A newer contracts stamps every script it ships, so a database ahead of
    this channel has every in-span script stamped too - a gap means its
    history is inconsistent, and old scripts never run against it."""
    root = _write_channel(tmp_path, "0001_add_note.sql", NOTE)
    _write_channel(root, "0002_add_note2.sql", NOTE.replace("note", "note2"))
    sha = _sha256(root / "sqlite" / "upgrades" / "0001_add_note.sql")

    with pytest.raises(migrations.MigrationError, match="history is inconsistent"):
        migrations.pending_upgrades("sqlite", {"0003_future": sha}, root=root)


def test_stamp_channel_treats_a_won_race_as_a_no_op(tmp_path: Path) -> None:
    """Two openers plan the same stamps; the one whose insert loses to the
    other's commit rolls back, re-reads, and stamps nothing."""
    root = _write_channel(tmp_path, "0001_add_note.sql", NOTE)
    conn = _sqlite()
    real = conn.execute

    class raced:  # simulates the concurrent winner committing mid-transaction
        def execute(self, sql: str) -> Any:
            if sql.startswith("BEGIN") or sql in ("COMMIT", "ROLLBACK"):
                return None  # no transaction of our own: the winner commits in autocommit
            if sql.startswith("INSERT INTO db_upgrade"):
                real(sql)  # the concurrent opener's commit lands first
                raise sqlite3.IntegrityError("UNIQUE constraint failed: db_upgrade.name")
            return real(sql)

    stamped = migrations.stamp_channel(raced(), "sqlite", root=root)

    assert stamped == []  # lost the race: the winner's stamps stand, ours are nothing
    stamps = conn.execute("SELECT name, sha256 FROM db_upgrade").fetchall()
    assert len(stamps) == 1 and stamps[0][0] == "0001_add_note"  # stamped exactly once


def test_names_must_be_slugs_numbered_gaplessly_from_one(tmp_path: Path) -> None:
    with pytest.raises(migrations.MigrationError, match="NNNN_slug"):
        root = _write_channel(tmp_path / "a", "add_note.sql", "SELECT 1;")
        migrations.upgrade_files("sqlite", root=root)
    with pytest.raises(migrations.MigrationError, match="gapless"):
        root = _write_channel(tmp_path / "b", "0002_add_note.sql", "SELECT 1;")
        migrations.upgrade_files("sqlite", root=root)
    with pytest.raises(migrations.MigrationError, match="gapless"):
        root = tmp_path / "c"
        for name in ("0001_a.sql", "0001_b.sql", "0002_c.sql"):
            _write_channel(root, name, "SELECT 1;")
        migrations.upgrade_files("sqlite", root=root)
    root = _write_channel(tmp_path / "d", "0001_a.sql", "SELECT 1;")
    _write_channel(tmp_path / "d", "0002_b.sql", "SELECT 1;")
    assert [p.name for p in migrations.upgrade_files("sqlite", root=root)] == [
        "0001_a.sql",
        "0002_b.sql",
    ]


def test_the_shipped_channel_is_dialect_paired() -> None:
    assert [p.name for p in migrations.upgrade_files("sqlite")] == [
        p.name for p in migrations.upgrade_files("postgres")
    ]


def test_a_script_carries_no_transaction_statements(tmp_path: Path) -> None:
    root = _write_channel(
        tmp_path, "0001_owned.sql", "BEGIN;\nALTER TABLE {table} ADD COLUMN note TEXT;\nCOMMIT;\n"
    )
    with pytest.raises(migrations.MigrationError, match="owns those"):
        migrations.pending_upgrades("sqlite", {}, root=root)
    # mid-file: postgres loads a whole file as one statement
    root = _write_channel(tmp_path / "b", "0001_mid.sql", "SELECT 1;\nCOMMIT;\nSELECT 2;\n")
    with pytest.raises(migrations.MigrationError, match="owns those"):
        migrations.pending_upgrades("postgres", {}, root=root)
    # a trigger's BEGIN is not a transaction statement
    root = _write_channel(
        tmp_path / "c",
        "0001_trigger.sql",
        "CREATE TRIGGER t AFTER UPDATE ON {table} FOR EACH ROW BEGIN\n"
        "  UPDATE {table} SET note = 'x';\nEND;\n",
    )
    assert [u.name for u in migrations.pending_upgrades("sqlite", {}, root=root)] == [
        "0001_trigger"
    ]
    # house style: the trigger's BEGIN on its own line is still mid-statement
    root = _write_channel(
        tmp_path / "d",
        "0001_trigger.sql",
        "CREATE TRIGGER t AFTER UPDATE ON {table}\nFOR EACH ROW\nBEGIN\n"
        "  UPDATE {table} SET note = 'x';\nEND;\n",
    )
    assert [u.name for u in migrations.pending_upgrades("sqlite", {}, root=root)] == [
        "0001_trigger"
    ]


def test_pending_refuses_drift_but_tolerates_ahead(channel: Path) -> None:
    pending = migrations.pending_upgrades("sqlite", {}, root=channel)
    assert [u.name for u in pending] == ["0001_add_note"]
    sha256 = pending[0].sha256
    assert len(sha256) == 64
    assert migrations.pending_upgrades("sqlite", {"0001_add_note": sha256}, root=channel) == []
    with pytest.raises(migrations.MigrationError, match="changed after"):
        migrations.pending_upgrades("sqlite", {"0001_add_note": "0" * 64}, root=channel)
    with pytest.raises(migrations.MigrationError, match="no longer ships"):
        migrations.pending_upgrades("sqlite", {"0001_gone": sha256}, root=channel)
    # a stamp beyond the channel's head is ahead, not drift: the database was
    # stamped by a newer contracts, and this one opens it
    assert (
        migrations.pending_upgrades(
            "sqlite", {"0001_add_note": sha256, "0002_future": sha256}, root=channel
        )
        == []
    )


def test_an_upgrade_adds_its_column_and_preserves_every_row(channel: Path) -> None:
    conn = _sqlite()
    for url in ("https://example.com/r1", "https://example.com/r2"):
        conn.execute("INSERT INTO repository (url, public) VALUES (?, 1)", (url,))
    before = conn.execute("SELECT * FROM repository").fetchall()
    assert len(before) == 2

    applied = migrations.run_upgrades(conn, "sqlite", root=channel)
    assert [u.name for u in applied] == ["0001_add_note"]

    after = conn.execute("SELECT * FROM repository").fetchall()
    assert [row[:-1] for row in after] == before  # every column, every row, unchanged
    assert all(row[-1] is None for row in after)  # the new column invents nothing
    stamps = conn.execute("SELECT name, sha256, applied_at FROM db_upgrade").fetchall()
    assert [(name, sha) for name, sha, _ in stamps] == [
        ("0001_add_note", _sha256(channel / "sqlite" / "upgrades" / "0001_add_note.sql"))
    ]
    assert all(at for _, _, at in stamps)
    assert migrations.run_upgrades(conn, "sqlite", root=channel) == []


def test_the_channel_logs_what_debugging_needs(
    channel: Path, caplog: pytest.LogCaptureFixture
) -> None:
    conn = _sqlite()
    with caplog.at_level(logging.DEBUG, logger="traust_contracts.v1.migrations"):
        migrations.run_upgrades(conn, "sqlite", root=channel)
        migrations.run_upgrades(conn, "sqlite", root=channel)

    text = " ".join(record.message for record in caplog.records)
    assert "db channel applying dialect=sqlite pending=1 names=['0001_add_note']" in text
    applied = [r for r in caplog.records if getattr(r, "outcome", None) == "applied"]
    assert len(applied) == 1
    assert "name=0001_add_note" in applied[0].getMessage()
    assert "sha256=" in applied[0].getMessage()
    assert "duration_ms=" in applied[0].getMessage()
    assert "db channel up to date dialect=sqlite" in text  # quiet at INFO on a no-op open


def test_a_dry_run_plans_without_touching_the_database(channel: Path) -> None:
    conn = _sqlite()
    conn.execute("INSERT INTO repository (url, public) VALUES ('https://example.com/r', 1)")

    planned = migrations.run_upgrades(conn, "sqlite", root=channel, dry_run=True)
    assert [u.name for u in planned] == ["0001_add_note"]

    assert migrations.applied_upgrades(conn, "sqlite") == {}  # no stamp table was created
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("SELECT note FROM repository")  # and no DDL ran


def test_a_shape_that_arrived_by_hand_fails_as_a_channel_error(channel: Path) -> None:
    conn = _sqlite()
    conn.execute("ALTER TABLE repository ADD COLUMN note TEXT")  # applied by hand, no stamp

    with pytest.raises(migrations.MigrationError, match="without a stamp") as raised:
        migrations.run_upgrades(conn, "sqlite", root=channel)

    assert isinstance(raised.value.__cause__, sqlite3.OperationalError)
    assert conn.execute("SELECT count(*) FROM db_upgrade").fetchone()[0] == 0


def test_destructive_sql_without_a_declared_reason_is_refused(tmp_path: Path) -> None:
    root = _write_channel(tmp_path, "0001_drop.sql", "DROP TABLE {table};")
    with pytest.raises(migrations.MigrationError, match="destructive SQL"):
        migrations.pending_upgrades("sqlite", {}, root=root)
    root = _write_channel(
        tmp_path / "b", "0001_dropcol.sql", "ALTER TABLE {table} DROP COLUMN note;"
    )
    with pytest.raises(migrations.MigrationError, match="destructive SQL"):
        migrations.pending_upgrades("sqlite", {}, root=root)
    # a block comment is not a hiding place
    root = _write_channel(
        tmp_path / "c", "0001_hidden.sql", "SELECT 1; /* later */ DROP TABLE {table};"
    )
    with pytest.raises(migrations.MigrationError, match="destructive SQL"):
        migrations.pending_upgrades("sqlite", {}, root=root)


def test_a_guard_clause_is_not_destructive_sql(tmp_path: Path) -> None:
    body = (
        "CREATE TABLE guard (id TEXT, FOREIGN KEY (id) REFERENCES {table} (id) ON DELETE RESTRICT);"
    )
    root = _write_channel(tmp_path, "0001_guard.sql", body)
    assert [u.name for u in migrations.pending_upgrades("sqlite", {}, root=root)] == ["0001_guard"]


def test_a_declared_destructive_upgrade_applies_and_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    root = _write_channel(
        tmp_path,
        "0001_supersede.sql",
        "-- destructive: repository superseded by repository_v2\nDROP TABLE {table};",
    )
    conn = _sqlite()
    with caplog.at_level(logging.WARNING, logger="traust_contracts.v1.migrations"):
        applied = migrations.run_upgrades(conn, "sqlite", root=root)

    assert [u.name for u in applied] == ["0001_supersede"]
    assert applied[0].destructive == "repository superseded by repository_v2"
    warned = [r for r in caplog.records if "DESTRUCTIVE" in r.message]
    assert len(warned) == 1
    assert "reason=repository superseded by repository_v2" in warned[0].getMessage()
    stamps = conn.execute("SELECT name, sha256 FROM db_upgrade").fetchall()
    assert [name for name, _ in stamps] == ["0001_supersede"]


def test_a_raced_apply_loses_to_the_stamp_and_moves_on(
    channel: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conn = _sqlite()
    migrations.run_upgrades(conn, "sqlite", root=channel)  # another process applied it

    real, reads = migrations.applied_upgrades, 0

    def stale_snapshot(c: Any, dialect: str) -> dict[str, str]:
        nonlocal reads
        reads += 1
        return {} if reads == 1 else real(c, dialect)

    monkeypatch.setattr(migrations, "applied_upgrades", stale_snapshot)
    raced = migrations.run_upgrades(conn, "sqlite", root=channel)
    assert raced == []  # nothing ran here: the other open applied and stamped it
    assert conn.execute("SELECT count(*) FROM db_upgrade").fetchone()[0] == 1


def _postgres(postgres_dsn: str) -> Any:
    """An isolated database: these tests rebuild schemas from scratch, and the
    behavior suite already owns traust_test under xdist's loadfile distribution."""
    import psycopg

    admin = psycopg.connect(postgres_dsn, autocommit=True)
    try:
        admin.execute("DROP DATABASE IF EXISTS traust_migrations_test")
        admin.execute("CREATE DATABASE traust_migrations_test")
    finally:
        admin.close()
    return psycopg.connect(postgres_dsn, autocommit=True, dbname="traust_migrations_test")


def _drop_postgres(postgres_dsn: str) -> None:
    import psycopg

    admin = psycopg.connect(postgres_dsn, autocommit=True)
    try:
        admin.execute("DROP DATABASE IF EXISTS traust_migrations_test")
    finally:
        admin.close()


def test_postgres_stamps_applies_and_preserves(postgres_dsn: str, tmp_path: Path) -> None:
    try:
        import psycopg
    except ImportError:
        skip_postgres("psycopg is not installed")
    try:
        conn = _postgres(postgres_dsn)
    except psycopg.OperationalError:
        skip_postgres("local database is unavailable")
        return

    for module in MODULES:
        for path in module.bootstrap_files("postgres"):
            for statement in module.bootstrap_statements("postgres", path):
                conn.execute(statement)

    try:
        applied = migrations.run_upgrades(conn, "postgres")  # fresh: the shipped channel
        assert [u.name for u in applied] == SHIPPED
        stamps = conn.execute("SELECT name, sha256 FROM traust.db_upgrade ORDER BY name").fetchall()
        assert stamps == [
            (path.stem, _sha256(path)) for path in migrations.upgrade_files("postgres")
        ]

        channel = _write_channel(tmp_path, f"{FUTURE}.sql", NOTE)
        for dialect in ("postgres", "sqlite"):  # the fixture channel carries the shipped scripts
            for path in migrations.upgrade_files(dialect):
                target = channel / dialect / "upgrades" / path.name
                target.write_bytes(path.read_bytes())
        for url in ("https://example.com/r1", "https://example.com/r2"):
            conn.execute("INSERT INTO traust.repository (url, public) VALUES (%s, true)", (url,))
        before = conn.execute("SELECT * FROM traust.repository").fetchall()

        applied = migrations.run_upgrades(conn, "postgres", root=channel)
        assert [u.name for u in applied] == [FUTURE]

        after = conn.execute("SELECT * FROM traust.repository").fetchall()
        assert [row[:-1] for row in after] == before
        assert all(row[-1] is None for row in after)
        script = channel / "postgres" / "upgrades" / f"{FUTURE}.sql"
        stamps = conn.execute("SELECT name, sha256 FROM traust.db_upgrade").fetchall()
        assert (FUTURE, _sha256(script)) in stamps
        assert migrations.run_upgrades(conn, "postgres", root=channel) == []
        assert migrations.run_upgrades(conn, "postgres", root=channel) == []
    finally:
        conn.close()
        _drop_postgres(postgres_dsn)


# main first shipped 0009_artifact_role without two guards its fixed bytes carry (the sqlite
# update guard's rowid comparison; the report-only role rule in both dialects). Those bytes are
# kept verbatim as fixtures: the runner accepts exactly their digests, with a declared repair.
SUPERSEDED_0009 = Path(__file__).parent / "fixtures" / "superseded-upgrades"
SUPERSEDED_0009_SHA256 = {
    "sqlite": "8466edbf36776564c49e8256bc962f5da912527fc513321fd477fda5e79b6e55",
    "postgres": "c5feaff34672b350f0e09c5c4d222f8ef5e53fe7704e17809fde0adf941ff99b",
}
ROLE_RULE = "only a report artifact carries a role"


def _on_superseded_0009(conn: Any, dialect: str, root: Path) -> None:
    """Upgrade a store as main first shipped it: 0001-0008 as shipped, then 0009's
    superseded bytes."""
    superseded = SUPERSEDED_0009 / dialect / "0009_artifact_role.sql"
    assert _sha256(superseded) == SUPERSEDED_0009_SHA256[dialect]  # the fixture is verbatim
    upgrades = root / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for path in migrations.upgrade_files(dialect):
        if path.stem < "0009_artifact_role":
            (upgrades / path.name).write_bytes(path.read_bytes())
    (upgrades / superseded.name).write_bytes(superseded.read_bytes())
    migrations.run_upgrades(conn, dialect, root=root)


def _table(dialect: str, name: str) -> str:
    return name if dialect == "sqlite" else f"traust.{name}"


def _mark(dialect: str) -> str:
    return "?" if dialect == "sqlite" else "%s"


def _stamp_0009(conn: Any, dialect: str) -> str:
    table = _table(dialect, "db_upgrade")
    return conn.execute(f"SELECT sha256 FROM {table} WHERE name = '0009_artifact_role'").fetchone()[
        0
    ]


def _repair_objects(conn: Any, dialect: str) -> list[str]:
    """What the 0009 repair adds: sqlite's report-only triggers, postgres's constraint."""
    if dialect == "sqlite":
        sql = (
            "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            " AND name LIKE 'artifact_role_report_only%' ORDER BY name"
        )
    else:
        sql = "SELECT conname FROM pg_constraint WHERE conname = 'artifact_role_report_only'"
    return [row[0] for row in conn.execute(sql).fetchall()]


def _add_artifact(conn: Any, dialect: str, digest: str, kind: str, role: str | None = None) -> str:
    mark = _mark(dialect)
    conn.execute(
        f"INSERT INTO {_table(dialect, 'artifact')} (digest, kind, uri, role)"
        f" VALUES ({mark}, {mark}, {mark}, {mark})",
        (digest * 64, kind, f"file:///{digest}", role),
    )
    return conn.execute(
        f"SELECT id FROM {_table(dialect, 'artifact')} WHERE digest = {mark}", (digest * 64,)
    ).fetchone()[0]


def test_a_store_on_the_superseded_0009_is_repaired_and_opens(
    store: tuple[Any, str, type[Exception]], tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A store upgraded with main's first 0009 bytes opens under the fixed 0009: the declared
    repair runs in one transaction with the re-stamp, and afterwards both guards the fixed
    bytes carry hold - a non-report artifact cannot take a role, and (sqlite) the update guard
    refuses a rowid change."""
    conn, dialect, error = store
    _on_superseded_0009(conn, dialect, tmp_path)
    report_id = _add_artifact(conn, dialect, "a", "report")
    triage_id = _add_artifact(conn, dialect, "b", "triage")
    artifact = _table(dialect, "artifact")
    before = conn.execute(f"SELECT * FROM {artifact} ORDER BY digest").fetchall()
    shipped = {path.stem: path for path in migrations.upgrade_files(dialect)}
    fixed = _sha256(shipped["0009_artifact_role"])

    planned = migrations.run_upgrades(conn, dialect, dry_run=True)  # the plan names the repair
    assert planned[0].name == "0009_artifact_role"
    assert planned[0].superseded == SUPERSEDED_0009_SHA256[dialect]
    assert planned[0].sha256 == fixed
    assert all(upgrade.superseded is None for upgrade in planned[1:])
    assert _stamp_0009(conn, dialect) == SUPERSEDED_0009_SHA256[dialect]  # dry: nothing moved

    with caplog.at_level(logging.INFO, logger="traust_contracts.v1.migrations"):
        applied = migrations.run_upgrades(conn, dialect)
    assert applied[0].name == "0009_artifact_role"
    assert applied[0].superseded == SUPERSEDED_0009_SHA256[dialect]
    assert any("db upgrade REPAIR" in record.getMessage() for record in caplog.records)
    assert _stamp_0009(conn, dialect) == fixed
    assert migrations.run_upgrades(conn, dialect) == []  # repaired once, opened after
    assert conn.execute(f"SELECT * FROM {artifact} ORDER BY digest").fetchall() == before

    mark = _mark(dialect)
    with pytest.raises(error):  # a non-report cannot take a role
        conn.execute(f"UPDATE {artifact} SET role = 'baseline' WHERE id = {mark}", (triage_id,))
    with pytest.raises(error):  # nor arrive carrying one
        _add_artifact(conn, dialect, "c", "triage", "baseline")
    conn.execute(f"UPDATE {artifact} SET role = 'baseline' WHERE id = {mark}", (report_id,))
    with pytest.raises(error):  # the vocabulary still holds
        conn.execute(f"UPDATE {artifact} SET role = 'standard' WHERE id = {mark}", (report_id,))
    assert conn.execute(f"SELECT role FROM {artifact} WHERE id = {mark}", (report_id,)).fetchall()[
        0
    ] == ("baseline",)
    if dialect == "sqlite":  # the update guard itself refuses a rowid change, as fixed 0009's
        guard = "append-only outside the role stamp"
        victim = conn.execute("SELECT rowid FROM artifact WHERE id = ?", (triage_id,)).fetchone()
        free = conn.execute("SELECT max(rowid) + 1 FROM artifact").fetchone()[0]
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            with pytest.raises(sqlite3.IntegrityError, match=guard):
                conn.execute("UPDATE artifact SET rowid = ? WHERE id = ?", (free, report_id))
            with pytest.raises(sqlite3.IntegrityError, match=guard):
                conn.execute(
                    "UPDATE OR REPLACE artifact SET rowid = ? WHERE id = ?",
                    (victim[0], report_id),
                )


def test_only_the_declared_superseded_0009_digest_is_repaired(
    store: tuple[Any, str, type[Exception]], tmp_path: Path
) -> None:
    """The exception is one exact digest per dialect: the same store stamped with any other
    0009 digest - here the superseded bytes plus one newline - is drift, refused as before,
    and nothing runs."""
    conn, dialect, _ = store
    _on_superseded_0009(conn, dialect, tmp_path)
    declared = SUPERSEDED_0009_SHA256[dialect]
    assert migrations.run_upgrades(conn, dialect, dry_run=True)[0].superseded == declared
    superseded = (SUPERSEDED_0009 / dialect / "0009_artifact_role.sql").read_bytes()
    unknown = hashlib.sha256(superseded + b"\n").hexdigest()
    table = _table(dialect, "db_upgrade")
    conn.execute(f"UPDATE {table} SET sha256 = '{unknown}' WHERE name = '0009_artifact_role'")

    for dry_run in (True, False):
        with pytest.raises(migrations.MigrationError, match="changed after databases applied it"):
            migrations.run_upgrades(conn, dialect, dry_run=dry_run)
    assert _stamp_0009(conn, dialect) == unknown
    assert _repair_objects(conn, dialect) == []


def test_a_store_on_the_fixed_0009_is_untouched_by_the_repair(
    store: tuple[Any, str, type[Exception]], tmp_path: Path
) -> None:
    """A store already stamped with the fixed 0009 never runs the repair: nothing is pending,
    and none of the repair's objects appear. A twin store stamped with the superseded digest
    shows the same open would have repaired it, so the absence is not vacuous."""
    conn, dialect, _ = store
    migrations.run_upgrades(conn, dialect)  # the shipped channel: the fixed bytes
    fixed = _sha256({p.stem: p for p in migrations.upgrade_files(dialect)}["0009_artifact_role"])
    assert _stamp_0009(conn, dialect) == fixed

    assert migrations.run_upgrades(conn, dialect, dry_run=True) == []
    assert migrations.run_upgrades(conn, dialect) == []
    assert _stamp_0009(conn, dialect) == fixed
    assert _repair_objects(conn, dialect) == []

    stamps = migrations.applied_upgrades(conn, dialect)
    twin = {**stamps, "0009_artifact_role": SUPERSEDED_0009_SHA256[dialect]}
    [repair] = migrations.pending_upgrades(dialect, twin)
    assert (repair.name, repair.superseded, repair.sha256) == (
        "0009_artifact_role",
        SUPERSEDED_0009_SHA256[dialect],
        fixed,
    )


def test_the_0009_repair_refuses_a_store_whose_rows_break_its_rule(
    store: tuple[Any, str, type[Exception]], tmp_path: Path
) -> None:
    """The superseded 0009 let a non-report artifact take a role. The repair never changes
    data: it refuses, naming the count, and leaves the store exactly as it was - stamp, rows,
    and (sqlite) the old update guard."""
    conn, dialect, _ = store
    _on_superseded_0009(conn, dialect, tmp_path)
    _add_artifact(conn, dialect, "a", "report", "baseline")
    _add_artifact(conn, dialect, "b", "triage", "baseline")  # the superseded CHECK admits it
    artifact = _table(dialect, "artifact")
    before = conn.execute(f"SELECT * FROM {artifact} ORDER BY digest").fetchall()

    with pytest.raises(
        migrations.MigrationError,
        match=rf"1 row\(s\) already break the rule it adds \({ROLE_RULE}\)",
    ):
        migrations.run_upgrades(conn, dialect)

    assert _stamp_0009(conn, dialect) == SUPERSEDED_0009_SHA256[dialect]
    assert conn.execute(f"SELECT * FROM {artifact} ORDER BY digest").fetchall() == before
    assert _repair_objects(conn, dialect) == []
    if dialect == "sqlite":  # refused before any repair statement: the old guard stands
        guard = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'artifact_reject_update'"
        ).fetchone()[0]
        assert "rowid" not in guard


def test_a_raced_0009_repair_loses_to_the_re_stamp_and_moves_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two opens plan the same repair; the one that finds the stamp already re-stamped rolls
    back and skips it - the repair never runs twice."""
    conn = _sqlite()
    _on_superseded_0009(conn, "sqlite", tmp_path)
    stale = migrations.applied_upgrades(conn, "sqlite")
    migrations.run_upgrades(conn, "sqlite")  # another process repaired it first
    repaired = migrations.applied_upgrades(conn, "sqlite")

    real, reads = migrations.applied_upgrades, 0

    def stale_snapshot(c: Any, dialect: str) -> dict[str, str]:
        nonlocal reads
        reads += 1
        return stale if reads == 1 else real(c, dialect)

    monkeypatch.setattr(migrations, "applied_upgrades", stale_snapshot)
    ran: list[str] = []
    conn.set_trace_callback(ran.append)
    assert migrations.run_upgrades(conn, "sqlite") == []
    conn.set_trace_callback(None)
    assert not [sql for sql in ran if "TRIGGER" in sql]  # it held the stamp and stopped there
    assert real(conn, "sqlite") == repaired
    assert _repair_objects(conn, "sqlite") == [
        "artifact_role_report_only_insert",
        "artifact_role_report_only_update",
    ]


def _shipped_channel_copy(root: Path, dialect: str) -> Path:
    """The shipped channel - upgrades and repairs - copied under ``root`` to be altered."""
    shipped = migrations.upgrade_files(dialect)[0].parents[1]
    for part in ("upgrades", "repairs"):
        (root / dialect / part).mkdir(parents=True)
        for path in (shipped / part).glob("*.sql"):
            (root / dialect / part / path.name).write_bytes(path.read_bytes())
    return root


@pytest.mark.parametrize(
    ("altered", "refusal"),
    [
        ("upgrades/0009_artifact_role.sql", "targets other bytes than the shipped script"),
        ("repairs", "changed after it was declared"),
    ],
)
def test_a_declared_0009_repair_is_one_exact_transition(
    store: tuple[Any, str, type[Exception]], tmp_path: Path, altered: str, refusal: str
) -> None:
    """The declaration pins the whole transition: the superseded digest, the current 0009's
    digest and the repair file's digest. A channel whose 0009 changed again, or whose repair
    file changed, is refused - planned or run - and the store keeps its stamp and shape: a
    repair never stamps changes it did not make."""
    conn, dialect, _ = store
    _on_superseded_0009(conn, dialect, tmp_path / "old")
    root = _shipped_channel_copy(tmp_path / "new", dialect)
    assert migrations.run_upgrades(conn, dialect, dry_run=True, root=root)[0].superseded
    target = (
        root / dialect / altered
        if altered.endswith(".sql")
        else next((root / dialect / "repairs").glob("0009_*.sql"))
    )
    target.write_bytes(target.read_bytes() + b"-- changed again\n")

    for dry_run in (True, False):
        with pytest.raises(migrations.MigrationError, match=refusal):
            migrations.run_upgrades(conn, dialect, dry_run=dry_run, root=root)
    assert _stamp_0009(conn, dialect) == SUPERSEDED_0009_SHA256[dialect]
    assert _repair_objects(conn, dialect) == []


def test_a_postgres_0009_repair_holds_writers_off_before_it_counts(postgres_dsn: str) -> None:
    """A writer holding an uncommitted non-report role when the repair starts: the repair
    waits for it, then counts the committed row and refuses by name - the count and the
    constraint see the same rows, so the refusal is never a generic failure."""
    import threading

    import psycopg

    stores = _postgres_store(postgres_dsn)
    conn, dialect, _ = next(stores)
    try:
        with tempfile.TemporaryDirectory() as old:
            _on_superseded_0009(conn, dialect, Path(old))
        writer = psycopg.connect(postgres_dsn, dbname="traust_migrations_test")
        try:
            writer.execute(  # an open transaction: psycopg's default
                "INSERT INTO traust.artifact (digest, kind, uri, role)"
                " VALUES (%s, 'triage', 'file:///b', 'baseline')",
                ("b" * 64,),
            )
            outcome: list[BaseException | None] = []

            def repair() -> None:
                try:
                    migrations.run_upgrades(conn, dialect)
                    outcome.append(None)
                except BaseException as error:
                    outcome.append(error)

            thread = threading.Thread(target=repair)
            thread.start()
            waiting = (
                "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
                " AND datname = 'traust_migrations_test'"
            )
            watcher = psycopg.connect(postgres_dsn, autocommit=True)
            try:
                for _ in range(200):
                    if watcher.execute(waiting).fetchone()[0]:
                        break
                    time.sleep(0.05)
                else:
                    pytest.fail("the repair never waited for the writer")
            finally:
                watcher.close()
            writer.commit()
            thread.join(timeout=30)
            assert not thread.is_alive()
        finally:
            writer.close()
        [error] = outcome
        assert isinstance(error, migrations.MigrationError)
        assert re.search(rf"1 row\(s\) already break the rule it adds \({ROLE_RULE}\)", str(error))
        assert _stamp_0009(conn, dialect) == SUPERSEDED_0009_SHA256[dialect]
        assert _repair_objects(conn, dialect) == []
    finally:
        stores.close()


def test_a_0009_repair_whose_re_stamp_fails_leaves_the_store_as_it_was(
    store: tuple[Any, str, type[Exception]], tmp_path: Path
) -> None:
    """The repair and its re-stamp are one transaction: when the stamp update fails after
    the repair's statements ran, everything rolls back - old stamp, old guard, no repair
    objects - and the next open repairs the store whole. The injected failure fires only
    once the repair's objects are visible inside its transaction, so the rollback it
    proves is the repair's."""
    marker = "injected stamp failure after the repair"
    conn, dialect, _ = store
    _on_superseded_0009(conn, dialect, tmp_path)
    if dialect == "sqlite":
        inject = [
            # every repair statement: both report-only triggers and the rowid guard
            "CREATE TRIGGER test_refuse_stamp BEFORE UPDATE ON db_upgrade WHEN"
            " (SELECT count(*) FROM sqlite_master WHERE name IN"
            " ('artifact_role_report_only_insert', 'artifact_role_report_only_update')) = 2"
            " AND EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'artifact_reject_update'"
            " AND sql LIKE '%NEW.rowid IS NOT OLD.rowid%')"
            f" BEGIN SELECT RAISE(ABORT, '{marker}'); END"
        ]
        lift = ["DROP TRIGGER test_refuse_stamp"]
    else:
        inject = [
            "CREATE FUNCTION traust.test_refuse_stamp() RETURNS trigger LANGUAGE plpgsql"
            " AS $$ BEGIN IF EXISTS (SELECT 1 FROM pg_constraint"
            " WHERE conname = 'artifact_role_report_only')"
            f" THEN RAISE EXCEPTION '{marker}'; END IF; RETURN NEW; END $$",
            "CREATE TRIGGER test_refuse_stamp BEFORE UPDATE ON traust.db_upgrade"
            " FOR EACH ROW EXECUTE FUNCTION traust.test_refuse_stamp()",
        ]
        lift = [
            "DROP TRIGGER test_refuse_stamp ON traust.db_upgrade",
            "DROP FUNCTION traust.test_refuse_stamp()",
        ]
    for statement in inject:
        conn.execute(statement)

    with pytest.raises(migrations.MigrationError, match="failed to apply") as refused:
        migrations.run_upgrades(conn, dialect)

    assert marker in str(refused.value.__cause__)  # it failed after the repair's DDL ran
    assert _stamp_0009(conn, dialect) == SUPERSEDED_0009_SHA256[dialect]
    assert _repair_objects(conn, dialect) == []
    if dialect == "sqlite":
        guard = conn.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'artifact_reject_update'"
        ).fetchone()[0]
        assert "rowid" not in guard

    for statement in lift:
        conn.execute(statement)
    applied = migrations.run_upgrades(conn, dialect)
    assert applied[0].superseded == SUPERSEDED_0009_SHA256[dialect]
    fixed = _sha256({p.stem: p for p in migrations.upgrade_files(dialect)}["0009_artifact_role"])
    assert _stamp_0009(conn, dialect) == fixed
    assert _repair_objects(conn, dialect)
