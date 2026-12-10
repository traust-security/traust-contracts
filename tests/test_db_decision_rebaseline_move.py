"""A rebaseline move on its decision (upgrade 0013_decision_rebaseline_move): the baseline_rewrite
decision that confirms a move records the fingerprint a finding had and the one it takes,
each with its recipe - all four or none, only on that reason, never a move to itself, and
fixed at insert like every judged column."""

from __future__ import annotations

import itertools
import sqlite3
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from conftest import bootstrap_namespaces_sqlite

from traust_contracts.v1 import migrations
from traust_contracts.v1.ledger import sql as ledger_sql
from traust_contracts.v1.ops import sql as ops_sql
from traust_contracts.v1.storage import sql as storage_sql

MODULES = (storage_sql, ops_sql, ledger_sql)
SCRIPT = "0013_decision_rebaseline_move"
MOVE = ("from_fingerprint_algo", "from_fingerprint", "to_fingerprint_algo", "to_fingerprint")
A_MOVE = ("v2", "a" * 64, "v3", "b" * 64)
# a database of this run's own: never one another run (or test file) on the server uses
DATABASE = f"traust_rebaseline_move_{uuid.uuid4().hex[:12]}"


@pytest.fixture(params=["sqlite", "postgres"])
def store(request: pytest.FixtureRequest) -> Iterator[tuple[Any, str]]:
    if request.param == "sqlite":
        conn: Any = bootstrap_namespaces_sqlite(*MODULES)
        conn.isolation_level = None
        try:
            yield conn, "sqlite"
        finally:
            conn.close()
        return
    import psycopg

    dsn = request.getfixturevalue("postgres_dsn")
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {DATABASE}")
    try:
        conn = psycopg.connect(dsn, autocommit=True, dbname=DATABASE)
        try:
            for module in MODULES:
                for path in module.bootstrap_files("postgres"):
                    for statement in module.bootstrap_statements("postgres", path):
                        conn.execute(statement)
            yield conn, "postgres"
        finally:
            conn.close()
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(f"DROP DATABASE IF EXISTS {DATABASE}")


def _t(dialect: str, table: str) -> str:
    return table if dialect == "sqlite" else f"traust.{table}"


def _m(dialect: str) -> str:
    return "?" if dialect == "sqlite" else "%s"


def _errors(dialect: str) -> tuple[type[Exception], type[Exception]]:
    """(a CHECK refusal, the append-only guard's refusal)."""
    if dialect == "sqlite":
        return sqlite3.IntegrityError, sqlite3.IntegrityError
    import psycopg

    return psycopg.errors.CheckViolation, psycopg.errors.ObjectNotInPrerequisiteState


def _finding(conn: Any, dialect: str) -> Any:
    m, t = _m(dialect), (lambda name: _t(dialect, name))
    public = "1" if dialect == "sqlite" else "TRUE"
    conn.execute(
        f"INSERT INTO {t('repository')} (url, public) VALUES ({m}, {public})",
        ("https://example.com/r1",),
    )
    repo = conn.execute(f"SELECT id FROM {t('repository')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('finding')} (repository_id, fingerprint_algo, fingerprint, title)"
        f" VALUES ({m}, 'v3', {m}, 't')",
        (repo, "b" * 64),
    )
    return conn.execute(f"SELECT id FROM {t('finding')}").fetchone()[0]


def _insert(dialect: str) -> str:
    m = _m(dialect)
    return (
        f"INSERT INTO {_t(dialect, 'decision')} (finding_id, statement_key, reason, actor,"
        " occurred_at, from_fingerprint_algo, from_fingerprint, to_fingerprint_algo,"
        f" to_fingerprint) VALUES ({m}, {m}, {m}, 'machine:core', '2099-01-01T00:00:00Z',"
        f" {m}, {m}, {m}, {m})"
    )


def test_an_existing_decision_keeps_its_row_and_records_no_move(
    store: tuple[Any, str], tmp_path: Path
) -> None:
    """0013 on a store that already holds decisions: every row survives with no move (NULL in
    all four), and the script declares its guard recreation as destructive work."""
    conn, dialect = store
    shipped = {path.stem: path for path in migrations.upgrade_files(dialect)}
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < SCRIPT:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)
    finding = _finding(conn, dialect)
    m, decision = _m(dialect), _t(dialect, "decision")
    conn.execute(
        f"INSERT INTO {decision} (finding_id, statement_key, reason, actor, occurred_at)"
        f" VALUES ({m}, 'k0', 'baseline_rewrite', 'machine:core', '2099-01-01T00:00:00Z')",
        (finding,),
    )
    before = conn.execute(f"SELECT * FROM {decision}").fetchall()

    (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())
    [applied] = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert applied.name == SCRIPT
    assert applied.destructive is not None and "guard" in applied.destructive
    after = conn.execute(f"SELECT * FROM {decision}").fetchall()
    assert [tuple(row[: len(before[0])]) for row in after] == [tuple(r) for r in before]
    columns = ", ".join(MOVE)
    assert conn.execute(f"SELECT {columns} FROM {decision}").fetchall() == [(None,) * 4]


def test_a_baseline_rewrite_records_its_whole_move(store: tuple[Any, str]) -> None:
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    finding = _finding(conn, dialect)
    conn.execute(_insert(dialect), (finding, "k1", "baseline_rewrite", *A_MOVE))
    conn.execute(_insert(dialect), (finding, "k2", "baseline_rewrite", None, None, None, None))
    conn.execute(_insert(dialect), (finding, "k3", "data_error", None, None, None, None))
    columns = ", ".join(MOVE)
    rows = conn.execute(
        f"SELECT statement_key, {columns} FROM {_t(dialect, 'decision')} ORDER BY statement_key"
    ).fetchall()
    assert [tuple(row) for row in rows] == [
        ("k1", *A_MOVE),
        ("k2", None, None, None, None),
        ("k3", None, None, None, None),
    ]


def test_only_a_baseline_rewrite_moves_and_only_whole(store: tuple[Any, str]) -> None:
    """Any other reason, or none, with any move field is refused; a baseline_rewrite with a
    partial move is refused; a move to itself and a blank field are refused."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    refused, _ = _errors(dialect)
    finding = _finding(conn, dialect)
    keys = itertools.count()

    def refuses(reason: str | None, move: tuple[str | None, ...]) -> None:
        with pytest.raises(refused):  # both stores autocommit: a refusal poisons nothing
            conn.execute(_insert(dialect), (finding, f"r{next(keys)}", reason, *move))

    for reason in ("data_error", "schema_migration", "operator_error", None):
        refuses(reason, A_MOVE)
        for n in range(4):
            refuses(reason, tuple(v if i == n else None for i, v in enumerate(A_MOVE)))
    for size in (1, 2, 3):
        for kept in itertools.combinations(range(4), size):
            refuses(
                "baseline_rewrite", tuple(v if i in kept else None for i, v in enumerate(A_MOVE))
            )
    refuses("baseline_rewrite", ("v3", "b" * 64, "v3", "b" * 64))  # a move changes the identity
    for n in range(4):
        refuses("baseline_rewrite", tuple("" if i == n else v for i, v in enumerate(A_MOVE)))
    assert conn.execute(f"SELECT count(*) FROM {_t(dialect, 'decision')}").fetchone()[0] == 0


def test_a_move_is_fixed_at_insert(store: tuple[Any, str]) -> None:
    """The append-only guard covers the move: recording one on an existing decision, or
    changing or clearing a recorded one, aborts. The state projection still updates."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    _, guard = _errors(dialect)
    m, decision = _m(dialect), _t(dialect, "decision")
    finding = _finding(conn, dialect)
    conn.execute(_insert(dialect), (finding, "moved", "baseline_rewrite", *A_MOVE))
    conn.execute(_insert(dialect), (finding, "plain", "baseline_rewrite", None, None, None, None))

    def refuses(statement: str, params: tuple = ()) -> None:
        with pytest.raises(guard):
            conn.execute(statement, params)

    refuses(
        f"UPDATE {decision} SET from_fingerprint_algo = {m}, from_fingerprint = {m},"
        f" to_fingerprint_algo = {m}, to_fingerprint = {m} WHERE statement_key = 'plain'",
        A_MOVE,
    )
    refuses(
        f"UPDATE {decision} SET to_fingerprint = {m} WHERE statement_key = 'moved'", ("c" * 64,)
    )
    refuses(f"UPDATE {decision} SET from_fingerprint_algo = 'v1' WHERE statement_key = 'moved'")
    conn.execute(f"UPDATE {decision} SET folded_state = 'open' WHERE statement_key = 'moved'")
    row = conn.execute(
        f"SELECT {', '.join(MOVE)} FROM {decision} WHERE statement_key = 'moved'"
    ).fetchone()
    assert tuple(row) == A_MOVE


def test_a_recorded_move_is_never_deleted(store: tuple[Any, str]) -> None:
    """A decision, a move's included, is never deleted (PostgreSQL had no delete guard on
    decision since 0002 recreated its update guard alone), nor truncated."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    _, guard = _errors(dialect)
    decision = _t(dialect, "decision")
    finding = _finding(conn, dialect)
    conn.execute(_insert(dialect), (finding, "moved", "baseline_rewrite", *A_MOVE))
    with pytest.raises(guard):
        conn.execute(f"DELETE FROM {decision} WHERE statement_key = 'moved'")
    if dialect == "postgres":
        with pytest.raises(guard):
            conn.execute(f"TRUNCATE {decision} CASCADE")
    assert conn.execute(f"SELECT count(*) FROM {decision}").fetchone()[0] == 1


def test_sqlite_move_fields_are_text() -> None:
    """A fingerprint bound as bytes would be stored as a BLOB that no text lookup matches."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        finding = _finding(conn, "sqlite")
        for n in range(4):
            move = tuple(v.encode() if i == n else v for i, v in enumerate(A_MOVE))
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(_insert("sqlite"), (finding, f"b{n}", "baseline_rewrite", *move))
        assert conn.execute("SELECT count(*) FROM decision").fetchone()[0] == 0
    finally:
        conn.close()


def test_sqlite_replace_never_rewrites_a_recorded_decision() -> None:
    """SQLite's REPLACE deletes a conflicting row without firing its delete guard (recursive
    triggers off). A conflict on a recorded decision's id or (finding, statement_key) records
    nothing whatever its conflict clause, so a retry stays a no-op; a replacement naming its
    rowid, or any row placed at a nonpositive rowid, is refused. New decisions still record."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        finding = _finding(conn, "sqlite")
        conn.execute(_insert("sqlite"), (finding, "moved", "baseline_rewrite", *A_MOVE))
        rowid = conn.execute("SELECT rowid FROM decision").fetchone()[0]
        other = ("v2", "c" * 64, "v3", "d" * 64)
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            before = conn.execute("SELECT rowid, * FROM decision ORDER BY id").fetchall()
            replace = _insert("sqlite").replace("INSERT INTO", "INSERT OR REPLACE INTO")
            conn.execute(replace, (finding, "moved", "baseline_rewrite", *other))
            conn.execute(
                _insert("sqlite") + " ON CONFLICT (finding_id, statement_key) DO NOTHING",
                (finding, "moved", "baseline_rewrite", *other),
            )
            with pytest.raises(sqlite3.IntegrityError, match="rowid"):
                conn.execute(
                    "REPLACE INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
                    " VALUES (?, ?, 'other', 'machine:core', '2099-01-01T00:00:00Z')",
                    (rowid, finding),
                )
            for bad in (-1, 0, -5):
                with pytest.raises(sqlite3.IntegrityError, match="rowid"):
                    conn.execute(
                        "INSERT INTO decision (rowid, finding_id, statement_key, actor,"
                        " occurred_at) VALUES (?, ?, ?, 'machine:core', '2099-01-01T00:00:00Z')",
                        (bad, finding, f"neg{bad}{recursive}"),
                    )
            assert conn.execute("SELECT rowid, * FROM decision ORDER BY id").fetchall() == before
        conn.execute(_insert("sqlite"), (finding, "next", "baseline_rewrite", *other))
        assert conn.execute("SELECT count(*) FROM decision").fetchone()[0] == 2
    finally:
        conn.close()


def test_sqlite_0013_refuses_a_store_holding_a_decision_at_a_nonpositive_rowid(
    tmp_path: Path,
) -> None:
    """A decision already at a nonpositive rowid would sit outside the replace guard: 0013
    refuses to apply there and stamps nothing, and applies once the row is moved."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        shipped = {path.stem: path for path in migrations.upgrade_files("sqlite")}
        upgrades = tmp_path / "sqlite" / "upgrades"
        upgrades.mkdir(parents=True)
        for name, path in shipped.items():
            if name < SCRIPT:
                (upgrades / path.name).write_bytes(path.read_bytes())
        migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        finding = _finding(conn, "sqlite")
        conn.execute(
            "INSERT INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
            " VALUES (-1, ?, 'k', 'machine:core', '2099-01-01T00:00:00Z')",
            (finding,),
        )
        (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())
        with pytest.raises(migrations.MigrationError, match=SCRIPT):
            migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        assert SCRIPT not in {row[0] for row in conn.execute("SELECT name FROM db_upgrade")}
    finally:
        conn.close()
