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
    conn.execute(
        f"INSERT INTO {t('repository_ref')} (repository_id, sha) VALUES ({m}, {m})",
        (repo, "c" * 40),
    )
    ref = conn.execute(f"SELECT id FROM {t('repository_ref')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('assessment')} (repository_ref_id, kind, status, assessor,"
        f" assessor_version, occurred_at) VALUES ({m}, 'security_audit', 'completed',"
        " 'skill:example-audit', '1.0.0', '2099-01-01T00:00:00Z')",
        (ref,),
    )
    return conn.execute(f"SELECT id FROM {t('finding')}").fetchone()[0]


def _insert(dialect: str) -> str:
    """A decision with a move (four fingerprint fields) and, when the move is set, the
    assessment it was settled from (the store's one assessment, see _finding)."""
    m, t = _m(dialect), (lambda name: _t(dialect, name))
    return (
        f"INSERT INTO {t('decision')} (finding_id, statement_key, reason, actor,"
        " occurred_at, from_fingerprint_algo, from_fingerprint, to_fingerprint_algo,"
        f" to_fingerprint, move_assessment_id) VALUES ({m}, {m}, {m}, 'machine:core',"
        f" '2099-01-01T00:00:00Z', {m}, {m}, {m}, {m},"
        f" CASE WHEN CAST({m} AS TEXT) IS NULL THEN NULL"
        f" ELSE (SELECT id FROM {t('assessment')} ORDER BY created_at, id LIMIT 1) END)"
    )


def _run(conn: Any, statement: str, params: tuple) -> Any:
    """Execute a _insert statement: the move's assessment follows its first field."""
    return conn.execute(statement, (*params, params[3]))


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
    _run(conn, _insert(dialect), (finding, "k1", "baseline_rewrite", *A_MOVE))
    _run(conn, _insert(dialect), (finding, "k2", "baseline_rewrite", None, None, None, None))
    _run(conn, _insert(dialect), (finding, "k3", "data_error", None, None, None, None))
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
            _run(conn, _insert(dialect), (finding, f"r{next(keys)}", reason, *move))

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
    _run(conn, _insert(dialect), (finding, "moved", "baseline_rewrite", *A_MOVE))
    _run(conn, _insert(dialect), (finding, "plain", "baseline_rewrite", None, None, None, None))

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
    _run(conn, _insert(dialect), (finding, "moved", "baseline_rewrite", *A_MOVE))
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
                _run(conn, _insert("sqlite"), (finding, f"b{n}", "baseline_rewrite", *move))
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
        _run(conn, _insert("sqlite"), (finding, "moved", "baseline_rewrite", *A_MOVE))
        rowid = conn.execute("SELECT rowid FROM decision").fetchone()[0]
        other = ("v2", "c" * 64, "v3", "d" * 64)
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            before = conn.execute("SELECT rowid, * FROM decision ORDER BY id").fetchall()
            replace = _insert("sqlite").replace("INSERT INTO", "INSERT OR REPLACE INTO")
            _run(conn, replace, (finding, "moved", "baseline_rewrite", *other))
            _run(
                conn,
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
        _run(conn, _insert("sqlite"), (finding, "next", "baseline_rewrite", *other))
        assert conn.execute("SELECT count(*) FROM decision").fetchone()[0] == 2
    finally:
        conn.close()


def test_sqlite_0013_moves_a_decision_off_a_nonpositive_rowid(tmp_path: Path) -> None:
    """A decision already at a nonpositive rowid would sit outside the replace guard: 0013
    moves each such row to a fresh positive rowid (its declared id, columns and every reference
    to it unchanged) and applies, so no recorded decision is outside the guard."""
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
        for rowid in (5, -1, 0, -5):
            conn.execute(
                "INSERT INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
                " VALUES (?, ?, ?, 'machine:core', '2099-01-01T00:00:00Z')",
                (rowid, finding, f"k{rowid}"),
            )
        before = conn.execute("SELECT * FROM decision ORDER BY id").fetchall()
        (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())

        assert [u.name for u in migrations.run_upgrades(conn, "sqlite", root=tmp_path)] == [SCRIPT]

        after = conn.execute("SELECT * FROM decision ORDER BY id").fetchall()
        assert [tuple(row[: len(before[0])]) for row in after] == [tuple(r) for r in before]
        rowids = [row[0] for row in conn.execute("SELECT rowid FROM decision")]
        assert min(rowids) > 0 and len(set(rowids)) == 4
        assert (
            conn.execute("SELECT rowid FROM decision WHERE statement_key = 'k5'").fetchone()[0] == 5
        )
    finally:
        conn.close()


def test_a_move_names_the_assessment_it_was_settled_from(store: tuple[Any, str]) -> None:
    """The move's audit: the assessment the person settled the move from, set only with the
    four fingerprint fields on a baseline_rewrite decision, a stored assessment, and fixed at
    insert. It tells which side of a move a report was admitted on."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    refused, guard = _errors(dialect)
    m, t = _m(dialect), (lambda name: _t(dialect, name))
    finding = _finding(conn, dialect)
    audit = conn.execute(f"SELECT id FROM {t('assessment')}").fetchone()[0]
    columns = (
        "finding_id, statement_key, reason, actor, occurred_at, from_fingerprint_algo,"
        " from_fingerprint, to_fingerprint_algo, to_fingerprint, move_assessment_id"
    )
    insert = (
        f"INSERT INTO {t('decision')} ({columns}) VALUES ({m}, {m}, {m}, 'machine:core',"
        f" '2099-01-01T00:00:00Z', {m}, {m}, {m}, {m}, {m})"
    )
    conn.execute(insert, (finding, "whole", "baseline_rewrite", *A_MOVE, audit))
    assert (
        conn.execute(
            f"SELECT move_assessment_id FROM {t('decision')} WHERE statement_key = 'whole'"
        ).fetchone()[0]
        == audit
    )
    other = "00000000-0000-4000-8000-000000000000"
    for key, reason, move, settled_from, error in (
        ("no-audit", "baseline_rewrite", A_MOVE, None, refused),  # a move names its audit
        ("audit-only", "baseline_rewrite", (None,) * 4, audit, refused),  # never alone
        ("other-reason", "data_error", (None,) * 4, audit, refused),
        ("unknown", "baseline_rewrite", A_MOVE, other, Exception),  # a stored assessment
    ):
        with pytest.raises(error):
            conn.execute(insert, (finding, key, reason, *move, settled_from))
    conn.execute(insert, (finding, "plain", "baseline_rewrite", None, None, None, None, None))
    with pytest.raises(guard):
        conn.execute(
            f"UPDATE {t('decision')} SET move_assessment_id = NULL WHERE statement_key = 'whole'"
        )


def test_sqlite_a_decision_rowid_never_moves() -> None:
    """The update guard compares the hidden rowid too, so UPDATE OR REPLACE can't trade a
    recorded decision's rowid for another's (deleting that one without its delete guard)."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        finding = _finding(conn, "sqlite")
        _run(conn, _insert("sqlite"), (finding, "moved", "baseline_rewrite", *A_MOVE))
        _run(conn, _insert("sqlite"), (finding, "plain", "data_error", None, None, None, None))
        moved, plain = (
            conn.execute("SELECT rowid FROM decision WHERE statement_key = ?", (k,)).fetchone()[0]
            for k in ("moved", "plain")
        )
        free = max(moved, plain) + 10
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute("UPDATE decision SET rowid = ? WHERE rowid = ?", (free, plain))
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE OR REPLACE decision SET rowid = ? WHERE rowid = ?", (moved, plain)
                )
            assert conn.execute("SELECT count(*) FROM decision").fetchone()[0] == 2
    finally:
        conn.close()


def test_sqlite_a_reused_decision_id_for_another_statement_is_refused() -> None:
    """A retry of a recorded statement stays a no-op, but an insert that reuses a recorded
    decision's id for a different statement is refused (it would otherwise be skipped as a
    retry, and the new move lost), whatever its conflict clause."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        finding = _finding(conn, "sqlite")
        _run(conn, _insert("sqlite"), (finding, "moved", "baseline_rewrite", *A_MOVE))
        recorded = conn.execute("SELECT id FROM decision").fetchone()[0]
        before = conn.execute("SELECT * FROM decision").fetchall()
        reuse = (
            "INSERT INTO decision (id, finding_id, statement_key, actor, occurred_at)"
            " VALUES (?, ?, 'another', 'machine:core', '2099-01-01T00:00:00Z')"
        )
        for suffix in ("", " ON CONFLICT (finding_id, statement_key) DO NOTHING"):
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(reuse + suffix, (recorded, finding))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                reuse.replace("INSERT INTO", "INSERT OR REPLACE INTO"), (recorded, finding)
            )
        assert conn.execute("SELECT * FROM decision").fetchall() == before
    finally:
        conn.close()


@pytest.mark.parametrize(
    "rowids",
    [
        (5, -9223372036854775808),
        (0, 9223372036854775807),
        (-1, 3, 9223372036854775807),
        (-1, 0, 1, 9223372036854775807),  # no room above, none below the smallest positive
        (-2, -1, 0, 1, 2, 9223372036854775807),
    ],
)
def test_sqlite_0013_moves_extreme_rowids_without_overflow(
    tmp_path: Path, rowids: tuple[int, ...]
) -> None:
    """Moving a decision off a nonpositive rowid never overflows SQLite's 64-bit rowid, even
    beside the smallest or largest one: each lands on a free positive rowid."""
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
        for rowid in rowids:
            conn.execute(
                "INSERT INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
                " VALUES (?, ?, ?, 'machine:core', '2099-01-01T00:00:00Z')",
                (rowid, finding, f"k{rowid}"),
            )
        before = conn.execute("SELECT * FROM decision ORDER BY id").fetchall()
        (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())

        assert [u.name for u in migrations.run_upgrades(conn, "sqlite", root=tmp_path)] == [SCRIPT]

        after = conn.execute("SELECT * FROM decision ORDER BY id").fetchall()
        assert [tuple(row[: len(before[0])]) for row in after] == [tuple(r) for r in before]
        moved = [row[0] for row in conn.execute("SELECT rowid FROM decision")]
        assert min(moved) > 0 and len(set(moved)) == len(rowids)
    finally:
        conn.close()


def test_sqlite_a_move_audit_is_a_uuid() -> None:
    """SQLite's assessment keys are text by affinity only, so a legacy or imported assessment
    could carry a blank or binary key; a move cites only a UUID-shaped text key (the view's
    contract), whatever the referenced row holds."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        finding = _finding(conn, "sqlite")
        ref = conn.execute("SELECT id FROM repository_ref").fetchone()[0]
        for key in ("not-a-uuid", b"\x01\x02", "00000000-0000-4000-8000-00000000000Z"):
            conn.execute(
                "INSERT INTO assessment (id, repository_ref_id, kind, status, assessor,"
                " assessor_version, occurred_at) VALUES (?, ?, 'security_audit', 'completed',"
                " 'skill:example-audit', '1.0.0', '2099-01-01T00:00:00Z')",
                (key, ref),
            )
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO decision (finding_id, statement_key, reason, actor, occurred_at,"
                    " from_fingerprint_algo, from_fingerprint, to_fingerprint_algo,"
                    " to_fingerprint, move_assessment_id) VALUES (?, ?, 'baseline_rewrite',"
                    " 'machine:core', '2099-01-01T00:00:00Z', ?, ?, ?, ?, ?)",
                    (finding, f"k{key!r}", *A_MOVE, key),
                )
        assert conn.execute("SELECT count(*) FROM decision").fetchone()[0] == 0
    finally:
        conn.close()


# a window name: bare, or quoted with "", ``, [] (SQLite's identifier quotes)
_NAME = r'(?:[A-Za-z_]\w*|"(?:[^"]|"")+"|`(?:[^`]|``)+`|\[[^\]]+\])'
_WINDOW = rf"\bOVER\s*(?:\(|{_NAME})|\bWINDOW\s+{_NAME}\s+AS\b"


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT row_number() OVER (ORDER BY rowid) FROM decision",
        "SELECT row_number() OVER w FROM decision WINDOW w AS (ORDER BY rowid)",
        'SELECT row_number() OVER "w" FROM decision WINDOW "w" AS (ORDER BY rowid)',
        "SELECT row_number() OVER `w x` FROM decision WINDOW `w x` AS (ORDER BY rowid)",
        "SELECT row_number() OVER [w] FROM decision WINDOW [w] AS (ORDER BY rowid)",
    ],
)
def test_the_syntax_guard_sees_inline_and_named_windows(sql: str) -> None:
    import re

    assert re.search(_WINDOW, sql, re.IGNORECASE)


def test_sqlite_0013_uses_no_syntax_newer_than_the_channel() -> None:
    """The channel runs on whatever SQLite the runtime links; UPDATE ... FROM (3.33) and window
    functions (3.25), inline or named, are newer than anything else it uses, so 0013 uses
    neither."""
    import re

    [script] = [p for p in migrations.upgrade_files("sqlite") if p.stem == SCRIPT]
    code = "\n".join(
        line.split("--", 1)[0] for line in script.read_text(encoding="utf-8").splitlines()
    )
    assert not re.search(_WINDOW, code, re.IGNORECASE)
    for statement in code.split(";"):
        if not re.match(r"\s*(WITH\b.*?\))?\s*UPDATE\b", statement, re.S | re.I):
            continue
        flat = statement
        while (unnested := re.sub(r"\([^()]*\)", "", flat)) != flat:
            flat = unnested  # drop every parenthesized subquery
        assert not re.search(r"\bFROM\b", flat, re.IGNORECASE), statement


def _upgrade_steps(tmp_path: Path, nonpositive: bool, rows: int = 20000) -> int:
    """SQLite VM steps (in hundreds) to apply 0013 to a store of `rows` decisions at high
    rowids, plus one at rowid -1 when `nonpositive`."""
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
        conn.execute("BEGIN")
        conn.executemany(
            "INSERT INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
            " VALUES (?, ?, ?, 'machine:core', '2099-01-01T00:00:00Z')",
            [(1_000_000 + i, finding, f"k{i}") for i in range(rows)]
            + ([(-1, finding, "neg")] if nonpositive else []),
        )
        conn.execute("COMMIT")
        (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())
        steps = [0]

        def count() -> int:
            steps[0] += 1
            return 0

        conn.set_progress_handler(count, 100)
        migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        return steps[0]
    finally:
        conn.close()


def test_sqlite_0013_stops_at_the_first_free_rowid(tmp_path: Path) -> None:
    """Moving one nonpositive-rowid decision costs the same in a store ten times larger: the
    search stops at the first free positive rowid instead of walking every decision. Counted as
    the VM steps it adds to the upgrade at each size (never wall-clock time), so whatever the
    upgrade itself costs on a given SQLite cancels out."""
    added = {
        rows: _upgrade_steps(tmp_path / f"moving{rows}", nonpositive=True, rows=rows)
        - _upgrade_steps(tmp_path / f"plain{rows}", nonpositive=False, rows=rows)
        for rows in (2000, 20000)
    }
    assert added[20000] <= added[2000] + 20, added  # in hundreds of steps


def test_sqlite_0013_probes_each_candidate_rowid_once() -> None:
    """The free-rowid search reuses the occupancy it probed for each candidate (is_free) instead
    of probing again when it stages the free rowids, so a dense run of rowids costs one indexed
    lookup per slot while the upgrade holds the write lock."""
    import re

    [script] = [p for p in migrations.upgrade_files("sqlite") if p.stem == SCRIPT]
    code = script.read_text(encoding="utf-8")
    search = code[code.index("WITH RECURSIVE candidate") : code.index("UPDATE decision")]
    probes = re.findall(r"FROM decision WHERE rowid = ", search)
    assert len(probes) == 1, len(probes)
