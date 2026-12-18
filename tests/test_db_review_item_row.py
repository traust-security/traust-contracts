"""A recorded hold (upgrade 0016_review_item_row): the report row a re-audit held for a
rebaseline review instead of admitting it, recorded when the hold happens. An append-only child
of review_item, one per document row; the writer (traust-core's intake) owns the document kind,
retries and locking, so the store keeps its keys and its reject-mutation guards."""

from __future__ import annotations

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
SCRIPT = "0016_review_item_row"
# a database of this run's own: never one another run (or test file) on the server uses
DATABASE = f"traust_review_item_row_{uuid.uuid4().hex[:12]}"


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
    """(a constraint refusal, a reject-mutation guard's refusal)."""
    if dialect == "sqlite":
        return sqlite3.IntegrityError, sqlite3.IntegrityError
    import psycopg

    return psycopg.IntegrityError, psycopg.errors.ObjectNotInPrerequisiteState


def _held(conn: Any, dialect: str) -> dict[str, Any]:
    """A re-audit's report and two pending rebaseline reviews on two recorded findings."""
    m, t = _m(dialect), (lambda name: _t(dialect, name))
    public = "1" if dialect == "sqlite" else "TRUE"
    conn.execute(
        f"INSERT INTO {t('repository')} (url, public) VALUES ({m}, {public})",
        ("https://example.com/r1",),
    )
    repo = conn.execute(f"SELECT id FROM {t('repository')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('repository_ref')} (repository_id, sha) VALUES ({m}, {m})",
        (repo, "a" * 40),
    )
    ref = conn.execute(f"SELECT id FROM {t('repository_ref')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('assessment')} (repository_ref_id, kind, status, assessor,"
        f" assessor_version, occurred_at) VALUES ({m}, 'security_audit', 'completed',"
        " 'skill:example-audit', '1.0.0', '2099-01-01T00:00:00Z')",
        (ref,),
    )
    audit = conn.execute(f"SELECT id FROM {t('assessment')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('artifact')} (assessment_id, digest, kind, uri)"
        f" VALUES ({m}, {m}, 'report', 'file:///report.json')",
        (audit, "b" * 64),
    )
    report = conn.execute(f"SELECT id FROM {t('artifact')}").fetchone()[0]
    reviews = []
    for fingerprint in ("f0", "f1"):
        conn.execute(
            f"INSERT INTO {t('finding')} (repository_id, fingerprint_algo, fingerprint, title)"
            f" VALUES ({m}, 'v3', {m}, 't')",
            (repo, fingerprint),
        )
        finding = conn.execute(
            f"SELECT id FROM {t('finding')} WHERE fingerprint = {m}", (fingerprint,)
        ).fetchone()[0]
        conn.execute(
            f"INSERT INTO {t('review_item')} (finding_id, reason, status)"
            f" VALUES ({m}, 'rebaseline_mapping', 'pending')",
            (finding,),
        )
        reviews.append(
            conn.execute(
                f"SELECT id FROM {t('review_item')} WHERE finding_id = {m}", (finding,)
            ).fetchone()[0]
        )
    return {"report": report, "reviews": reviews}


def _insert(dialect: str) -> str:
    m = _m(dialect)
    return (
        f"INSERT INTO {_t(dialect, 'review_item_row')} (review_item_id, artifact_id, ordinal)"
        f" VALUES ({m}, {m}, {m})"
    )


def test_an_existing_store_keeps_its_rows_and_records_no_hold(
    store: tuple[Any, str], tmp_path: Path
) -> None:
    """0016 on a store that already holds a report and reviews changes no row and records no
    hold: a hold from before the upgrade was never recorded, and core reads it as before."""
    conn, dialect = store
    shipped = {path.stem: path for path in migrations.upgrade_files(dialect)}
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < SCRIPT:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)
    _held(conn, dialect)
    tables = ("artifact", "finding", "review_item")
    before = {
        name: conn.execute(f"SELECT * FROM {_t(dialect, name)}").fetchall() for name in tables
    }

    (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())
    applied = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert [(u.name, u.destructive) for u in applied] == [(SCRIPT, None)]
    for name, rows in before.items():
        assert conn.execute(f"SELECT * FROM {_t(dialect, name)}").fetchall() == rows, name
    assert conn.execute(f"SELECT count(*) FROM {_t(dialect, 'review_item_row')}").fetchone()[0] == 0


def test_a_hold_is_recorded_once_per_row_and_never_changes(store: tuple[Any, str]) -> None:
    """A held row names its review, its document and its position. A position is held once;
    an identical retry (ON CONFLICT DO NOTHING) records nothing; references must be stored;
    no hold is updated, deleted or truncated."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    m, table = _m(dialect), _t(dialect, "review_item_row")
    refused, guarded = _errors(dialect)
    held = _held(conn, dialect)
    first, second = held["reviews"]
    conn.execute(_insert(dialect), (first, held["report"], 1))
    conn.execute(_insert(dialect), (second, held["report"], 3))  # two reviews, one report
    conn.execute(_insert(dialect), (first, held["report"], 4))  # one review, two rows
    rows = conn.execute(f"SELECT review_item_id, ordinal FROM {table} ORDER BY ordinal").fetchall()
    assert [tuple(row) for row in rows] == [(first, 1), (second, 3), (first, 4)]

    def refuses(error: type[Exception], statement: str, params: tuple = ()) -> None:
        with pytest.raises(error):  # both stores autocommit: a refusal poisons nothing
            conn.execute(statement, params)

    other = "00000000-0000-4000-8000-000000000000"
    if dialect == "postgres":
        refuses(refused, _insert(dialect), (second, held["report"], 1))  # one hold per position
    else:  # SQLite's guard records nothing at a held position; the writer compares the owner
        conn.execute(_insert(dialect), (second, held["report"], 1))
        owner = f"SELECT review_item_id FROM {table} WHERE ordinal = 1"
        assert conn.execute(owner).fetchone()[0] == first
    refuses(refused, _insert(dialect), (first, held["report"], -1))  # a position
    refuses(refused, _insert(dialect), (other, held["report"], 5))  # a stored review
    refuses(refused, _insert(dialect), (first, other, 5))  # a stored document
    if dialect == "sqlite":
        refuses(refused, _insert(dialect), (first, held["report"], 5.5))
    conn.execute(
        _insert(dialect) + " ON CONFLICT (artifact_id, ordinal) DO NOTHING",
        (first, held["report"], 1),
    )
    assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 3
    refuses(guarded, f"UPDATE {table} SET ordinal = 7 WHERE ordinal = 4")
    refuses(guarded, f"UPDATE {table} SET review_item_id = {m} WHERE ordinal = 1", (second,))
    refuses(guarded, f"DELETE FROM {table}")
    if dialect == "postgres":
        refuses(guarded, f"TRUNCATE {table}")
    assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 3


def test_sqlite_replace_never_erases_a_recorded_hold() -> None:
    """SQLite's REPLACE deletes a conflicting row without firing its delete guard (recursive
    triggers off). The table has no hidden rowid, an insert at a held position records nothing
    (whichever review it names, so the writer compares the stored owner as on PostgreSQL), and
    one reusing another hold's id is refused, whatever its conflict clause. New holds still
    record."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        held = _held(conn, "sqlite")
        first, second = held["reviews"]
        conn.execute(_insert("sqlite"), (first, held["report"], 1))
        recorded = conn.execute("SELECT id FROM review_item_row").fetchone()[0]
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("SELECT rowid FROM review_item_row")  # no hidden key to replace on
        replace = _insert("sqlite").replace("INSERT INTO", "INSERT OR REPLACE INTO")
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            before = conn.execute("SELECT * FROM review_item_row ORDER BY id").fetchall()
            conn.execute(replace, (first, held["report"], 1))  # the same hold: nothing
            conn.execute(replace, (second, held["report"], 1))  # another review: nothing
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT OR REPLACE INTO review_item_row (id, review_item_id, artifact_id,"
                    " ordinal) VALUES (?, ?, ?, 9)",
                    (recorded, first, held["report"]),
                )
            assert conn.execute("SELECT * FROM review_item_row ORDER BY id").fetchall() == before
        conn.execute(_insert("sqlite"), (second, held["report"], 2))
        assert conn.execute("SELECT count(*) FROM review_item_row").fetchone()[0] == 2
    finally:
        conn.close()


def test_a_hold_carries_its_keys_and_guards_only(store: tuple[Any, str]) -> None:
    """The writer owns the document kind, the review's reason and retries: the store adds no
    nullable column and indexes the review's holds (settling it)."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    if dialect == "sqlite":
        nullable = {
            row[1] for row in conn.execute("PRAGMA table_info(review_item_row)") if not row[3]
        }
        indexes = " ".join(
            row[0] or ""
            for row in conn.execute(
                "SELECT sql FROM sqlite_master WHERE type = 'index'"
                " AND tbl_name = 'review_item_row'"
            )
        )
    else:
        nullable = {
            row[0]
            for row in conn.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema = 'traust'"
                " AND table_name = 'review_item_row' AND is_nullable = 'YES'"
            )
        }
        indexes = " ".join(
            row[0]
            for row in conn.execute(
                "SELECT indexdef FROM pg_indexes WHERE schemaname = 'traust'"
                " AND tablename = 'review_item_row'"
            )
        )
    assert nullable == set()
    assert "review_item_id" in indexes


def test_0016_is_additive_so_an_unattended_upgrade_applies_it() -> None:
    for dialect in ("sqlite", "postgres"):
        [script] = [u for u in migrations.pending_upgrades(dialect, {}) if u.name == SCRIPT]
        assert script.destructive is None, dialect


def test_a_position_another_review_holds_is_a_no_op_under_do_nothing(
    store: tuple[Any, str],
) -> None:
    """The writer's retry form, ON CONFLICT (artifact_id, ordinal) DO NOTHING, returns normally
    when another review holds the position, on both dialects, so the writer reads and compares
    the stored owner; the recorded hold is unchanged."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    held = _held(conn, dialect)
    first, second = held["reviews"]
    table = _t(dialect, "review_item_row")
    conn.execute(_insert(dialect), (first, held["report"], 1))
    before = conn.execute(f"SELECT * FROM {table}").fetchall()
    conn.execute(
        _insert(dialect) + " ON CONFLICT (artifact_id, ordinal) DO NOTHING",
        (second, held["report"], 1),
    )
    assert conn.execute(f"SELECT * FROM {table}").fetchall() == before


def test_sqlite_a_reused_hold_id_is_refused_even_when_the_hold_repeats() -> None:
    """An insert that repeats the first hold's review and position but supplies the second
    hold's id is refused, never skipped as a retry: the id check comes first."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        held = _held(conn, "sqlite")
        first, second = held["reviews"]
        conn.execute(_insert("sqlite"), (first, held["report"], 1))
        conn.execute(_insert("sqlite"), (second, held["report"], 2))
        second_id = conn.execute("SELECT id FROM review_item_row WHERE ordinal = 2").fetchone()[0]
        before = conn.execute("SELECT * FROM review_item_row ORDER BY id").fetchall()
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            for verb in ("INSERT", "INSERT OR REPLACE"):
                with pytest.raises(sqlite3.IntegrityError, match="id"):
                    conn.execute(
                        f"{verb} INTO review_item_row (id, review_item_id, artifact_id, ordinal)"
                        " VALUES (?, ?, ?, 1)",
                        (second_id, first, held["report"]),
                    )
            assert conn.execute("SELECT * FROM review_item_row ORDER BY id").fetchall() == before
    finally:
        conn.close()


def test_the_hold_guards_carry_their_published_names(store: tuple[Any, str]) -> None:
    """traust-core enrolls a store by the guard triggers it finds (its 0016 sentinel), so each
    dialect's guards keep these names: on SQLite the id check (reject_conflict) and the
    held-position no-op (reject_replace) are separate triggers whose conditions never overlap,
    so their order doesn't matter."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    if dialect == "sqlite":
        names = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
                " AND tbl_name = 'review_item_row'"
            )
        }
        expected = {
            f"review_item_row_reject_{g}" for g in ("conflict", "replace", "update", "delete")
        }
    else:
        names = {
            row[0]
            for row in conn.execute(
                "SELECT tgname FROM pg_trigger"
                " WHERE tgrelid = 'traust.review_item_row'::regclass AND NOT tgisinternal"
            )
        }
        expected = {"review_item_row_reject_mutation", "review_item_row_reject_truncate"}
    assert names == expected
