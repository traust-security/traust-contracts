"""The upgrade runner's declared SQLite table rebuild ('-- sqlite-rebuild: <table>').

SQLite widens a CHECK only by rebuilding the table, and dropping a referenced table needs
foreign-key enforcement off, which SQLite changes only outside a transaction. The runner turns
enforcement off, applies the script and its stamp in one transaction, and commits only when no
foreign key fails and the table keeps its rows, columns, indexes and triggers; then it restores
the connection's own setting. Everything here runs on a throwaway table (widget) in each test's
own channel: no shipped upgrade rebuilds a table yet.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from traust_contracts.v1 import migrations

# a database of this run's own: never one another run (or test file) on the server uses
DATABASE = f"traust_sqlite_rebuild_{uuid.uuid4().hex[:12]}"
REBUILD = "0002_widget_level_widening"

WIDGET_SQLITE = """\
-- a throwaway table with a CHECK to widen, an index, append-only guards, and a table that
-- references it
CREATE TABLE widget (
    id TEXT NOT NULL,
    level TEXT NOT NULL CHECK (level IN ('low', 'high')),
    note TEXT,
    PRIMARY KEY (id)
);

CREATE TABLE widget_ref (
    id TEXT NOT NULL PRIMARY KEY,
    widget_id TEXT NOT NULL REFERENCES widget(id) ON DELETE RESTRICT
);

{objects}
"""

INDEX = "CREATE INDEX idx_widget_level ON widget (level);\n"
UPDATE_GUARD = (
    "CREATE TRIGGER widget_reject_update\nBEFORE UPDATE ON widget BEGIN\n"
    "  SELECT RAISE(ABORT, 'widget rows are append-only');\nEND;\n"
)
DELETE_GUARD = (
    "CREATE TRIGGER widget_reject_delete\nBEFORE DELETE ON widget BEGIN\n"
    "  SELECT RAISE(ABORT, 'widget rows are append-only');\nEND;\n"
)


def _rebuild_sqlite(
    *,
    copied: str = "",
    note: bool = True,
    objects: tuple[str, ...] = (INDEX, UPDATE_GUARD, DELETE_GUARD),
    header: str = "-- sqlite-rebuild: widget\n",
) -> str:
    """The widening as a declared rebuild; each keyword breaks one thing the runner checks."""
    columns = "id, level, note" if note else "id, level"
    return (
        "-- destructive: rebuild widget to widen its level CHECK\n"
        f"{header}"
        "CREATE TABLE widget_new (\n"
        "    id TEXT NOT NULL,\n"
        "    level TEXT NOT NULL CHECK (level IN ('low', 'high', 'critical')),\n"
        + ("    note TEXT,\n" if note else "")
        + "    PRIMARY KEY (id)\n);\n\n"
        f"INSERT INTO widget_new (rowid, {columns}) SELECT rowid, {columns} FROM widget"
        f"{copied};\n\n"
        "DROP TABLE widget;\n\n"
        "ALTER TABLE widget_new RENAME TO widget;\n\n" + "\n".join(objects)
    )


WIDGET_POSTGRES = """\
CREATE FUNCTION widget_reject_mutation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'widget rows are append-only';
END
$$;

CREATE TABLE widget (
    id TEXT NOT NULL PRIMARY KEY,
    level TEXT NOT NULL CONSTRAINT widget_level_check CHECK (level IN ('low', 'high')),
    note TEXT
);

CREATE TABLE widget_ref (
    id TEXT NOT NULL PRIMARY KEY,
    widget_id TEXT NOT NULL REFERENCES widget(id) ON DELETE RESTRICT
);

CREATE TRIGGER widget_reject_mutation
BEFORE UPDATE OR DELETE ON widget
FOR EACH ROW EXECUTE FUNCTION widget_reject_mutation();
"""

# PostgreSQL widens the CHECK in place, inside the usual transaction; the line is ignored
REBUILD_POSTGRES = """\
-- destructive: replace widget's level CHECK
-- sqlite-rebuild: widget
ALTER TABLE widget DROP CONSTRAINT widget_level_check;
ALTER TABLE widget ADD CONSTRAINT widget_level_check
    CHECK (level IN ('low', 'high', 'critical'));
"""


def _channel(root: Path, dialect: str, scripts: dict[str, str]) -> Path:
    upgrades = root / dialect / "upgrades"
    upgrades.mkdir(parents=True, exist_ok=True)
    for name, body in scripts.items():
        (upgrades / f"{name}.sql").write_text(body, encoding="utf-8")
    return root


def _sqlite() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _widgets(conn: sqlite3.Connection, root: Path) -> None:
    """Apply 0001 (the widget tables) and record widgets, one far from the others' rowids,
    with references to two of them."""
    widget = WIDGET_SQLITE.format(objects=INDEX + UPDATE_GUARD + DELETE_GUARD)
    _channel(root, "sqlite", {"0001_widget": widget})
    migrations.run_upgrades(conn, "sqlite", root=root)
    conn.executemany(
        "INSERT INTO widget (rowid, id, level, note) VALUES (?, ?, ?, ?)",
        [(1, "w1", "low", "a"), (2, "w2", "high", None), (1000, "w3", "low", "c")],
    )
    conn.executemany(
        "INSERT INTO widget_ref (id, widget_id) VALUES (?, ?)", [("r1", "w1"), ("r2", "w2")]
    )


def _table_sql(conn: sqlite3.Connection, name: str = "widget") -> Any:
    return conn.execute("SELECT sql FROM sqlite_master WHERE name = ?", (name,)).fetchone()


def _state(conn: sqlite3.Connection) -> dict[str, Any]:
    return {
        "widget": conn.execute("SELECT rowid, * FROM widget ORDER BY id").fetchall(),
        "widget_ref": conn.execute("SELECT * FROM widget_ref ORDER BY id").fetchall(),
        "columns": conn.execute("PRAGMA table_xinfo(widget)").fetchall(),
        "objects": {
            name: " ".join(sql.split())
            for name, sql in conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE tbl_name = 'widget'"
                " AND type IN ('index', 'trigger') AND sql IS NOT NULL"
            ).fetchall()
        },
    }


def test_a_declared_rebuild_widens_a_referenced_table_and_keeps_everything_it_had(
    tmp_path: Path,
) -> None:
    """A rebuild of a table another table references (ON DELETE RESTRICT) applies: every row
    keeps its rowid, every reference still resolves, the columns, index and guards are as they
    were, the stamp is recorded, enforcement is back on, and the widened CHECK admits the new
    value while the guards still refuse a change."""
    conn = _sqlite()
    try:
        _widgets(conn, tmp_path)
        before = _state(conn)
        _channel(tmp_path, "sqlite", {REBUILD: _rebuild_sqlite()})

        applied = migrations.run_upgrades(conn, "sqlite", root=tmp_path)

        assert [u.name for u in applied] == [REBUILD]
        assert applied[0].sqlite_rebuild == "widget"
        assert migrations.applied_upgrades(conn, "sqlite")[REBUILD] == applied[0].sha256
        assert _state(conn) == before
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert not _table_sql(conn, "widget_new")
        conn.execute("INSERT INTO widget (id, level) VALUES ('w4', 'critical')")
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            conn.execute("INSERT INTO widget (id, level) VALUES ('w5', 'unknown')")
        for statement in ("UPDATE widget SET note = 'x'", "DELETE FROM widget"):
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute(statement)
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            conn.execute("INSERT INTO widget_ref (id, widget_id) VALUES ('r9', 'missing')")
        assert migrations.run_upgrades(conn, "sqlite", root=tmp_path) == []
    finally:
        conn.close()


@pytest.mark.parametrize(
    ("script", "refusal"),
    [
        # the copy leaves out a widget another table references: the reference dangles
        (_rebuild_sqlite(copied=" WHERE id <> 'w1'"), "fail a foreign key"),
        # the copy leaves out a widget nothing references: only the count tells
        (_rebuild_sqlite(copied=" WHERE id <> 'w3'"), "where it held 3"),
        # a column is not carried across
        (_rebuild_sqlite(note=False), "without note"),
        # a guard is not recreated
        (_rebuild_sqlite(objects=(INDEX, UPDATE_GUARD)), "trigger widget_reject_delete"),
        # the index is not recreated
        (_rebuild_sqlite(objects=(UPDATE_GUARD, DELETE_GUARD)), "index idx_widget_level"),
    ],
)
@pytest.mark.parametrize("enforced", [True, False])
def test_a_failed_rebuild_check_rolls_back_and_refuses(
    tmp_path: Path, script: str, refusal: str, enforced: bool
) -> None:
    """A rebuild that would leave a dangling reference, lose a row or a column, or drop an
    index or guard rolls back whole: no stamp, the old table and rows as they were, no
    widget_new, and the connection's own enforcement setting back - the checks run whether it
    was on or off."""
    conn = _sqlite()
    try:
        _widgets(conn, tmp_path)
        conn.execute(f"PRAGMA foreign_keys = {'ON' if enforced else 'OFF'}")
        before = _state(conn)
        table = _table_sql(conn)
        _channel(tmp_path, "sqlite", {REBUILD: script})

        with pytest.raises(migrations.MigrationError, match=refusal):
            migrations.run_upgrades(conn, "sqlite", root=tmp_path)

        assert REBUILD not in migrations.applied_upgrades(conn, "sqlite")
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == int(enforced)
        assert _state(conn) == before
        assert _table_sql(conn) == table
        assert not _table_sql(conn, "widget_new")
        assert conn.in_transaction is False
    finally:
        conn.close()


def test_a_rebuild_inside_an_open_transaction_refuses(tmp_path: Path) -> None:
    """SQLite ignores PRAGMA foreign_keys inside a transaction, so a rebuild there could never
    turn enforcement off: the runner refuses instead of running the script."""
    conn = _sqlite()
    try:
        _widgets(conn, tmp_path)
        _channel(tmp_path, "sqlite", {REBUILD: _rebuild_sqlite()})
        conn.execute("BEGIN")
        with pytest.raises(migrations.MigrationError, match="inside a transaction"):
            migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert REBUILD not in migrations.applied_upgrades(conn, "sqlite")
    finally:
        conn.close()


def test_a_rebuild_already_stamped_under_the_lock_is_a_no_op(tmp_path: Path) -> None:
    """A concurrent open that applied the rebuild first leaves nothing to do: the runner
    re-reads the stamps once it holds the write lock and copies nothing."""
    conn = _sqlite()
    try:
        _widgets(conn, tmp_path)
        _channel(tmp_path, "sqlite", {REBUILD: _rebuild_sqlite()})
        migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        [upgrade] = migrations._upgrades_with_state("sqlite", {}, root=tmp_path)[1][1:]
        table = _table_sql(conn)
        assert migrations._apply_sqlite_rebuild(conn, upgrade, "widget") is False
        assert _table_sql(conn) == table
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        conn.close()


@pytest.mark.parametrize(
    ("body", "refusal"),
    [
        (
            "-- sqlite-rebuild: widget\nCREATE TABLE widget_new (id TEXT);\n",
            "without a declared reason",
        ),
        (_rebuild_sqlite() + "-- sqlite-rebuild: widget_ref\n", "once, naming one table"),
        (_rebuild_sqlite(header="-- sqlite-rebuild: Widget;\n"), "naming one table"),
        (_rebuild_sqlite(header="-- sqlite-rebuild:\n"), "naming one table"),
        ("PRAGMA foreign_keys = OFF;\n", "runner owns enforcement"),
        ("SELECT 1;\npragma main.foreign_keys=0;\n", "runner owns enforcement"),
    ],
)
def test_the_loader_holds_a_rebuild_to_its_declaration(
    tmp_path: Path, body: str, refusal: str
) -> None:
    """A rebuild names one table, once, and declares its destructive work; no script sets
    foreign-key enforcement itself."""
    root = _channel(tmp_path, "sqlite", {"0001_rebuild": body})
    with pytest.raises(migrations.MigrationError, match=refusal):
        migrations.pending_upgrades("sqlite", {}, root=root)


def test_the_shipped_channel_declares_no_rebuild() -> None:
    """The mechanism ships ahead of its first consumer: no shipped script rebuilds a table."""
    for dialect in ("sqlite", "postgres"):
        assert all(u.sqlite_rebuild is None for u in migrations.pending_upgrades(dialect, {}))


@pytest.fixture
def postgres(postgres_dsn: str) -> Iterator[Any]:
    import psycopg

    with psycopg.connect(postgres_dsn, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {DATABASE}")
    try:
        conn = psycopg.connect(postgres_dsn, autocommit=True, dbname=DATABASE)
        try:
            yield conn
        finally:
            conn.close()
    finally:
        with psycopg.connect(postgres_dsn, autocommit=True) as admin:
            admin.execute(f"DROP DATABASE IF EXISTS {DATABASE}")


def test_postgres_ignores_the_line_and_applies_in_its_usual_transaction(
    postgres: Any, tmp_path: Path
) -> None:
    """PostgreSQL alters a CHECK in place: the same paired script applies inside the usual
    transaction, rows and guards stand, and the widened CHECK admits the new value."""
    import psycopg

    root = _channel(tmp_path, "postgres", {"0001_widget": WIDGET_POSTGRES})
    migrations.run_upgrades(postgres, "postgres", root=root)
    postgres.execute("INSERT INTO widget (id, level) VALUES ('w1', 'low')")
    postgres.execute("INSERT INTO widget_ref (id, widget_id) VALUES ('r1', 'w1')")
    _channel(root, "postgres", {REBUILD: REBUILD_POSTGRES})

    [applied] = migrations.run_upgrades(postgres, "postgres", root=root)

    assert applied.name == REBUILD
    assert applied.sqlite_rebuild is None
    assert applied.destructive
    assert postgres.execute("SELECT id, level FROM widget").fetchall() == [("w1", "low")]
    postgres.execute("INSERT INTO widget (id, level) VALUES ('w2', 'critical')")
    with pytest.raises(psycopg.errors.CheckViolation):
        postgres.execute("INSERT INTO widget (id, level) VALUES ('w3', 'unknown')")
    with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
        postgres.execute("DELETE FROM widget WHERE id = 'w1'")
