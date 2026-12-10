"""advisory and advisory_package are append-only (upgrade 0012_advisory_append_only): the
store refuses a rewrite of an alias's canonical advisory, a removed package link and a
truncate, while traust-core's only write - get_or_add, an INSERT ... ON CONFLICT DO NOTHING -
still records a new row and leaves a recorded one alone."""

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
SCRIPT = "0012_advisory_append_only"
# a database of this run's own: never one another run (or test file) on the server uses
DATABASE = f"traust_advisory_guards_{uuid.uuid4().hex[:12]}"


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


def _guard(dialect: str) -> type[Exception]:
    if dialect == "sqlite":
        return sqlite3.IntegrityError
    import psycopg

    return psycopg.errors.ObjectNotInPrerequisiteState  # traust.reject_mutation()


def _feed(conn: Any, dialect: str) -> dict[str, Any]:
    """A canonical advisory, an alias pointing at it, a second canonical, and a package link."""
    m, t = _m(dialect), (lambda name: _t(dialect, name))
    for identifier, alias_of in (
        ("GHSA-aaaa-bbbb-cccc", None),
        ("CVE-2099-0001", "GHSA-aaaa-bbbb-cccc"),
        ("CVE-2099-0002", None),
    ):
        canonical = (
            None
            if alias_of is None
            else conn.execute(
                f"SELECT id FROM {t('advisory')} WHERE identifier = {m}", (alias_of,)
            ).fetchone()[0]
        )
        conn.execute(
            f"INSERT INTO {t('advisory')} (identifier, alias_of_id) VALUES ({m}, {m})",
            (identifier, canonical),
        )
    ids = {
        row[0]: row[1]
        for row in conn.execute(f"SELECT identifier, id FROM {t('advisory')}").fetchall()
    }
    conn.execute(f"INSERT INTO {t('package')} (ecosystem, name) VALUES ('npm', 'example-lib')")
    package = conn.execute(f"SELECT id FROM {t('package')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('advisory_package')} (advisory_id, package_id) VALUES ({m}, {m})",
        (ids["GHSA-aaaa-bbbb-cccc"], package),
    )
    return {**ids, "package": package}


def _triggers(conn: Any, table: str) -> set[str]:
    return {
        row[0]
        for row in conn.execute(
            "SELECT tgname FROM pg_trigger WHERE tgrelid = %s::regclass AND NOT tgisinternal",
            (f"traust.{table}",),
        )
    }


def _refused(conn: Any, error: type[Exception], statement: str, params: tuple = ()) -> None:
    with pytest.raises(error):  # both stores autocommit: a refusal poisons nothing
        conn.execute(statement, params)


def test_an_existing_feed_keeps_its_rows_when_the_guards_land(
    store: tuple[Any, str], tmp_path: Path
) -> None:
    """0012 on a store that already holds advisories and package links changes no row."""
    conn, dialect = store
    shipped = {path.stem: path for path in migrations.upgrade_files(dialect)}
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < SCRIPT:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)
    _feed(conn, dialect)
    tables = ("advisory", "advisory_package")
    before = {
        name: conn.execute(f"SELECT * FROM {_t(dialect, name)}").fetchall() for name in tables
    }

    (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())
    applied = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert [(u.name, u.destructive) for u in applied] == [(SCRIPT, None)]
    for name, rows in before.items():
        assert conn.execute(f"SELECT * FROM {_t(dialect, name)}").fetchall() == rows, name


def test_an_alias_never_moves_to_another_canonical_advisory(store: tuple[Any, str]) -> None:
    """The rewrite a later feed would make (an alias re-pointed, a canonical renamed or given
    a publication date) is refused, and so is removing an advisory."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    m, advisory, guard = _m(dialect), _t(dialect, "advisory"), _guard(dialect)
    feed = _feed(conn, dialect)
    _refused(
        conn,
        guard,
        f"UPDATE {advisory} SET alias_of_id = {m} WHERE identifier = 'CVE-2099-0001'",
        (feed["CVE-2099-0002"],),
    )
    _refused(
        conn, guard, f"UPDATE {advisory} SET identifier = 'CVE-2099-0003' WHERE alias_of_id IS NULL"
    )
    _refused(conn, guard, f"UPDATE {advisory} SET published_at = '2099-01-01T00:00:00Z'")
    _refused(conn, guard, f"DELETE FROM {advisory} WHERE identifier = 'CVE-2099-0002'")
    if dialect == "postgres":  # the named table's guard fires before any the cascade reaches
        with pytest.raises(guard, match=r"traust\.advisory rows are append-only"):
            conn.execute(f"TRUNCATE {advisory} CASCADE")
        assert "advisory_reject_truncate" in _triggers(conn, "advisory")
    canonical = conn.execute(
        f"SELECT alias_of_id FROM {advisory} WHERE identifier = 'CVE-2099-0001'"
    ).fetchone()[0]
    assert canonical == feed["GHSA-aaaa-bbbb-cccc"]


def test_a_package_link_is_never_removed_or_moved(store: tuple[Any, str]) -> None:
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    m, links, guard = _m(dialect), _t(dialect, "advisory_package"), _guard(dialect)
    feed = _feed(conn, dialect)
    _refused(conn, guard, f"DELETE FROM {links}")
    _refused(conn, guard, f"UPDATE {links} SET advisory_id = {m}", (feed["CVE-2099-0002"],))
    if dialect == "postgres":  # nothing references a link: only its own guard can refuse
        with pytest.raises(guard, match=r"traust\.advisory_package rows are append-only"):
            conn.execute(f"TRUNCATE {links}")
        assert "advisory_package_reject_truncate" in _triggers(conn, "advisory_package")
    assert conn.execute(f"SELECT count(*) FROM {links}").fetchone()[0] == 1


def test_get_or_add_still_records_a_new_row_and_leaves_a_recorded_one(
    store: tuple[Any, str],
) -> None:
    """traust-core's only write: an insert that does nothing on a conflict. A new advisory and
    link are recorded; a retry of a recorded one is a no-op that changes nothing, and the
    recorded row still refuses an update."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    m, advisory, links = _m(dialect), _t(dialect, "advisory"), _t(dialect, "advisory_package")
    feed = _feed(conn, dialect)
    before = conn.execute(f"SELECT * FROM {advisory} ORDER BY identifier").fetchall()
    add_advisory = (
        f"INSERT INTO {advisory} (identifier) VALUES ({m}) ON CONFLICT (identifier) DO NOTHING"
    )
    conn.execute(add_advisory, ("CVE-2099-0001",))  # recorded: nothing happens
    assert conn.execute(f"SELECT * FROM {advisory} ORDER BY identifier").fetchall() == before
    conn.execute(add_advisory, ("CVE-2099-0004",))  # new: recorded
    add_link = (
        f"INSERT INTO {links} (advisory_id, package_id) VALUES ({m}, {m})"
        " ON CONFLICT (advisory_id, package_id) DO NOTHING"
    )
    conn.execute(add_link, (feed["GHSA-aaaa-bbbb-cccc"], feed["package"]))  # recorded
    conn.execute(add_link, (feed["CVE-2099-0002"], feed["package"]))  # new
    assert conn.execute(f"SELECT count(*) FROM {advisory}").fetchone()[0] == 4
    assert conn.execute(f"SELECT count(*) FROM {links}").fetchone()[0] == 2
    _refused(
        conn,
        _guard(dialect),
        f"UPDATE {advisory} SET published_at = '2099-01-01T00:00:00Z' WHERE identifier = {m}",
        ("CVE-2099-0004",),
    )


def test_sqlite_replace_never_rewrites_a_recorded_row() -> None:
    """SQLite's REPLACE conflict policy deletes the conflicting row without firing its delete
    guard (unless recursive triggers are on), so an insert that conflicts with a recorded row
    records nothing, whatever its conflict clause: the recorded row stands."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        feed = _feed(conn, "sqlite")
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            before = {
                table: conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()
                for table in ("advisory", "advisory_package")
            }
            conn.execute(  # re-point an alias by replacement
                "INSERT OR REPLACE INTO advisory (identifier, alias_of_id) VALUES (?, ?)",
                ("CVE-2099-0001", feed["CVE-2099-0002"]),
            )
            conn.execute(
                "REPLACE INTO advisory_package (advisory_id, package_id) VALUES (?, ?)",
                (feed["GHSA-aaaa-bbbb-cccc"], feed["package"]),
            )
            conn.execute(  # a plain duplicate is a no-op too, as DO NOTHING would make it
                "INSERT INTO advisory (identifier) VALUES ('CVE-2099-0002')"
            )
            for table, rows in before.items():
                assert conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall() == rows
        conn.execute("INSERT OR REPLACE INTO advisory (identifier) VALUES ('CVE-2099-0005')")
        assert conn.execute("SELECT count(*) FROM advisory").fetchone()[0] == 4  # a new row
    finally:
        conn.close()


def test_sqlite_replace_on_the_hidden_rowid_is_refused() -> None:
    """A replacement keyed only on SQLite's hidden rowid (the writer names a recorded row's
    rowid) would delete that row without firing its delete guard; it is refused, with
    recursive triggers off and on, and the recorded rows stand. A writer that names no rowid,
    or an unused one, still records its row."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        feed = _feed(conn, "sqlite")
        conn.execute("INSERT INTO package (ecosystem, name) VALUES ('npm', 'other-lib')")
        other = conn.execute("SELECT id FROM package WHERE name = 'other-lib'").fetchone()[0]
        taken = conn.execute("SELECT rowid FROM advisory WHERE identifier = 'CVE-2099-0002'")
        advisory_rowid = taken.fetchone()[0]
        link_rowid = conn.execute("SELECT rowid FROM advisory_package").fetchone()[0]
        for recursive in ("OFF", "ON"):
            conn.execute(f"PRAGMA recursive_triggers = {recursive}")
            before = {
                table: conn.execute(f"SELECT rowid, * FROM {table} ORDER BY id").fetchall()
                for table in ("advisory", "advisory_package")
            }
            with pytest.raises(sqlite3.IntegrityError, match="rowid"):
                conn.execute(
                    "INSERT OR REPLACE INTO advisory (rowid, identifier) VALUES (?, ?)",
                    (advisory_rowid, f"CVE-2099-01{recursive}"),
                )
            with pytest.raises(sqlite3.IntegrityError, match="rowid"):
                conn.execute(
                    "REPLACE INTO advisory_package (rowid, advisory_id, package_id)"
                    " VALUES (?, ?, ?)",
                    (link_rowid, feed["CVE-2099-0002"], other),
                )
            for table, rows in before.items():
                assert conn.execute(f"SELECT rowid, * FROM {table} ORDER BY id").fetchall() == rows
        conn.execute("INSERT INTO advisory (rowid, identifier) VALUES (1000, 'CVE-2099-0006')")
        conn.execute(
            "INSERT INTO advisory_package (advisory_id, package_id) VALUES (?, ?)",
            (feed["CVE-2099-0002"], other),
        )
        assert conn.execute("SELECT count(*) FROM advisory").fetchone()[0] == 4
        assert conn.execute("SELECT count(*) FROM advisory_package").fetchone()[0] == 2
    finally:
        conn.close()


NONPOSITIVE = (-1, 0, -5)


def _link_values(conn: Any, feed: dict[str, Any]) -> tuple[Any, Any]:
    conn.execute("INSERT INTO package (ecosystem, name) VALUES ('npm', 'other-lib')")
    other = conn.execute("SELECT id FROM package WHERE name = 'other-lib'").fetchone()[0]
    return feed["CVE-2099-0002"], other


@pytest.mark.parametrize("rowid", NONPOSITIVE)
def test_sqlite_no_row_is_ever_placed_at_a_nonpositive_rowid(rowid: int) -> None:
    """SQLite hands a BEFORE INSERT trigger rowid -1 when the writer names none, so a guard
    can't compare a nonpositive rowid. None is ever recorded instead: an insert or replacement
    that names one is refused, so every recorded row has a positive rowid, which the replace
    guard compares. Ordinary inserts and get_or_add keep working."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        feed = _feed(conn, "sqlite")
        advisory, package = _link_values(conn, feed)
        before = {
            table: conn.execute(f"SELECT rowid, * FROM {table} ORDER BY id").fetchall()
            for table in ("advisory", "advisory_package")
        }
        for verb in ("INSERT", "INSERT OR REPLACE", "REPLACE"):
            with pytest.raises(sqlite3.IntegrityError, match="rowid"):
                conn.execute(
                    f"{verb} INTO advisory (rowid, identifier) VALUES (?, 'CVE-2099-0011')",
                    (rowid,),
                )
            with pytest.raises(sqlite3.IntegrityError, match="rowid"):
                conn.execute(
                    f"{verb} INTO advisory_package (rowid, advisory_id, package_id)"
                    " VALUES (?, ?, ?)",
                    (rowid, advisory, package),
                )
        for table, rows in before.items():
            assert conn.execute(f"SELECT rowid, * FROM {table} ORDER BY id").fetchall() == rows
        conn.execute(
            "INSERT INTO advisory (identifier) VALUES ('CVE-2099-0012')"
            " ON CONFLICT (identifier) DO NOTHING"
        )
        conn.execute(
            "INSERT INTO advisory_package (advisory_id, package_id) VALUES (?, ?)",
            (advisory, package),
        )
        assert conn.execute("SELECT min(rowid) FROM advisory").fetchone()[0] > 0
        assert conn.execute("SELECT count(*) FROM advisory_package").fetchone()[0] == 2
    finally:
        conn.close()


@pytest.mark.parametrize("table", ["advisory", "advisory_package"])
@pytest.mark.parametrize("rowid", NONPOSITIVE)
def test_sqlite_0012_refuses_a_store_holding_a_nonpositive_rowid(
    table: str, rowid: int, tmp_path: Path
) -> None:
    """A store whose table already holds a row at a nonpositive rowid would leave that row
    outside the replace guard, so 0012 refuses to apply there, stamps nothing and changes no
    row; once the row is moved to a positive rowid (its declared id and every reference to it
    unchanged), 0012 applies."""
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
        _feed(conn, "sqlite")
        target = conn.execute(f"SELECT max(rowid) FROM {table}").fetchone()[0]
        conn.execute(f"UPDATE {table} SET rowid = ? WHERE rowid = ?", (rowid, target))
        before = conn.execute(f"SELECT rowid, * FROM {table} ORDER BY id").fetchall()
        (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())

        with pytest.raises(migrations.MigrationError, match=SCRIPT):
            migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        stamped = {row[0] for row in conn.execute("SELECT name FROM db_upgrade")}
        assert SCRIPT not in stamped
        assert conn.execute(f"SELECT rowid, * FROM {table} ORDER BY id").fetchall() == before

        conn.execute(f"UPDATE {table} SET rowid = ? WHERE rowid = ?", (target + 100, rowid))
        assert [u.name for u in migrations.run_upgrades(conn, "sqlite", root=tmp_path)] == [SCRIPT]
    finally:
        conn.close()


def test_sqlite_conflicting_inserts_record_nothing_and_new_ones_record() -> None:
    """Against a recorded row: ON CONFLICT DO NOTHING, INSERT OR REPLACE and REPLACE INTO all
    record nothing and raise nothing (a trigger can't tell one conflict clause from another,
    so a replacement is skipped like a retry, never applied); a plain insert of a new row is
    recorded."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        feed = _feed(conn, "sqlite")
        before = conn.execute("SELECT rowid, * FROM advisory ORDER BY id").fetchall()
        alias = ("CVE-2099-0001", feed["CVE-2099-0002"])  # would re-point the alias
        for statement in (
            "INSERT INTO advisory (identifier, alias_of_id) VALUES (?, ?)"
            " ON CONFLICT (identifier) DO NOTHING",
            "INSERT OR REPLACE INTO advisory (identifier, alias_of_id) VALUES (?, ?)",
            "REPLACE INTO advisory (identifier, alias_of_id) VALUES (?, ?)",
        ):
            conn.execute(statement, alias)
            assert conn.execute("SELECT rowid, * FROM advisory ORDER BY id").fetchall() == before
        conn.execute("INSERT INTO advisory (identifier) VALUES ('CVE-2099-0010')")
        assert conn.execute("SELECT count(*) FROM advisory").fetchone()[0] == 4
    finally:
        conn.close()


def test_0012_is_additive_so_an_unattended_upgrade_applies_it() -> None:
    """Adding a guard drops nothing: the script declares no destructive work."""
    for dialect in ("sqlite", "postgres"):
        [script] = [u for u in migrations.pending_upgrades(dialect, {}) if u.name == SCRIPT]
        assert script.destructive is None, dialect
