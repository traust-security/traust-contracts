"""A portfolio change is audited (upgrade 0014_component_change): component_change records
who re-pointed a release's repository, the ref it took and (a first assignment aside) the ref
it replaced, as one append-only row the store never rewrites, replaces or removes."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import pytest

from traust_contracts.v1 import migrations

SCRIPT = "0014_component_change"


def _t(dialect: str, table: str) -> str:
    return table if dialect == "sqlite" else f"traust.{table}"


def _m(dialect: str) -> str:
    return "?" if dialect == "sqlite" else "%s"


def _guard(dialect: str) -> type[Exception]:
    if dialect == "sqlite":
        return sqlite3.IntegrityError
    import psycopg

    return psycopg.errors.ObjectNotInPrerequisiteState  # traust.reject_mutation()


def _check(dialect: str) -> type[Exception]:
    if dialect == "sqlite":
        return sqlite3.IntegrityError
    import psycopg

    return psycopg.errors.CheckViolation


def _portfolio(conn: Any, dialect: str) -> dict[str, Any]:
    """One product with one release, one repository with two refs."""
    m = _m(dialect)
    public = "1" if dialect == "sqlite" else "TRUE"
    conn.execute(
        f'INSERT INTO {_t(dialect, "repository")} (url, "public") VALUES ({m}, {public})',
        ("https://example.com/r1",),
    )
    repository = conn.execute(f"SELECT id FROM {_t(dialect, 'repository')}").fetchone()[0]
    refs = []
    for sha in ("a" * 40, "b" * 40):
        conn.execute(
            f"INSERT INTO {_t(dialect, 'repository_ref')} (repository_id, sha) VALUES ({m}, {m})",
            (repository, sha),
        )
        refs.append(
            conn.execute(
                f"SELECT id FROM {_t(dialect, 'repository_ref')} WHERE sha = {m}", (sha,)
            ).fetchone()[0]
        )
    conn.execute(f"INSERT INTO {_t(dialect, 'product')} (slug, name) VALUES ('p', 'Product')")
    product = conn.execute(f"SELECT id FROM {_t(dialect, 'product')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {_t(dialect, 'release')} (product_id, version) VALUES ({m}, '1.0')",
        (product,),
    )
    release = conn.execute(f"SELECT id FROM {_t(dialect, 'release')}").fetchone()[0]
    return {"release": release, "repository": repository, "refs": refs}


def _record(conn: Any, dialect: str, portfolio: dict[str, Any], *, first: bool) -> None:
    """One change taking the second ref: over the first, or as a first assignment."""
    m = _m(dialect)
    release, repository, ref_from, ref_to = (
        portfolio["release"],
        portfolio["repository"],
        *portfolio["refs"],
    )
    previous = "NULL" if first else m  # a first assignment replaced no ref
    params = [release, repository, ref_to] if first else [release, repository, ref_from, ref_to]
    conn.execute(
        f"INSERT INTO {_t(dialect, 'component_change')} (release_id, repository_id,"
        " previous_repository_ref_id, new_repository_ref_id, actor, changed_at)"
        f" VALUES ({m}, {m}, {previous}, {m}, 'human:admin', '2099-01-01T00:00:00Z')",
        params,
    )


def _replace(conn: Any, dialect: str, portfolio: dict[str, Any]) -> None:
    """INSERT OR REPLACE naming the recorded row's id: SQLite's delete-without-a-delete."""
    recorded = next(iter(conn.execute(f"SELECT id FROM {_t(dialect, 'component_change')}")))[0]
    conn.execute(
        f"INSERT OR REPLACE INTO {_t(dialect, 'component_change')} (id, release_id,"
        " repository_id, previous_repository_ref_id, new_repository_ref_id, actor,"
        " changed_at)"
        " VALUES (?, ?, ?, NULL, ?, 'human:other', '2099-01-01T00:00:00Z')",
        (recorded, portfolio["release"], portfolio["repository"], portfolio["refs"][1]),
    )


def test_the_upgrade_applies_on_a_database_at_the_previous_head(
    store: tuple[Any, str], tmp_path: Path
) -> None:
    """A store stamped through the previous head has 0014 alone pending, additive and
    undeclared destructive; a store that predates the table gets it from the script,
    guards and all."""
    conn, dialect = store
    shipped = {path.stem: path for path in migrations.upgrade_files(dialect)}
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < SCRIPT:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)  # stamp through the previous head
    assert migrations.run_upgrades(conn, dialect, root=tmp_path) == []
    change = _t(dialect, "component_change")
    # the store a pre-0014 baseline bootstrapped carries no table, so 0014 is its only path
    conn.execute(f"DROP TABLE IF EXISTS {change}")

    (upgrades / shipped[SCRIPT].name).write_bytes(shipped[SCRIPT].read_bytes())
    applied = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert [(u.name, u.destructive) for u in applied] == [(SCRIPT, None)]
    portfolio = _portfolio(conn, dialect)
    _record(conn, dialect, portfolio, first=False)
    with pytest.raises(_guard(dialect)):
        conn.execute(f"UPDATE {change} SET actor = 'human:other'")
    with pytest.raises(_guard(dialect)):
        conn.execute(f"DELETE FROM {change}")
    if dialect == "sqlite":  # REPLACE deletes the recorded row without firing delete guards
        with pytest.raises(_guard(dialect)):
            _replace(conn, dialect, portfolio)
    assert conn.execute(f"SELECT count(*) FROM {change}").fetchone()[0] == 1


def test_a_recorded_change_is_never_rewritten_replaced_or_removed(
    store: tuple[Any, str],
) -> None:
    """The audit trail is append-only: an update, a delete, (PostgreSQL) a truncate and
    (SQLite) a replacement are refused, and the recorded row stands unchanged."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    guard, m = _guard(dialect), _m(dialect)
    change = _t(dialect, "component_change")
    portfolio = _portfolio(conn, dialect)
    _record(conn, dialect, portfolio, first=False)
    with pytest.raises(guard):
        conn.execute(f"UPDATE {change} SET new_repository_ref_id = {m}", (portfolio["refs"][0],))
    with pytest.raises(guard):
        conn.execute(f"UPDATE {change} SET actor = 'human:other'")
    with pytest.raises(guard):
        conn.execute(f"DELETE FROM {change}")
    if dialect == "postgres":  # nothing references a change: only its own guard can refuse
        with pytest.raises(guard, match=r"traust\.component_change rows are append-only"):
            conn.execute(f"TRUNCATE {change}")
    if dialect == "sqlite":  # REPLACE deletes the recorded row without firing delete guards
        with pytest.raises(guard):
            _replace(conn, dialect, portfolio)
    row = conn.execute(f"SELECT actor, new_repository_ref_id FROM {change}").fetchone()
    assert tuple(row) == ("human:admin", portfolio["refs"][1])


def test_a_first_assignment_records_no_previous_ref(store: tuple[Any, str]) -> None:
    """A repository first assigned to a release replaced no ref: the row carries only the
    actor and the ref it took."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    portfolio = _portfolio(conn, dialect)
    _record(conn, dialect, portfolio, first=True)
    row = conn.execute(
        f"SELECT previous_repository_ref_id, new_repository_ref_id, actor"
        f" FROM {_t(dialect, 'component_change')}"
    ).fetchone()
    assert tuple(row) == (None, portfolio["refs"][1], "human:admin")


def test_a_repoint_to_the_same_ref_is_not_a_change(store: tuple[Any, str]) -> None:
    """A re-point naming the ref the component already has records no row; a real change,
    one to another ref, still records."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    m = _m(dialect)
    change = _t(dialect, "component_change")
    portfolio = _portfolio(conn, dialect)
    with pytest.raises(_check(dialect)):
        conn.execute(
            f"INSERT INTO {change} (release_id, repository_id, previous_repository_ref_id,"
            " new_repository_ref_id, actor, changed_at)"
            f" VALUES ({m}, {m}, {m}, {m}, 'human:admin', '2099-01-01T00:00:00Z')",
            (
                portfolio["release"],
                portfolio["repository"],
                portfolio["refs"][1],
                portfolio["refs"][1],
            ),
        )
    assert conn.execute(f"SELECT count(*) FROM {change}").fetchone()[0] == 0
    _record(conn, dialect, portfolio, first=False)
    assert conn.execute(f"SELECT count(*) FROM {change}").fetchone()[0] == 1
