"""The auto-accept stamp widened (upgrade 0016_decision_auto_accept_widening) and the declared
SQLite table rebuild that carries it: a machine not_affected or a challenged vector may now be
stamped auto_accept_tier, a person's decision still never is, and on SQLite the rebuild keeps
every decision, its rowid, every reference to it and every append-only guard - or rolls back
and refuses."""

from __future__ import annotations

import re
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
SCRIPT = "0016_decision_auto_accept_widening"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
NOW = "2099-01-01T00:00:00Z"
# a database of this run's own: never one another run (or test file) on the server uses
DATABASE = f"traust_auto_accept_{uuid.uuid4().hex[:12]}"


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
    yield from _postgres_store(request.getfixturevalue("postgres_dsn"))


@pytest.fixture
def postgres_store(postgres_dsn: str) -> Iterator[tuple[Any, str]]:
    yield from _postgres_store(postgres_dsn)


def _postgres_store(dsn: str) -> Iterator[tuple[Any, str]]:
    import psycopg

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


def _sqlite() -> sqlite3.Connection:
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    return conn


_TABLES = {
    "sqlite": {"events": "ledger_events", "layers": "ledger_layers"},
    "postgres": {"events": "traust_ledger.events", "layers": "traust_ledger.layers"},
}


def _t(dialect: str, table: str) -> str:
    if table in _TABLES[dialect]:
        return _TABLES[dialect][table]
    return table if dialect == "sqlite" else f"traust.{table}"


def _m(dialect: str) -> str:
    return "?" if dialect == "sqlite" else "%s"


def _script(dialect: str) -> Path:
    [path] = [p for p in migrations.upgrade_files(dialect) if p.stem == SCRIPT]
    return path


def _through(conn: Any, dialect: str, root: Path) -> Path:
    """Apply the shipped channel before 0016 from a channel rooted at ``root``; return its
    upgrades directory, where a test writes 0016 (or a variant of it)."""
    upgrades = root / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for path in migrations.upgrade_files(dialect):
        if path.stem < SCRIPT:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=root)
    return upgrades


def _parents(conn: Any, dialect: str) -> dict[str, Any]:
    """A repository with one commit, one finding and one assessment."""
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
        f" 'skill:example-audit', '1.0.0', '{NOW}')",
        (ref,),
    )
    return {
        "repository": repo,
        "ref": ref,
        "finding": conn.execute(f"SELECT id FROM {t('finding')}").fetchone()[0],
        "assessment": conn.execute(f"SELECT id FROM {t('assessment')}").fetchone()[0],
    }


def _decision(conn: Any, dialect: str, key: str, **columns: Any) -> Any:
    m, decision = _m(dialect), _t(dialect, "decision")
    names = ["statement_key", "occurred_at", *columns]
    conn.execute(
        f"INSERT INTO {decision} ({', '.join(names)}) VALUES ({', '.join([m] * len(names))})",
        (key, NOW, *columns.values()),
    )
    return conn.execute(f"SELECT id FROM {decision} WHERE statement_key = {m}", (key,)).fetchone()[
        0
    ]


def _populate(conn: Any, dialect: str) -> dict[str, Any]:
    """Decisions that every table referencing decision(id) points at: a review item (both of
    its references), an approver, a divergence and a ledger event, plus a restatement (the
    decision's own reference) and an unreferenced auto-accepted false positive."""
    p = _parents(conn, dialect)
    m, t = _m(dialect), (lambda name: _t(dialect, name))
    true = 1 if dialect == "sqlite" else True
    machine = _decision(
        conn,
        dialect,
        "machine",
        finding_id=p["finding"],
        assessment_id=p["assessment"],
        validity="confirmed",
    )
    person = _decision(
        conn,
        dialect,
        "person",
        finding_id=p["finding"],
        actor="human:a",
        repository_ref_id=p["ref"],
        validity="confirmed",
    )
    _decision(
        conn,
        dialect,
        "restated",
        finding_id=p["finding"],
        actor="human:b",
        repository_ref_id=p["ref"],
        restates_id=person,
        ticket="T-1",
        reason="data_error",
        rationale="the audit misread the sink",
        validity="false_positive",
    )
    _decision(
        conn,
        dialect,
        "unreferenced",
        finding_id=p["finding"],
        assessment_id=p["assessment"],
        validity="false_positive",
        auto_accept_tier=true,
    )
    if dialect == "sqlite":  # a decision far from the others' rowids: it keeps its own
        conn.execute(
            "INSERT INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
            " VALUES (1000, ?, 'far', 'machine:core', ?)",
            (p["finding"], NOW),
        )
    conn.execute(
        f"INSERT INTO {t('review_item')} (finding_id, decision_id, resolved_by_decision_id,"
        f" status) VALUES ({m}, {m}, {m}, 'accepted')",
        (p["finding"], machine, person),
    )
    conn.execute(
        f"INSERT INTO {t('decision_approver')} (decision_id, approver) VALUES ({m}, 'human:c')",
        (person,),
    )
    conn.execute(
        f"INSERT INTO {t('decision_divergence')} (decision_id, metric, reason)"
        f" VALUES ({m}, 'MAV', 'metric_absent')",
        (machine,),
    )
    conn.execute(
        f"INSERT INTO {t('layers')} (repository_id, merkle_signing_method) VALUES ({m}, 'none')",
        (p["repository"],),
    )
    layer = conn.execute(f"SELECT id FROM {t('layers')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('events')} (layer_id, decision_id, seq, event_payload)"
        f" VALUES ({m}, {m}, 0, {m})",
        (layer, machine, b"signed"),
    )
    return {**p, "machine": machine, "person": person}


def _rows(conn: Any, dialect: str) -> dict[str, list[tuple]]:
    """Every row of decision (with its rowid on SQLite) and of each table referencing it."""
    t = lambda name: _t(dialect, name)  # noqa: E731
    rowid = "rowid, " if dialect == "sqlite" else ""
    return {
        name: conn.execute(
            f"SELECT {rowid if name == 'decision' else ''}* FROM {t(name)} ORDER BY id"
        ).fetchall()
        for name in (
            "decision",
            "review_item",
            "decision_approver",
            "decision_divergence",
            "events",
        )
    }


def _objects(conn: sqlite3.Connection) -> dict[str, str]:
    """decision's authored indexes and triggers, whitespace-normalized."""
    return {
        name: " ".join(sql.split())
        for name, sql in conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE tbl_name = 'decision'"
            " AND type IN ('index', 'trigger') AND sql IS NOT NULL"
        ).fetchall()
    }


def test_the_rebuild_keeps_every_decision_and_every_reference_to_it(
    store: tuple[Any, str], tmp_path: Path
) -> None:
    """0016 on a store whose decisions are referenced by a review item, an approver, a
    divergence, a ledger event and a restatement: every row of each survives unchanged (a
    decision's rowid too), the stamp is recorded, and on SQLite enforcement is back on, no
    foreign key fails, and decision keeps its columns and every index and guard as defined."""
    conn, dialect = store
    upgrades = _through(conn, dialect, tmp_path)
    _populate(conn, dialect)
    before = _rows(conn, dialect)
    if dialect == "sqlite":
        columns = conn.execute("PRAGMA table_xinfo(decision)").fetchall()
        objects = _objects(conn)
        assert len(objects) == 10  # four indexes, six guards

    (upgrades / _script(dialect).name).write_bytes(_script(dialect).read_bytes())
    applied = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert [u.name for u in applied] == [SCRIPT]
    assert _rows(conn, dialect) == before
    assert migrations.applied_upgrades(conn, dialect)[SCRIPT] == applied[0].sha256
    if dialect == "sqlite":
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert conn.execute("PRAGMA table_xinfo(decision)").fetchall() == columns
        assert _objects(conn) == objects
        assert (
            conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE name = 'decision_new'"
            ).fetchone()[0]
            == 0
        )
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_sqlite_every_guard_still_refuses_after_the_rebuild(tmp_path: Path) -> None:
    """The rebuilt decision is as append-only as before: a change to any judged column or the
    rowid aborts, a delete aborts, a REPLACE of a recorded statement records nothing, a
    recorded id reused for another statement, a recorded rowid and a nonpositive rowid are
    refused - while the state projection still updates."""
    conn = _sqlite()
    try:
        upgrades = _through(conn, "sqlite", tmp_path)
        p = _populate(conn, "sqlite")
        (upgrades / _script("sqlite").name).write_bytes(_script("sqlite").read_bytes())
        migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        machine = p["machine"]
        before = conn.execute("SELECT rowid, * FROM decision ORDER BY id").fetchall()
        judged = [
            row[1]
            for row in conn.execute("PRAGMA table_xinfo(decision)").fetchall()
            if not row[1].startswith("folded_")
        ]
        assert len(judged) == 26
        changes = [f"{column} = 'changed' || coalesce({column}, '')" for column in judged]
        for change in [*changes, "rowid = rowid + 100000"]:
            with pytest.raises(sqlite3.IntegrityError, match="append-only"):
                conn.execute(f"UPDATE decision SET {change} WHERE id = ?", (machine,))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM decision WHERE id = ?", (machine,))
        conn.execute(
            "INSERT OR REPLACE INTO decision (finding_id, statement_key, actor, occurred_at)"
            " VALUES (?, 'machine', 'machine:other', ?)",
            (p["finding"], NOW),
        )
        with pytest.raises(sqlite3.IntegrityError, match="another statement"):
            conn.execute(
                "INSERT OR REPLACE INTO decision (id, finding_id, statement_key, actor,"
                " occurred_at) VALUES (?, ?, 'other', 'machine:core', ?)",
                (machine, p["finding"], NOW),
            )
        with pytest.raises(sqlite3.IntegrityError, match="rowid"):
            conn.execute(
                "REPLACE INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
                " VALUES (1000, ?, 'rowid', 'machine:core', ?)",
                (p["finding"], NOW),
            )
        with pytest.raises(sqlite3.IntegrityError, match="nonpositive"):
            conn.execute(
                "INSERT INTO decision (rowid, finding_id, statement_key, actor, occurred_at)"
                " VALUES (-1, ?, 'negative', 'machine:core', ?)",
                (p["finding"], NOW),
            )
        assert conn.execute("SELECT rowid, * FROM decision ORDER BY id").fetchall() == before
        conn.execute("UPDATE decision SET folded_state = 'open' WHERE id = ?", (machine,))
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            conn.execute(
                "INSERT INTO decision_approver (decision_id, approver) VALUES (?, 'human:d')",
                (str(uuid.uuid4()),),
            )
    finally:
        conn.close()


def test_postgres_the_guards_stand_and_one_named_check_replaces_the_old(
    postgres_store: tuple[Any, str], tmp_path: Path
) -> None:
    """PostgreSQL alters the CHECK in place: the guards are untouched and still refuse an
    update of a judged column, a delete and a truncate, and exactly one CHECK reads
    auto_accept_tier afterwards - the named, widened one."""
    import psycopg

    conn, dialect = postgres_store
    upgrades = _through(conn, dialect, tmp_path)
    p = _populate(conn, dialect)
    (upgrades / _script(dialect).name).write_bytes(_script(dialect).read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)
    guard = psycopg.errors.ObjectNotInPrerequisiteState
    for change in ("validity = 'false_positive'", "auto_accept_tier = TRUE"):
        with pytest.raises(guard):
            conn.execute(f"UPDATE traust.decision SET {change} WHERE id = %s", (p["machine"],))
    with pytest.raises(guard):
        conn.execute("DELETE FROM traust.decision WHERE id = %s", (p["machine"],))
    with pytest.raises(guard):
        conn.execute("TRUNCATE traust.decision CASCADE")
    conn.execute("UPDATE traust.decision SET folded_state = 'open' WHERE id = %s", (p["machine"],))
    checks = conn.execute(
        "SELECT c.conname FROM pg_constraint AS c JOIN pg_attribute AS a"
        " ON a.attrelid = c.conrelid AND a.attname = 'auto_accept_tier'"
        " WHERE c.conrelid = 'traust.decision'::regclass AND c.contype = 'c'"
        " AND a.attnum = ANY (c.conkey)"
    ).fetchall()
    assert checks == [("chk_decision_auto_accept_tier",)]


def test_the_widened_rule_admits_a_machine_not_affected_and_a_challenged_vector(
    store: tuple[Any, str], tmp_path: Path
) -> None:
    """After 0016 an assessment's not_affected, false_positive or challenged-vector decision
    may carry the stamp; one with any other validity and no vector, one with no answer at all,
    and every person's decision still may not."""
    conn, dialect = store
    upgrades = _through(conn, dialect, tmp_path)
    p = _parents(conn, dialect)
    true = 1 if dialect == "sqlite" else True
    stamped = {"finding_id": p["finding"], "auto_accept_tier": true}
    machine = {**stamped, "assessment_id": p["assessment"]}
    person = {**stamped, "actor": "human:a", "repository_ref_id": p["ref"]}
    if dialect == "sqlite":
        refused: type[Exception] = sqlite3.IntegrityError
    else:
        import psycopg

        refused = psycopg.errors.CheckViolation
    with pytest.raises(refused):  # the old rule, before the upgrade
        _decision(conn, dialect, "early", validity="not_affected", **machine)

    (upgrades / _script(dialect).name).write_bytes(_script(dialect).read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)

    _decision(conn, dialect, "fp", validity="false_positive", **machine)
    _decision(conn, dialect, "na", validity="not_affected", **machine)
    _decision(conn, dialect, "vector", challenged_cvss_vector=VECTOR, **machine)
    _decision(
        conn,
        dialect,
        "vector-confirmed",
        validity="confirmed",
        challenged_cvss_vector=VECTOR,
        **machine,
    )
    for key, columns in (
        ("confirmed", {"validity": "confirmed", **machine}),
        ("no-answer", machine),
        ("person-na", {"validity": "not_affected", **person}),
        ("person-fp", {"validity": "false_positive", **person}),
        ("person-vector", {"challenged_cvss_vector": VECTOR, **person}),
    ):
        with pytest.raises(refused):
            _decision(conn, dialect, key, **columns)


def _variant(upgrades: Path, edit: tuple[str, str]) -> None:
    """Write 0016 with one edit: a rebuild that breaks what the runner checks."""
    old, new = edit
    sql = _script("sqlite").read_text(encoding="utf-8")
    assert sql.count(old) == 1, old
    (upgrades / _script("sqlite").name).write_text(sql.replace(old, new), encoding="utf-8")


@pytest.mark.parametrize(
    ("edit", "refusal"),
    [
        # the copy leaves out decisions other tables reference: their references now dangle
        (
            ("FROM decision;", "FROM decision WHERE statement_key NOT IN ('machine', 'person');"),
            "fail a foreign key",
        ),
        # the copy leaves out a decision nothing references: only the count tells
        (
            ("FROM decision;", "FROM decision WHERE statement_key <> 'unreferenced';"),
            "where it held",
        ),
        # a guard is not recreated
        (
            (
                "CREATE TRIGGER decision_reject_delete\nBEFORE DELETE ON decision BEGIN\n"
                "  SELECT RAISE(ABORT, 'decision rows are append-only');\nEND;\n",
                "",
            ),
            "trigger decision_reject_delete",
        ),
        # an index is not recreated
        (
            ("CREATE INDEX idx_decision_occurred\n    ON decision (occurred_at);\n", ""),
            "index idx_decision_occurred",
        ),
    ],
)
@pytest.mark.parametrize("enforced", [True, False])
def test_a_failed_rebuild_check_rolls_back_and_refuses(
    tmp_path: Path, edit: tuple[str, str], refusal: str, enforced: bool
) -> None:
    """A rebuild that would leave a dangling reference, lose a row or drop an index or guard
    rolls back whole: no stamp, the old table, rows and guards as they were, no decision_new,
    and the connection's own enforcement setting back - checked whether it was on or off."""
    conn = _sqlite()
    try:
        upgrades = _through(conn, "sqlite", tmp_path)
        _populate(conn, "sqlite")
        conn.execute(f"PRAGMA foreign_keys = {'ON' if enforced else 'OFF'}")
        before = _rows(conn, "sqlite")
        table = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'decision'").fetchone()
        objects = _objects(conn)
        _variant(upgrades, edit)

        with pytest.raises(migrations.MigrationError, match=refusal):
            migrations.run_upgrades(conn, "sqlite", root=tmp_path)

        assert SCRIPT not in migrations.applied_upgrades(conn, "sqlite")
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == int(enforced)
        assert _rows(conn, "sqlite") == before
        assert (
            conn.execute("SELECT sql FROM sqlite_master WHERE name = 'decision'").fetchone()
            == table
        )
        assert _objects(conn) == objects
        assert (
            conn.execute(
                "SELECT count(*) FROM sqlite_master WHERE name = 'decision_new'"
            ).fetchone()[0]
            == 0
        )
        assert conn.in_transaction is False
    finally:
        conn.close()


def test_a_rebuild_inside_an_open_transaction_refuses(tmp_path: Path) -> None:
    """SQLite ignores PRAGMA foreign_keys inside a transaction, so a rebuild there could never
    turn enforcement off: the runner refuses instead of running the script."""
    conn = _sqlite()
    try:
        upgrades = _through(conn, "sqlite", tmp_path)
        (upgrades / _script("sqlite").name).write_bytes(_script("sqlite").read_bytes())
        conn.execute("BEGIN")
        with pytest.raises(migrations.MigrationError, match="inside a transaction"):
            migrations.run_upgrades(conn, "sqlite", root=tmp_path)
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert SCRIPT not in migrations.applied_upgrades(conn, "sqlite")
    finally:
        conn.close()


def test_a_rebuild_already_stamped_under_the_lock_is_a_no_op() -> None:
    """A concurrent open that applied the rebuild first leaves nothing to do: the runner
    re-reads the stamps once it holds the write lock and copies nothing."""
    conn = _sqlite()
    try:
        migrations.run_upgrades(conn, "sqlite")
        [upgrade] = [u for u in migrations.pending_upgrades("sqlite", {}) if u.name == SCRIPT]
        table = conn.execute("SELECT sql FROM sqlite_master WHERE name = 'decision'").fetchone()
        assert migrations._apply_sqlite_rebuild(conn, upgrade, "decision") is False
        assert (
            conn.execute("SELECT sql FROM sqlite_master WHERE name = 'decision'").fetchone()
            == table
        )
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        conn.close()


def _channel_of(tmp_path: Path, dialect: str, body: str) -> Path:
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    (upgrades / "0001_rebuild.sql").write_text(body, encoding="utf-8")
    return tmp_path


REBUILD = (
    "-- destructive: rebuild repository\n"
    "-- sqlite-rebuild: repository\n"
    "CREATE TABLE repository_new (id TEXT);\n"
    "DROP TABLE repository_new;\n"
)


@pytest.mark.parametrize(
    ("body", "refusal"),
    [
        (
            REBUILD.replace("-- destructive: rebuild repository\n", "").replace(
                "DROP TABLE repository_new;\n", ""
            ),
            "without a declared reason",
        ),
        (REBUILD + "-- sqlite-rebuild: finding\n", "once, naming one table"),
        (REBUILD.replace("repository\nCREATE", "Repository;\nCREATE"), "naming one table"),
        ("PRAGMA foreign_keys = OFF;\n", "runner owns enforcement"),
        ("SELECT 1;\npragma main.foreign_keys=0;\n", "runner owns enforcement"),
    ],
)
def test_the_loader_holds_a_rebuild_to_its_declaration(
    tmp_path: Path, body: str, refusal: str
) -> None:
    """A rebuild names one table, once, and declares its destructive work; no script sets
    foreign-key enforcement itself."""
    root = _channel_of(tmp_path, "sqlite", body)
    with pytest.raises(migrations.MigrationError, match=refusal):
        migrations.pending_upgrades("sqlite", {}, root=root)


def test_postgres_ignores_the_rebuild_line(tmp_path: Path) -> None:
    root = _channel_of(tmp_path, "postgres", REBUILD)
    [upgrade] = migrations.pending_upgrades("postgres", {}, root=root)
    assert upgrade.sqlite_rebuild is None
    [shipped] = [u for u in migrations.pending_upgrades("sqlite", {}) if u.name == SCRIPT]
    assert shipped.sqlite_rebuild == "decision"
    assert shipped.destructive


def test_the_shipped_rebuild_recreates_what_the_channel_left_on_decision(tmp_path: Path) -> None:
    """0016's indexes and guards are the ones the baseline and 0013 define, word for word:
    every CREATE INDEX / CREATE TRIGGER on decision in the script matches the object a store
    at 0015 carries."""
    conn = _sqlite()
    try:
        _through(conn, "sqlite", tmp_path)
        live = _objects(conn)
    finally:
        conn.close()
    script = migrations._load_upgrade("sqlite", _script("sqlite"))
    authored = {}
    for statement in script.statements:
        code = "\n".join(
            line for line in statement.splitlines() if not line.lstrip().startswith("--")
        )
        match = re.match(r"\s*CREATE (?:INDEX|TRIGGER) (\w+)", code)
        if match:
            authored[match.group(1)] = " ".join(code.split()).rstrip(";").strip()
    assert authored == live
