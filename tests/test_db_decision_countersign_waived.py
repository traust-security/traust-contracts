"""A waived countersign on its decision (upgrade 0016_decision_countersign_waived): an
assessment's not_affected, or an assessment's challenged vector, that stands without a person's
countersign is stamped when it is written - never on an actor's decision, never on any other
verdict, and fixed at insert like every judged column. auto_accept_tier stays the
false-positive stamp."""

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
SCRIPT = "0016_decision_countersign_waived"
VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:L"
# a database of this run's own: never one another run (or test file) on the server uses
DATABASE = f"traust_countersign_waived_{uuid.uuid4().hex[:12]}"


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


_TABLES = {
    "sqlite": {"ledger_layers": "ledger_layers", "ledger_events": "ledger_events"},
    "postgres": {"ledger_layers": "traust_ledger.layers", "ledger_events": "traust_ledger.events"},
}


def _t(dialect: str, table: str) -> str:
    if table in _TABLES[dialect]:
        return _TABLES[dialect][table]
    return table if dialect == "sqlite" else f"traust.{table}"


def _m(dialect: str) -> str:
    return "?" if dialect == "sqlite" else "%s"


def _errors(dialect: str) -> tuple[type[Exception], type[Exception]]:
    """(a CHECK refusal, the append-only guard's refusal)."""
    if dialect == "sqlite":
        return sqlite3.IntegrityError, sqlite3.IntegrityError
    import psycopg

    return psycopg.errors.CheckViolation, psycopg.errors.ObjectNotInPrerequisiteState


def _through(conn: Any, dialect: str, tmp_path: Path, last: str) -> Path:
    """Apply the shipped channel through ``last``; returns the tmp upgrades directory."""
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for path in migrations.upgrade_files(dialect):
        if path.stem <= last:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)
    return upgrades


def _parents(conn: Any, dialect: str) -> tuple[Any, Any, Any, Any]:
    """A repository, a finding, a commit and an assessment of it: (repo, finding, ref,
    assessment)."""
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
    finding = conn.execute(f"SELECT id FROM {t('finding')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('repository_ref')} (repository_id, sha) VALUES ({m}, {m})",
        (repo, "c" * 40),
    )
    ref = conn.execute(f"SELECT id FROM {t('repository_ref')}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {t('assessment')} (repository_ref_id, kind, status, assessor,"
        f" assessor_version, occurred_at) VALUES ({m}, 'triage', 'completed',"
        " 'skill:example-triage', '1.0.0', '2099-01-01T00:00:00Z')",
        (ref,),
    )
    assessment = conn.execute(f"SELECT id FROM {t('assessment')}").fetchone()[0]
    return repo, finding, ref, assessment


def _decide(
    conn: Any,
    dialect: str,
    finding: Any,
    key: str,
    *,
    assessment: Any = None,
    actor: str | None = None,
    validity: str | None = None,
    vector: str | None = None,
    waived: bool | None = None,
    auto_accept: bool = False,
) -> Any:
    """Insert one decision (countersign_waived omitted when ``waived`` is None); its id."""
    m, decision = _m(dialect), _t(dialect, "decision")
    columns = [
        "finding_id",
        "statement_key",
        "assessment_id",
        "actor",
        "validity",
        "challenged_cvss_vector",
        "auto_accept_tier",
        "occurred_at",
    ]
    values: list[Any] = [finding, key, assessment, actor, validity, vector, auto_accept]
    values.append("2099-01-01T00:00:00Z")
    if waived is not None:
        columns.append("countersign_waived")
        values.append(waived)
    conn.execute(
        f"INSERT INTO {decision} ({', '.join(columns)}) VALUES ({', '.join([m] * len(columns))})",
        tuple(values),
    )
    return conn.execute(f"SELECT id FROM {decision} WHERE statement_key = {m}", (key,)).fetchone()[
        0
    ]


def _waived(conn: Any, dialect: str) -> list[tuple[str, bool]]:
    rows = conn.execute(
        f"SELECT statement_key, countersign_waived FROM {_t(dialect, 'decision')}"
        " ORDER BY statement_key"
    ).fetchall()
    return [(key, bool(waived)) for key, waived in rows]


def test_an_existing_decision_keeps_its_row_and_is_not_waived(
    store: tuple[Any, str], tmp_path: Path
) -> None:
    """0016 on a populated store, with review items and ledger events referencing its
    decisions (the references that keep SQLite from rebuilding decision): every decision
    survives with no waiver, every referencing row survives, and the script declares its
    guard recreation as destructive work."""
    conn, dialect = store
    m, t = _m(dialect), (lambda name: _t(dialect, name))
    upgrades = _through(conn, dialect, tmp_path, "0015_dependency_replacement")
    repo, finding, _, assessment = _parents(conn, dialect)
    machine = _decide(
        conn, dialect, finding, "k-machine", assessment=assessment, validity="not_affected"
    )
    human = _decide(conn, dialect, finding, "k-human", actor="human:a", validity="confirmed")
    conn.execute(
        f"INSERT INTO {t('review_item')} (finding_id, decision_id, resolved_by_decision_id,"
        f" reason, status) VALUES ({m}, {m}, {m}, 'countersign', 'accepted')",
        (finding, machine, human),
    )
    conn.execute(
        f"INSERT INTO {t('ledger_layers')} (repository_id, merkle_signing_method)"
        f" VALUES ({m}, 'none')",
        (repo,),
    )
    layer = conn.execute(f"SELECT id FROM {t('ledger_layers')}").fetchone()[0]
    for seq, decision in enumerate((machine, human)):
        conn.execute(
            f"INSERT INTO {t('ledger_events')} (layer_id, decision_id, seq, event_payload)"
            f" VALUES ({m}, {m}, {m}, {m})",
            (layer, decision, seq, b"payload"),
        )
    referencing = ("review_item", "ledger_events")
    before = conn.execute(f"SELECT * FROM {t('decision')} ORDER BY id").fetchall()
    kept = {name: conn.execute(f"SELECT * FROM {t(name)}").fetchall() for name in referencing}

    script = next(p for p in migrations.upgrade_files(dialect) if p.stem == SCRIPT)
    (upgrades / script.name).write_bytes(script.read_bytes())
    [applied] = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert applied.name == SCRIPT
    assert applied.destructive is not None and "guard" in applied.destructive
    after = conn.execute(f"SELECT * FROM {t('decision')} ORDER BY id").fetchall()
    assert [tuple(row[: len(before[0])]) for row in after] == [tuple(r) for r in before]
    assert _waived(conn, dialect) == [("k-human", False), ("k-machine", False)]
    for name in referencing:
        assert conn.execute(f"SELECT * FROM {t(name)}").fetchall() == kept[name], name


def test_a_fresh_bootstrap_records_no_waiver_unless_one_is_written(
    store: tuple[Any, str],
) -> None:
    conn, dialect = store
    assert SCRIPT in [u.name for u in migrations.run_upgrades(conn, dialect)]
    _, finding, _, assessment = _parents(conn, dialect)
    _decide(conn, dialect, finding, "k-plain", assessment=assessment, validity="not_affected")
    _decide(
        conn,
        dialect,
        finding,
        "k-waived",
        assessment=assessment,
        validity="not_affected",
        waived=True,
    )
    assert _waived(conn, dialect) == [("k-plain", False), ("k-waived", True)]


def test_a_waiver_stands_only_on_an_assessments_not_affected_or_challenged_vector(
    store: tuple[Any, str],
) -> None:
    """Accepted: an assessment's waived not_affected, and an assessment's waived challenged
    vector (with or without a validity). Refused: a waiver on a false_positive (auto_accept_tier
    is that stamp), on an actor's decision, and on a decision with neither condition."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    refused, _ = _errors(dialect)
    _, finding, _, assessment = _parents(conn, dialect)
    by_assessment = {"assessment": assessment}
    by_actor = {"actor": "human:a"}

    _decide(conn, dialect, finding, "a-na", validity="not_affected", waived=True, **by_assessment)
    _decide(conn, dialect, finding, "a-vec", vector=VECTOR, waived=True, **by_assessment)
    _decide(
        conn,
        dialect,
        finding,
        "a-vec-confirmed",
        validity="confirmed",
        vector=VECTOR,
        waived=True,
        **by_assessment,
    )
    assert _waived(conn, dialect) == [("a-na", True), ("a-vec", True), ("a-vec-confirmed", True)]

    keys = itertools.count()
    for who, validity, vector in (
        (by_assessment, "false_positive", None),  # the false-positive stamp is auto_accept_tier
        (by_actor, "not_affected", None),  # a person's decision needs no waiver
        (by_actor, None, VECTOR),
        (by_actor, "false_positive", None),
        (by_assessment, "confirmed", None),  # neither condition
        (by_assessment, None, None),
    ):
        with pytest.raises(refused):  # both stores autocommit: a refusal poisons nothing
            _decide(
                conn,
                dialect,
                finding,
                f"r{next(keys)}",
                validity=validity,
                vector=vector,
                waived=True,
                **who,
            )
    assert len(_waived(conn, dialect)) == 3


def test_auto_accept_tier_stays_the_false_positive_stamp(store: tuple[Any, str]) -> None:
    """0016 leaves the decision's own auto-accept CHECK as it was: an assessment's
    false_positive only, so a not_affected still records its waiver on countersign_waived."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    refused, _ = _errors(dialect)
    _, finding, _, assessment = _parents(conn, dialect)
    _decide(
        conn,
        dialect,
        finding,
        "fp",
        assessment=assessment,
        validity="false_positive",
        auto_accept=True,
    )
    for key, validity, vector in (("na", "not_affected", None), ("vec", None, VECTOR)):
        with pytest.raises(refused):
            _decide(
                conn,
                dialect,
                finding,
                key,
                assessment=assessment,
                validity=validity,
                vector=vector,
                auto_accept=True,
            )
    assert _waived(conn, dialect) == [("fp", False)]


def test_a_waiver_is_fixed_at_insert(store: tuple[Any, str]) -> None:
    """The append-only guard covers the waiver: stamping an eligible decision after insert,
    or clearing a recorded waiver, aborts. The state projection still updates."""
    conn, dialect = store
    migrations.run_upgrades(conn, dialect)
    _, guard = _errors(dialect)
    m, decision = _m(dialect), _t(dialect, "decision")
    _, finding, _, assessment = _parents(conn, dialect)
    _decide(
        conn,
        dialect,
        finding,
        "waived",
        assessment=assessment,
        validity="not_affected",
        waived=True,
    )
    _decide(conn, dialect, finding, "plain", assessment=assessment, validity="not_affected")

    for key, value in (("plain", True), ("waived", False)):
        with pytest.raises(guard):
            conn.execute(
                f"UPDATE {decision} SET countersign_waived = {m} WHERE statement_key = {m}",
                (value, key),
            )
    conn.execute(f"UPDATE {decision} SET folded_state = 'open' WHERE statement_key = 'waived'")
    assert _waived(conn, dialect) == [("plain", False), ("waived", True)]


def test_sqlite_the_recreated_guard_still_compares_the_rowid() -> None:
    """0016 recreates SQLite's update guard; it still compares the hidden rowid (0013), so
    UPDATE OR REPLACE can't trade a recorded decision's rowid for another's."""
    conn = bootstrap_namespaces_sqlite(*MODULES)
    conn.isolation_level = None
    try:
        migrations.run_upgrades(conn, "sqlite")
        _, finding, _, assessment = _parents(conn, "sqlite")
        a = _decide(conn, "sqlite", finding, "a", assessment=assessment, validity="not_affected")
        b = _decide(conn, "sqlite", finding, "b", actor="human:a", validity="confirmed")
        rowid_a, rowid_b = (
            conn.execute("SELECT rowid FROM decision WHERE id = ?", (d,)).fetchone()[0]
            for d in (a, b)
        )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE decision SET rowid = ? WHERE rowid = ?", (rowid_b + 10, rowid_b))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "UPDATE OR REPLACE decision SET rowid = ? WHERE rowid = ?", (rowid_a, rowid_b)
            )
        assert conn.execute("SELECT count(*) FROM decision").fetchone()[0] == 2
    finally:
        conn.close()
