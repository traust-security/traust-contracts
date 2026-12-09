"""The upgrade channel: ordered, hash-stamped, additive, data-preserving.

Rules a bad change could break: scripts run in filename order, whole, once;
a changed or removed script is refused rather than re-run; a dry run plans
without touching the database; and an applied upgrade never loses a row.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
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
    "0010_finding_package",
    "0011_report_row_binding",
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


def _through(conn: Any, dialect: str, tmp_path: Path, last: str) -> tuple[Path, Path]:
    """Apply the shipped channel before ``last``; return its upgrades dir and ``last``."""
    shipped = {path.stem: path for path in migrations.upgrade_files(dialect)}
    script = shipped[last]
    upgrades = tmp_path / dialect / "upgrades"
    upgrades.mkdir(parents=True)
    for name, path in shipped.items():
        if name < script.stem:
            (upgrades / path.name).write_bytes(path.read_bytes())
    migrations.run_upgrades(conn, dialect, root=tmp_path)
    return upgrades, script


def _names(dialect: str) -> dict[str, str]:
    if dialect == "sqlite":
        return {
            "finding": "finding",
            "repository": "repository",
            "package": "package",
            "advisory": "advisory",
            "artifact": "artifact",
            "review_item": "review_item",
            "report_row_binding": "report_row_binding",
            "mark": "?",
            "true": "1",
            "false": "0",
        }
    return {
        "finding": "traust.finding",
        "repository": "traust.repository",
        "package": "traust.package",
        "advisory": "traust.advisory",
        "artifact": "traust.artifact",
        "review_item": "traust.review_item",
        "report_row_binding": "traust.report_row_binding",
        "mark": "%s",
        "true": "TRUE",
        "false": "FALSE",
    }


def test_an_existing_finding_keeps_its_row_and_names_no_package_until_core_records_one(
    store: tuple[Any, str, type[Exception]], tmp_path: Path
) -> None:
    """0010 on a store that already holds findings: every row survives unchanged, records no
    package and no package URL, and is not a fork (its identity was minted as an import)."""
    conn, dialect, _ = store
    n = _names(dialect)
    upgrades, script = _through(conn, dialect, tmp_path, "0010_finding_package")
    conn.execute(
        f"INSERT INTO {n['repository']} (url, public) VALUES ({n['mark']}, {n['true']})",
        ("https://example.com/r1",),
    )
    repo = conn.execute(f"SELECT id FROM {n['repository']}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {n['finding']} (repository_id, fingerprint_algo, fingerprint, title)"
        f" VALUES ({n['mark']}, 'sha256', 'a1', 't')",
        (repo,),
    )
    before = conn.execute(f"SELECT * FROM {n['finding']}").fetchall()

    (upgrades / script.name).write_bytes(script.read_bytes())
    applied = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert [u.name for u in applied] == ["0010_finding_package"]
    after = conn.execute(f"SELECT * FROM {n['finding']}").fetchall()
    assert [row[:-3] for row in after] == before
    assert [tuple(row[-3:]) for row in after] == [(None, None, False)]


def test_a_fork_and_an_import_of_one_package_are_two_findings_naming_it(
    store: tuple[Any, str, type[Exception]],
) -> None:
    """A finding records its package (the one package row per ecosystem and name) and, where
    known, its package URL; the fork marker tells a fork's finding from the import's."""
    conn, dialect, error = store
    n = _names(dialect)
    migrations.run_upgrades(conn, dialect)
    mark = n["mark"]
    conn.execute(
        f"INSERT INTO {n['repository']} (url, public) VALUES ({mark}, {n['true']})",
        ("https://example.com/r1",),
    )
    repo = conn.execute(f"SELECT id FROM {n['repository']}").fetchone()[0]
    conn.execute(f"INSERT INTO {n['advisory']} (identifier) VALUES ('CVE-2026-0101')")
    advisory = conn.execute(f"SELECT id FROM {n['advisory']}").fetchone()[0]
    conn.execute(f"INSERT INTO {n['package']} (ecosystem, name) VALUES ('npm', 'example-lib')")
    package = conn.execute(f"SELECT id FROM {n['package']}").fetchone()[0]
    insert = (
        f"INSERT INTO {n['finding']} (repository_id, advisory_id, advisory_match,"
        " fingerprint_algo, fingerprint, title, package_id, purl, fork)"
        f" VALUES ({mark}, {mark}, 'confirmed', 'exposure-v1', {mark}, 't', {mark}, {mark}, {{}})"
    )
    conn.execute(
        insert.format(n["false"]), (repo, advisory, "import", package, "pkg:npm/example-lib")
    )
    conn.execute(insert.format(n["true"]), (repo, advisory, "fork", package, None))
    rows = conn.execute(
        f"SELECT fingerprint, package_id, purl, fork FROM {n['finding']} ORDER BY fingerprint"
    ).fetchall()
    assert [tuple(row) for row in rows] == [
        ("fork", package, None, True),
        ("import", package, "pkg:npm/example-lib", False),
    ]

    def refused(statement: str, params: tuple) -> None:
        with pytest.raises(error):  # both stores autocommit: a refusal poisons nothing
            conn.execute(statement, params)

    other = "00000000-0000-4000-8000-000000000000"
    refused(insert.format(n["false"]), (repo, advisory, "k1", other, None))  # a stored package
    refused(insert.format(n["false"]), (repo, advisory, "k2", package, ""))  # a URL, not ''
    for i, blank in enumerate((" ", "\t", " pkg:npm/example-lib", "pkg:npm/example lib")):
        refused(insert.format(n["false"]), (repo, advisory, f"w{i}", package, blank))
    refused(insert.format(n["false"]), (repo, advisory, "k3", None, "pkg:npm/example-lib"))
    refused(insert.format(n["true"]), (repo, advisory, "k4", None, None))  # a fork of a package
    refused(insert.format("NULL"), (repo, advisory, "k5", package, None))  # stated either way
    if dialect == "sqlite":
        refused(insert.format("2"), (repo, advisory, "k6", package, None))


def test_a_package_backfill_writes_the_row_once_and_keeps_the_writers_stamp(
    store: tuple[Any, str, type[Exception]],
) -> None:
    """The package, URL and fork marker are set at insert; no touch trigger watches them, so
    a writer setting them on an existing row (a backfill) stamps updated_at itself, in the
    same statement, and no trigger writes the row again."""
    conn, dialect, _ = store
    n = _names(dialect)
    migrations.run_upgrades(conn, dialect)
    mark = n["mark"]
    conn.execute(
        f"INSERT INTO {n['repository']} (url, public) VALUES ({mark}, {n['true']})",
        ("https://example.com/r1",),
    )
    repo = conn.execute(f"SELECT id FROM {n['repository']}").fetchone()[0]
    conn.execute(f"INSERT INTO {n['package']} (ecosystem, name) VALUES ('npm', 'example-lib')")
    package = conn.execute(f"SELECT id FROM {n['package']}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {n['finding']} (repository_id, fingerprint_algo, fingerprint, title,"
        f" updated_at) VALUES ({mark}, 'sha256', 'a1', 't', '2026-01-01T00:00:00Z')",
        (repo,),
    )

    def updated_at() -> str:
        return str(conn.execute(f"SELECT updated_at FROM {n['finding']}").fetchone()[0])

    if dialect == "sqlite":
        triggers = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'finding'"
            )
        }
    else:
        triggers = {
            row[0]
            for row in conn.execute(
                "SELECT tgname FROM pg_trigger"
                " WHERE tgrelid = 'traust.finding'::regclass AND NOT tgisinternal"
            )
        }
    assert triggers == {"finding_touch"}
    stamped = updated_at()
    fork = True if dialect == "postgres" else 1
    conn.execute(
        f"UPDATE {n['finding']} SET package_id = {mark}, purl = {mark}, fork = {mark}",
        (package, "pkg:npm/example-lib", fork),
    )
    assert updated_at() == stamped  # no trigger stamped it: the writer owns the stamp
    conn.execute(
        f"UPDATE {n['finding']} SET purl = {mark}, updated_at = '2026-02-01T00:00:00Z'",
        ("pkg:npm/example-lib?arch=noarch",),
    )
    assert updated_at().startswith("2026-02-01")


def test_0010_is_additive_so_an_unattended_upgrade_applies_it() -> None:
    """Core applies a pending script declaring destructive work only when an operator
    acknowledges it; 0010 declares none, so a rollout's seed job opens the store."""
    for dialect in ("sqlite", "postgres"):
        pending = migrations.pending_upgrades(dialect, {})
        [script] = [u for u in pending if u.name == "0010_finding_package"]
        assert script.destructive is None, dialect


def test_a_package_delete_reads_its_findings_through_an_index(
    store: tuple[Any, str, type[Exception]],
) -> None:
    conn, dialect, _ = store
    migrations.run_upgrades(conn, dialect)
    if dialect == "sqlite":
        rows = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_finding_package'"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT indexdef FROM pg_indexes WHERE schemaname = 'traust'"
            " AND indexname = 'idx_finding_package'"
        ).fetchall()
    [(definition,)] = rows
    assert "package_id" in definition and "IS NOT NULL" in definition


def _report_store(conn: Any, n: dict[str, str]) -> tuple[Any, Any, Any, Any]:
    """A repository's report artifact, two findings and a rebaseline review on the first."""
    mark = n["mark"]
    conn.execute(
        f"INSERT INTO {n['repository']} (url, public) VALUES ({mark}, {n['true']})",
        ("https://example.com/r1",),
    )
    repo = conn.execute(f"SELECT id FROM {n['repository']}").fetchone()[0]
    for fingerprint in ("a1", "a2"):
        conn.execute(
            f"INSERT INTO {n['finding']} (repository_id, fingerprint_algo, fingerprint, title)"
            f" VALUES ({mark}, 'sha256', {mark}, 't')",
            (repo, fingerprint),
        )
    first, second = (
        row[0]
        for row in conn.execute(f"SELECT id FROM {n['finding']} ORDER BY fingerprint").fetchall()
    )
    conn.execute(
        f"INSERT INTO {n['artifact']} (digest, kind, uri) VALUES ({mark}, 'report', 'file:///r')",
        ("b" * 64,),
    )
    artifact = conn.execute(f"SELECT id FROM {n['artifact']}").fetchone()[0]
    conn.execute(
        f"INSERT INTO {n['review_item']} (finding_id, reason, status)"
        f" VALUES ({mark}, 'rebaseline_mapping', 'pending')",
        (first,),
    )
    review = conn.execute(f"SELECT id FROM {n['review_item']}").fetchone()[0]
    return artifact, first, second, review


def test_an_existing_report_keeps_its_row_and_has_no_bindings_until_core_records_them(
    store: tuple[Any, str, type[Exception]], tmp_path: Path
) -> None:
    """0011 on a store that already holds a report: its artifact and findings survive
    unchanged, and its rows have no binding (core reads a report recorded before as it did)."""
    conn, dialect, _ = store
    n = _names(dialect)
    upgrades, script = _through(conn, dialect, tmp_path, "0011_report_row_binding")
    _report_store(conn, n)
    before = {
        table: conn.execute(f"SELECT * FROM {n[table]}").fetchall()
        for table in ("artifact", "finding", "review_item")
    }

    (upgrades / script.name).write_bytes(script.read_bytes())
    applied = migrations.run_upgrades(conn, dialect, root=tmp_path)

    assert [u.name for u in applied] == ["0011_report_row_binding"]
    for table, rows in before.items():
        assert conn.execute(f"SELECT * FROM {n[table]}").fetchall() == rows, table
    assert conn.execute(f"SELECT count(*) FROM {n['report_row_binding']}").fetchone()[0] == 0


def test_a_report_row_is_bound_once_and_a_held_row_once_settled(
    store: tuple[Any, str, type[Exception]],
) -> None:
    """Each row of a report (its artifact and position) names the finding intake admitted it
    as, or the rebaseline review holding it. The one change a row takes is a held row's
    finding, set once: no row moves to another finding, position, report or review, none
    is deleted, and two rows sharing a position are refused."""
    conn, dialect, error = store
    n = _names(dialect)
    migrations.run_upgrades(conn, dialect)
    mark, table = n["mark"], n["report_row_binding"]
    artifact, first, second, review = _report_store(conn, n)
    insert = (
        f"INSERT INTO {table} (artifact_id, ordinal, finding_id, review_item_id)"
        f" VALUES ({mark}, {mark}, {mark}, {mark})"
    )
    conn.execute(insert, (artifact, 0, second, None))  # admitted
    conn.execute(insert, (artifact, 1, None, review))  # held for its review
    conn.execute(insert, (artifact, 2, second, None))  # two rows may name one finding

    def refused(statement: str, params: tuple = (), *, by: type[Exception] = error) -> None:
        with pytest.raises(by):  # both stores autocommit: a refusal poisons nothing
            conn.execute(statement, params)

    if dialect == "sqlite":
        guard: type[Exception] = error
    else:
        import psycopg

        guard = psycopg.errors.ObjectNotInPrerequisiteState  # traust.reject_mutation()
    other = "00000000-0000-4000-8000-000000000000"
    refused(insert, (artifact, 0, first, None))  # one binding per row
    refused(insert, (artifact, 3, None, None))  # bound or held
    refused(insert, (artifact, -1, first, None))  # a position in the findings array
    refused(insert, (other, 3, first, None))  # a stored artifact
    refused(insert, (artifact, 3, other, None))  # a stored finding
    refused(insert, (artifact, 3, None, other))  # a stored review
    if dialect == "sqlite":
        refused(insert, (artifact, "third", first, None))  # an integer, never text
        refused(insert, (artifact, 3.5, first, None))
        refused(
            f"INSERT OR REPLACE INTO {table} (artifact_id, ordinal, finding_id)"
            f" VALUES ({mark}, 0, {mark})",
            (artifact, first),
            by=guard,
        )

    refused(insert, (artifact, 3, first, review))  # admitted or held at insert, never both
    count = f"SELECT count(*) FROM {table}"
    for retry in (insert, insert + " ON CONFLICT (artifact_id, ordinal) DO NOTHING"):
        conn.execute(retry, (artifact, 0, second, None))  # an identical retry records nothing
        conn.execute(retry, (artifact, 1, None, review))
        refused(retry, (artifact, 0, first, None))  # another finding for the row: refused
    if dialect == "sqlite":  # an identical replacement keeps the recorded row
        kept = conn.execute(f"SELECT id FROM {table} WHERE ordinal = 0").fetchone()[0]
        conn.execute(
            f"INSERT OR REPLACE INTO {table} (artifact_id, ordinal, finding_id)"
            f" VALUES ({mark}, 0, {mark})",
            (artifact, second),
        )
        assert conn.execute(f"SELECT id FROM {table} WHERE ordinal = 0").fetchone()[0] == kept
    assert conn.execute(count).fetchone()[0] == 3

    held = f"UPDATE {table} SET finding_id = {mark} WHERE ordinal = 1"
    conn.execute(held, (first,))  # settled: the held row takes its finding once
    for statement, params in (
        (held, (second,)),  # never another finding
        (f"UPDATE {table} SET finding_id = NULL WHERE ordinal = 1", ()),
        (f"UPDATE {table} SET finding_id = {mark} WHERE ordinal = 0", (first,)),
        (f"UPDATE {table} SET ordinal = 7 WHERE ordinal = 0", ()),
        (f"UPDATE {table} SET review_item_id = {mark} WHERE ordinal = 0", (review,)),
        (f"UPDATE {table} SET review_item_id = NULL WHERE ordinal = 1", ()),
        (f"DELETE FROM {table}", ()),
    ):
        refused(statement, params, by=guard)
    if dialect == "postgres":
        refused(f"TRUNCATE {table}", by=guard)
    rows = conn.execute(
        f"SELECT ordinal, finding_id, review_item_id FROM {table} ORDER BY ordinal"
    ).fetchall()
    assert [tuple(row) for row in rows] == [
        (0, second, None),
        (1, first, review),
        (2, second, None),
    ]


def test_only_a_report_or_a_vuln_scan_has_bound_rows(
    store: tuple[Any, str, type[Exception]],
) -> None:
    """A row is a row of a document whose findings intake admits one by one and a review can
    hold: a report's or a vuln scan's, never another artifact's, bound or held."""
    conn, dialect, error = store
    n = _names(dialect)
    migrations.run_upgrades(conn, dialect)
    mark, table = n["mark"], n["report_row_binding"]
    _, finding, _, review = _report_store(conn, n)
    artifacts = {}
    for n_, kind in enumerate(("vuln-findings", "code-facts", "adapter-result")):
        conn.execute(
            f"INSERT INTO {n['artifact']} (digest, kind, uri) VALUES ({mark}, {mark}, 'file:///o')",
            (f"{n_}" * 64, kind),
        )
        artifacts[kind] = conn.execute(
            f"SELECT id FROM {n['artifact']} WHERE kind = {mark}", (kind,)
        ).fetchone()[0]
    insert = (
        f"INSERT INTO {table} (artifact_id, ordinal, finding_id, review_item_id)"
        f" VALUES ({mark}, {mark}, {mark}, {mark})"
    )
    conn.execute(insert, (artifacts["vuln-findings"], 0, finding, None))
    conn.execute(insert, (artifacts["vuln-findings"], 1, None, review))
    for kind in ("code-facts", "adapter-result"):
        for row in ((artifacts[kind], 0, finding, None), (artifacts[kind], 1, None, review)):
            with pytest.raises(error):
                conn.execute(insert, row)
    assert conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 2


def test_sqlite_rows_have_no_rowid_a_replacement_could_reuse() -> None:
    """With a rowid, INSERT OR REPLACE naming an existing rowid but a fresh id and position
    would delete the recorded row without firing the delete guard. The table has none."""
    conn = _sqlite()
    n = _names("sqlite")
    migrations.run_upgrades(conn, "sqlite")
    artifact, finding, other, _ = _report_store(conn, n)
    conn.execute(
        "INSERT INTO report_row_binding (artifact_id, ordinal, finding_id) VALUES (?, 0, ?)",
        (artifact, finding),
    )
    before = conn.execute("SELECT * FROM report_row_binding").fetchall()
    (definition,) = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'report_row_binding'"
    ).fetchone()
    assert definition.rstrip().endswith("WITHOUT ROWID")
    with pytest.raises(sqlite3.OperationalError):  # no rowid to name
        conn.execute(
            "INSERT OR REPLACE INTO report_row_binding (rowid, id, artifact_id, ordinal,"
            " finding_id) VALUES (1, ?, ?, 5, ?)",
            ("00000000-0000-4000-8000-000000000001", artifact, other),
        )
    assert conn.execute("SELECT * FROM report_row_binding").fetchall() == before


def _second(postgres_dsn: str) -> Any:
    import psycopg

    return psycopg.connect(postgres_dsn, autocommit=True, dbname="traust_migrations_test")


def _racing(conn: Any, statement: str, params: tuple) -> tuple[Any, list[BaseException | None]]:
    """Run ``statement`` on ``conn`` in a thread; its outcome lands in the returned list."""
    import threading

    import psycopg

    outcome: list[BaseException | None] = []

    def run() -> None:
        try:
            conn.execute(statement, params)
            outcome.append(None)
        except psycopg.Error as e:
            outcome.append(e)

    racer = threading.Thread(target=run)
    racer.start()
    return racer, outcome


def test_postgres_writers_racing_one_row_compare_against_the_committed_winner(
    postgres_dsn: str,
) -> None:
    """Two transactions insert one report position before either commits. The second waits on
    the report's artifact, then reads what the first committed: an identical retry records
    nothing, and another finding is refused, even with ON CONFLICT DO NOTHING. A stricter
    isolation, whose snapshot could miss the winner, is refused rather than trusted."""
    import psycopg

    stores = _postgres_store(postgres_dsn)
    conn, dialect, _ = next(stores)
    other = _second(postgres_dsn)
    try:
        migrations.run_upgrades(conn, dialect)
        artifact, first, second, _ = _report_store(conn, _names(dialect))
        insert = (
            "INSERT INTO traust.report_row_binding (artifact_id, ordinal, finding_id)"
            " VALUES (%s, %s, %s)"
        )
        for ordinal, finding, clause, refused in (
            (0, first, "", False),  # an identical retry
            (1, second, " ON CONFLICT DO NOTHING", True),  # a disagreement
        ):
            conn.execute("BEGIN")
            conn.execute(insert, (artifact, ordinal, first))
            racer, outcome = _racing(other, insert + clause, (artifact, ordinal, finding))
            racer.join(0.5)
            assert racer.is_alive(), "the second writer waits on the report's artifact"
            conn.execute("COMMIT")
            racer.join(10)
            [result] = outcome
            if refused:
                assert isinstance(result, psycopg.errors.UniqueViolation)
            else:
                assert result is None
        rows = conn.execute(
            "SELECT ordinal, finding_id FROM traust.report_row_binding ORDER BY ordinal"
        ).fetchall()
        assert [tuple(r) for r in rows] == [(0, first), (1, first)]
        # the first writer's artifact and its row, both uncommitted: nothing to serialize on,
        # so the second writer is refused at once, never a silent no-op after the first commits
        conn.execute("BEGIN")
        conn.execute(
            "INSERT INTO traust.artifact (id, digest, kind, uri)"
            " VALUES ('00000000-0000-4000-8000-0000000000aa', %s, 'report', 'file:///n')",
            ("c" * 64,),
        )
        conn.execute(insert, ("00000000-0000-4000-8000-0000000000aa", 0, first))
        # refused while the first writer's transaction is still open: a wait would hit the
        # timeout (QueryCanceled), never the refusal
        other.execute("SET statement_timeout = '5s'")
        try:
            with pytest.raises(psycopg.errors.ForeignKeyViolation):
                other.execute(
                    insert + " ON CONFLICT DO NOTHING",
                    ("00000000-0000-4000-8000-0000000000aa", 0, second),
                )
        finally:
            other.execute("RESET statement_timeout")
            conn.execute("COMMIT")
        other.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
        with pytest.raises(psycopg.errors.SerializationFailure):
            other.execute(insert, (artifact, 2, first))
        other.execute("ROLLBACK")
    finally:
        other.close()
        stores.close()


def test_0011_is_additive_so_an_unattended_upgrade_applies_it() -> None:
    for dialect in ("sqlite", "postgres"):
        pending = migrations.pending_upgrades(dialect, {})
        [script] = [u for u in pending if u.name == "0011_report_row_binding"]
        assert script.destructive is None, dialect


def test_a_findings_rows_and_a_reviews_held_rows_are_read_through_indexes(
    store: tuple[Any, str, type[Exception]],
) -> None:
    conn, dialect, _ = store
    migrations.run_upgrades(conn, dialect)
    if dialect == "sqlite":
        rows = conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index'"
            " AND tbl_name = 'report_row_binding' AND sql IS NOT NULL ORDER BY name"
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = 'traust'"
            " AND tablename = 'report_row_binding' AND indexname LIKE 'idx_%' ORDER BY indexname"
        ).fetchall()
    assert [row[0] for row in rows] == [
        "idx_report_row_binding_finding",
        "idx_report_row_binding_review",
    ]
    (_, finding), (_, review) = rows
    assert "finding_id" in finding and "IS NOT NULL" in finding
    assert "review_item_id" in review and "IS NOT NULL" in review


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
