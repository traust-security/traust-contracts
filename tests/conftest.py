"""Shared test fixtures."""

import os
import sqlite3
import uuid as uuid_lib
import warnings
from collections.abc import Iterator
from typing import Any, Never

import pytest

from traust_contracts.v1.ledger import sql as ledger_sql
from traust_contracts.v1.ops import sql as ops_sql
from traust_contracts.v1.storage import sql as storage_sql

#: The three namespace loaders, in load order: one database ships as one unit
#: (traust_contracts.v1.db).
NAMESPACE_MODULES = (storage_sql, ops_sql, ledger_sql)

POSTGRES_DSN = os.environ.get(
    "TRAUST_TEST_DATABASE_URL", "postgresql://traust:traust-test-only@127.0.0.1:5432/traust_test"
)
POSTGRES_SETUP = (
    "Run:\n  podman run --name traust-postgres --rm -d "
    "-e POSTGRES_USER=traust -e POSTGRES_PASSWORD=traust-test-only "
    "-e POSTGRES_DB=traust_test -p 127.0.0.1:5432:5432 "
    "-v traust-postgres-data:/var/lib/postgresql/data docker.io/library/postgres:16"
)


def bootstrap_namespaces_sqlite(*modules) -> sqlite3.Connection:
    """One SQLite database file carrying every namespace, in load order.

    SQLite checks FK parent existence on DML, so a database with assessment
    rows needs the ops tables too - one file holds all namespaces by design.
    """
    conn = sqlite3.connect(":memory:")
    conn.execute("PRAGMA foreign_keys = ON")
    # The id DEFAULTs call uuid(): provided by SQLite's ext/misc/uuid.c in
    # production, by the driver here.
    conn.create_function("uuid", 0, lambda: str(uuid_lib.uuid4()))
    for module in modules:
        for path in module.bootstrap_files("sqlite"):
            for statement in module.bootstrap_statements("sqlite", path):
                conn.execute(statement)
    return conn


def bootstrap_namespaces_postgres(conn: Any) -> None:
    """Load every namespace's PostgreSQL DDL over an open connection, in load order."""
    for module in NAMESPACE_MODULES:
        for path in module.bootstrap_files("postgres"):
            for statement in module.bootstrap_statements("postgres", path):
                conn.execute(statement)


def skip_postgres(reason: str) -> Never:
    warnings.warn(
        f"PostgreSQL E2E skipped: {reason}. {POSTGRES_SETUP}",
        pytest.PytestWarning,
        stacklevel=2,
    )
    pytest.skip(reason)


@pytest.fixture(scope="session")
def postgres_dsn() -> str:
    try:
        import psycopg
    except ImportError:
        skip_postgres("psycopg is not installed")
    try:
        with psycopg.connect(POSTGRES_DSN, connect_timeout=2):
            pass
    except psycopg.OperationalError:
        skip_postgres("local database is unavailable")
    return POSTGRES_DSN


@pytest.fixture(params=["sqlite", "postgres"])
def store(request: pytest.FixtureRequest) -> Iterator[tuple[Any, str]]:
    """One autocommit connection per dialect over a store of this test's own - never one
    another test (or run) on the server uses - carrying every namespace, un-upgraded;
    local ``store`` fixtures shadow this one where a file needs a different shape."""
    if request.param == "sqlite":
        conn: Any = bootstrap_namespaces_sqlite(*NAMESPACE_MODULES)
        conn.isolation_level = None
        try:
            yield conn, "sqlite"
        finally:
            conn.close()
        return
    import psycopg

    dsn = request.getfixturevalue("postgres_dsn")
    database = f"traust_store_{uuid_lib.uuid4().hex[:12]}"
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(f"CREATE DATABASE {database}")
    try:
        conn = psycopg.connect(dsn, autocommit=True, dbname=database)
        try:
            bootstrap_namespaces_postgres(conn)
            yield conn, "postgres"
        finally:
            conn.close()
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin:
            admin.execute(f"DROP DATABASE IF EXISTS {database}")
