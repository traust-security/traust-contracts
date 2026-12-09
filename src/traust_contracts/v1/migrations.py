"""The database upgrade channel: ordered scripts, hash-stamped on the database.

The db contract ships as one unit (see traust_contracts.v1.db): the current
schema files are the baseline, and the channel starts empty. A later change
to an existing database's shape lands as a script in
db/v1/migrations/<dialect>/upgrades/NNNN_slug.sql rather than an edit readers
can miss. A script is four-digit, gapless from 0001, dialect-paired,
data-preserving - destructive SQL (DROP, TRUNCATE, DELETE) is rare, deliberate
and declared with a '-- destructive: <reason>' line the runner refuses to
load without - and carries no transaction
statements - the runner owns those, applying each script whole with its stamp
in one transaction.

The stamp is the sha256 of the file's bytes: the only record of what ran. A
shipped script is immutable; one whose hash no longer matches its stamp is
refused (fix forward with a new script), and so is a stamp whose script the
channel no longer ships. The one exception is declared, per script and per
digest, in ``_REPAIRS``: a store stamped with a superseded script's exact bytes
runs that digest's repair and is re-stamped with the current digest, in one
transaction; the repair refuses, naming the count, when rows already break the
rule it adds. Any other mismatch is drift.

A database with no stamp table predates the runner: version 0, brought on by
`stamp_channel` - presumed current, stamped at the head - rather than
migrated.

The runner executes over a DBAPI connection in autocommit mode (sqlite3
isolation_level=None, psycopg autocommit=True) and manages its own
transactions. Concurrent opens are safe: an apply whose stamp insert loses a
race rolls back, re-reads, and skips a script another process applied first.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from traust_contracts.paths import migrations_dir
from traust_contracts.v1.sql import Dialect, bootstrap_statements

__all__ = [
    "MigrationError",
    "Upgrade",
    "applied_upgrades",
    "pending_upgrades",
    "run_upgrades",
    "stamp_channel",
    "stamp_table_statements",
    "upgrade_files",
]

_NAME = re.compile(r"\A([0-9]{4})_([a-z][a-z0-9_]*)\Z")
# Statement-initial transaction statements, anywhere in a file - postgres loads a
# whole file as one statement, so a per-statement check only saw the first token.
# A statement start is the file start or a semicolon, never a bare line start: a
# trigger body's BEGIN on its own line is mid-statement.
_TRANSACTION = re.compile(
    r"(?im)(?:\A|;)\s*(?:BEGIN(?:\s+IMMEDIATE)?|START\s+TRANSACTION|COMMIT|ROLLBACK)\b"
)
# Statement-initial DROP/TRUNCATE/DELETE, or a DROP COLUMN anywhere.
_DESTRUCTIVE = re.compile(r"(?im)(?:\A|;)\s*(?:DROP|TRUNCATE|DELETE)\b|\bDROP\s+COLUMN\b")
_DESTRUCTIVE_MARKER = "-- destructive:"

_STAMP_TABLE: dict[str, str] = {"postgres": "traust.db_upgrade", "sqlite": "db_upgrade"}
_BEGIN: dict[str, str] = {"postgres": "BEGIN", "sqlite": "BEGIN IMMEDIATE"}

log = logging.getLogger(__name__)
_EXISTS: dict[str, str] = {
    "postgres": (
        "SELECT 1 FROM information_schema.tables "
        "WHERE table_schema = 'traust' AND table_name = 'db_upgrade'"
    ),
    "sqlite": "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'db_upgrade'",
}


class MigrationError(Exception):
    """The channel, or a database's stamps, violate the upgrade contract."""


@dataclass(frozen=True)
class Upgrade:
    """One authored upgrade script, loaded and ready to apply whole.

    ``superseded`` is set only for a declared repair: the superseded digest the
    database is stamped with. Its statements are then the repair's, and
    ``sha256`` is the current script's digest the repair re-stamps it with.
    """

    name: str
    sha256: str
    statements: tuple[str, ...]
    destructive: str | None = None
    superseded: str | None = None


@dataclass(frozen=True)
class _Repair:
    """A declared repair: one exact transition, from one superseded digest of a
    shipped script to one current digest, by one exact repair file."""

    target: str  # sha256 of the script's current bytes the repair brings a store to
    file: str  # under <dialect>/repairs/
    sha256: str  # of the repair file's bytes, reviewed with the declaration
    violations: str  # rows the current script's rules refuse; any refuses the repair
    rule: str  # the rule those rows break, for the refusal
    lock: str | None = None  # taken before the count, so no writer slips a row past it


# The only superseded stamps the runner accepts, keyed by (dialect, script,
# superseded sha256). Each one brings a store to the current script's rules;
# any other digest mismatch is drift, refused as before - and so is a declared
# transition whose target script or repair file no longer has its declared bytes.
_REPAIRS: Mapping[tuple[str, str, str], _Repair] = {
    # 0009 shipped on main without the rowid comparison (sqlite) and the report-only
    # role rule (both dialects) its fixed bytes carry.
    (
        "sqlite",
        "0009_artifact_role",
        "8466edbf36776564c49e8256bc962f5da912527fc513321fd477fda5e79b6e55",
    ): _Repair(
        "11275b0a9359e79d21dfe3a57f1e2ff320b40626137465280a8d8451787a3957",
        "0009_artifact_role.8466edbf3677.sql",
        "1709771c41164e35edc4a0fe94a416f420c1c52862e5e22c47e733a1bf751063",
        "SELECT count(*) FROM artifact WHERE role IS NOT NULL AND kind IS NOT 'report'",
        "only a report artifact carries a role",
    ),
    (
        "postgres",
        "0009_artifact_role",
        "c5feaff34672b350f0e09c5c4d222f8ef5e53fe7704e17809fde0adf941ff99b",
    ): _Repair(
        "6ec80f3dc9228f163f1e3ce82e14ce36b72bfca92edef219d705de7a239dc2ca",
        "0009_artifact_role.c5feaff34672.sql",
        "437f18e0d20901c819b0f9653ac3179b8e5293d426068a580cdeff5b75425a56",
        "SELECT count(*) FROM traust.artifact WHERE role IS NOT NULL AND kind <> 'report'",
        "only a report artifact carries a role",
        # the lock ADD CONSTRAINT takes anyway, taken first: no row lands between
        # the count and the constraint's validation
        lock="LOCK TABLE traust.artifact IN ACCESS EXCLUSIVE MODE",
    ),
}


def _scans(sql: str) -> tuple[str, str]:
    """(code, code_without_literals): authored SQL with comments removed -
    full-line and inline ``--``, and ``/* … */`` blocks - walked once so a
    comment's apostrophe never opens a literal and a value's text is never a
    statement. The literals-intact half feeds the destructive scan (dynamic
    SQL - ``EXECUTE '… DROP …'`` - is destructive work too); the
    literals-emptied half feeds the transaction scan."""
    code: list[str] = []
    without_literals: list[str] = []
    in_line = in_block = in_string = False
    i, length = 0, len(sql)
    while i < length:
        char = sql[i]
        nxt = sql[i + 1] if i + 1 < length else ""
        if in_line:
            if char == "\n":
                in_line = False
                code.append(char)
                without_literals.append(char)
            i += 1
        elif in_block:
            if char == "*" and nxt == "/":
                in_block = False
                code.append(" ")
                without_literals.append(" ")
                i += 2
            else:
                i += 1
        elif in_string:
            code.append(char)
            if char == "'":
                without_literals.append(char)  # the closing quote: pairs stay balanced
                if nxt == "'":  # the escaped '' of standard SQL
                    code.append(nxt)
                    i += 2
                    continue
                in_string = False
            i += 1
        elif char == "-" and nxt == "-":
            in_line = True
            i += 2
        elif char == "/" and nxt == "*":
            in_block = True
            i += 2
        elif char == "'":
            in_string = True
            code.append(char)
            without_literals.append(char)
            i += 1
        else:
            code.append(char)
            without_literals.append(char)
            i += 1
    return "".join(code), "".join(without_literals)


def _destructive_reason(sql: str) -> str | None:
    """The reason a destructive script declares, or None when it declares none."""
    for line in sql.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith(_DESTRUCTIVE_MARKER):
            reason = stripped.split(":", 1)[1].strip()
            if reason:
                return reason
    return None


class _Connection(Protocol):
    """The DBAPI surface the runner uses: autocommit execute, no params."""

    def execute(self, sql: str) -> Any: ...


def stamp_table_statements(dialect: Dialect) -> list[str]:
    """Load the stamp-table DDL, which the runner - not bootstrap - creates."""
    path = migrations_dir() / dialect / "stamp_table.sql"
    return list(bootstrap_statements(dialect, path))


def upgrade_files(dialect: Dialect, *, root: Path | None = None) -> list[Path]:
    """Ordered upgrade scripts for a dialect; the channel may be empty.

    Names are NNNN_slug.sql, unique, four-digit and gapless from 0001, so the
    order scripts run in is the order they are read in. A missing upgrades
    directory is an empty channel, not an error.
    """
    directory = (root or migrations_dir()) / dialect / "upgrades"
    paths = sorted(directory.glob("*.sql")) if directory.is_dir() else []
    numbers = []
    for path in paths:
        if _NAME.match(path.stem) is None:
            raise MigrationError(f"upgrade names are NNNN_slug.sql: {path.name}")
        numbers.append(int(path.stem[:4]))
    if numbers != list(range(1, len(numbers) + 1)):
        raise MigrationError(
            f"upgrade numbering is not gapless from 0001: {[p.name for p in paths]}"
        )
    return paths


def pending_upgrades(
    dialect: Dialect, applied: Mapping[str, str], *, root: Path | None = None
) -> list[Upgrade]:
    """The scripts a database has not run, in order; drift is refused, ahead
    is tolerated.

    ``applied`` maps script name to the sha256 stamped on the database. A
    script whose hash differs from its stamp changed after databases applied
    it, and a stamp within the channel's span that the channel no longer
    ships was removed from it - both are contract violations, not re-runs,
    except a stamp declared in ``_REPAIRS``: that script is pending as its
    repair (``Upgrade.superseded`` set), not refused. A
    stamp *beyond* the channel's head is the database being ahead of this
    software: an older version opens it (nothing pending, nothing runs), and
    going forward again needs nothing - the rollback story is redeploy the
    older pair, the database stays forward.
    """
    return _upgrades_with_state(dialect, applied, root=root)[1]


def _upgrades_with_state(
    dialect: Dialect, applied: Mapping[str, str], *, root: Path | None = None
) -> tuple[list[Upgrade], list[Upgrade]]:
    """(applied, pending) shipped scripts, each in channel order; drift is
    refused either way - the shared read behind planning, running and rolling
    back."""
    paths = upgrade_files(dialect, root=root)
    authored = {path.stem for path in paths}
    head = len(paths)  # gapless from 0001: the last script's number
    ahead = False
    for name in sorted(set(applied) - authored):
        if _NAME.match(name) is None:
            raise MigrationError(
                f"the database carries a stamp ({name}) that is not an upgrade's name: "
                "its stamp table is not the channel's bookkeeping"
            )
        if int(name[:4]) > head:
            ahead = True  # a newer contracts stamped it, not drift
            continue
        raise MigrationError(f"the database ran upgrade {name}, which the channel no longer ships")
    if ahead and not all(path.stem in applied for path in paths):
        missing = ", ".join(path.stem for path in paths if path.stem not in applied)
        raise MigrationError(
            f"the database is ahead of this channel but is missing {missing}: a newer "
            "contracts stamped it, so every script this channel ships should be stamped "
            "too - its history is inconsistent"
        )
    done: list[Upgrade] = []
    pending: list[Upgrade] = []
    for path in paths:
        sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
        stamped = applied.get(path.stem)
        if stamped is not None and stamped != sha256:
            repair = _REPAIRS.get((dialect, path.stem, stamped))
            if repair is None:
                raise MigrationError(
                    f"upgrade {path.stem} changed after databases applied it: "
                    "fix forward with a new script"
                )
            if repair.target != sha256:
                raise MigrationError(
                    f"upgrade {path.stem} is stamped with a superseded digest whose declared "
                    "repair targets other bytes than the shipped script: the script changed "
                    "again, so fix forward with a new script"
                )
            pending.append(_load_repair(dialect, path, sha256, stamped, repair, root=root))
            continue
        upgrade = _load_upgrade(dialect, path)
        (done if stamped is not None else pending).append(upgrade)
    return done, pending


def _load_repair(
    dialect: Dialect,
    script: Path,
    sha256: str,
    superseded: str,
    repair: _Repair,
    *,
    root: Path | None = None,
) -> Upgrade:
    """A declared repair, loaded and checked like a script, planned under the
    script it repairs."""
    path = (root or migrations_dir()) / dialect / "repairs" / repair.file
    if not path.is_file():
        raise MigrationError(
            f"upgrade {script.stem} is stamped with a superseded digest whose declared "
            f"repair {repair.file} is missing"
        )
    if hashlib.sha256(path.read_bytes()).hexdigest() != repair.sha256:
        raise MigrationError(
            f"the declared repair {repair.file} for upgrade {script.stem} changed after it "
            "was declared: a repair's bytes are reviewed with its declaration"
        )
    statements, reason = _load_statements(dialect, path)
    return Upgrade(script.stem, sha256, statements, destructive=reason, superseded=superseded)


def _load_upgrade(dialect: Dialect, path: Path) -> Upgrade:
    """One authored script, loaded and checked: whole-file hash, split
    statements, no transaction statements of its own, destructive SQL only
    with a declared reason."""
    statements, reason = _load_statements(dialect, path)
    return Upgrade(
        path.stem, hashlib.sha256(path.read_bytes()).hexdigest(), statements, destructive=reason
    )


def _load_statements(dialect: Dialect, path: Path) -> tuple[tuple[str, ...], str | None]:
    """(statements, destructive reason) of one file, refused when it carries a
    transaction statement or undeclared destructive SQL."""
    sql = path.read_text(encoding="utf-8")
    code, without_literals = _scans(sql)
    if _TRANSACTION.search(without_literals):
        raise MigrationError(
            f"{path.name} carries its own transaction statement; the runner owns those"
        )
    reason = _destructive_reason(sql)
    if _DESTRUCTIVE.search(code) and reason is None:
        raise MigrationError(
            f"{path.name} carries destructive SQL (DROP, TRUNCATE, DELETE) without a "
            "declared reason: add a '-- destructive: <reason>' line - destructive "
            "scripts are deliberate, reviewed, and rare"
        )
    return tuple(bootstrap_statements(dialect, path)), reason


def applied_upgrades(conn: _Connection, dialect: Dialect) -> dict[str, str]:
    """Read the stamp table: script name to stamped sha256.

    No stamp table means version 0: every authored script is pending.
    """
    if not conn.execute(_EXISTS[dialect]).fetchall():
        return {}
    rows = conn.execute(f"SELECT name, sha256 FROM {_STAMP_TABLE[dialect]}").fetchall()
    return {str(name): str(sha) for name, sha in rows}


def run_upgrades(
    conn: _Connection, dialect: Dialect, *, dry_run: bool = False, root: Path | None = None
) -> list[Upgrade]:
    """Apply pending upgrades, each whole with its stamp in one transaction.

    Returns what ran - or, with ``dry_run``, what would run, touching nothing:
    no DDL, not even the stamp table. A declared repair runs, and is planned,
    as its script's entry with ``superseded`` set: the repair's statements and
    the re-stamp in one transaction, refused when rows already break its rule.
    Scripts come from ``root`` when given, else the shipped channel; the stamp
    table is always the shipped one.
    """
    if dry_run:
        planned = pending_upgrades(dialect, applied_upgrades(conn, dialect), root=root)
        log.info(
            "db channel dry run dialect=%s planned=%d names=%s repairs=%s",
            dialect,
            len(planned),
            [upgrade.name for upgrade in planned],
            [upgrade.name for upgrade in planned if upgrade.superseded],
            extra={
                "operation": "db.upgrade.dry_run",
                "outcome": "planned",
                "count": len(planned),
            },
        )
        return planned
    if not conn.execute(_EXISTS[dialect]).fetchall():
        try:
            for statement in stamp_table_statements(dialect):
                conn.execute(statement)
        except Exception:
            if not conn.execute(_EXISTS[dialect]).fetchall():  # a concurrent open won the create
                raise
    pending = pending_upgrades(dialect, applied_upgrades(conn, dialect), root=root)
    if not pending:
        log.debug(
            "db channel up to date dialect=%s",
            dialect,
            extra={"operation": "db.upgrade", "outcome": "up_to_date"},
        )
        return pending
    log.info(
        "db channel applying dialect=%s pending=%d names=%s",
        dialect,
        len(pending),
        [upgrade.name for upgrade in pending],
        extra={"operation": "db.upgrade", "outcome": "applying", "count": len(pending)},
    )
    ran: list[Upgrade] = []
    for upgrade in pending:
        if upgrade.destructive:
            log.warning(
                "db upgrade DESTRUCTIVE dialect=%s name=%s sha256=%s reason=%s",
                dialect,
                upgrade.name,
                upgrade.sha256,
                upgrade.destructive,
                extra={"operation": "db.upgrade", "outcome": "destructive"},
            )
        if upgrade.superseded:
            log.warning(
                "db upgrade REPAIR dialect=%s name=%s superseded=%s sha256=%s",
                dialect,
                upgrade.name,
                upgrade.superseded,
                upgrade.sha256,
                extra={"operation": "db.upgrade", "outcome": "repair"},
            )
        started = time.perf_counter()
        try:
            conn.execute(_BEGIN[dialect])
            if upgrade.superseded:
                _check_repair(conn, dialect, upgrade)
            for statement in upgrade.statements:
                conn.execute(statement)
            if upgrade.superseded:
                conn.execute(
                    f"UPDATE {_STAMP_TABLE[dialect]} SET sha256 = '{upgrade.sha256}' "
                    f"WHERE name = '{upgrade.name}' AND sha256 = '{upgrade.superseded}'"
                )
            else:
                conn.execute(
                    f"INSERT INTO {_STAMP_TABLE[dialect]} (name, sha256) "
                    f"VALUES ('{upgrade.name}', '{upgrade.sha256}')"
                )
            conn.execute("COMMIT")
        except MigrationError as refusal:  # a repair refused: nothing ran, nothing changed
            with contextlib.suppress(Exception):
                conn.execute("ROLLBACK")
            log.error(
                "db upgrade repair refused dialect=%s name=%s superseded=%s - %s",
                dialect,
                upgrade.name,
                upgrade.superseded,
                refusal,  # a count and a rule, never row data
                extra={"operation": "db.upgrade", "outcome": "refused"},
            )
            raise
        except Exception as error:
            with contextlib.suppress(Exception):
                conn.execute("ROLLBACK")
            if applied_upgrades(conn, dialect).get(upgrade.name) == upgrade.sha256:
                log.info(
                    "db upgrade raced away dialect=%s name=%s - a concurrent open applied it first",
                    dialect,
                    upgrade.name,
                    extra={"operation": "db.upgrade", "outcome": "raced"},
                )
                continue  # a concurrent open applied it first
            log.error(
                "db upgrade failed dialect=%s name=%s sha256=%s error_type=%s",
                dialect,
                upgrade.name,
                upgrade.sha256,
                type(error).__name__,  # the raw message can carry row data: type only
                extra={
                    "operation": "db.upgrade",
                    "outcome": "failed",
                    "error_type": type(error).__name__,
                },
            )
            raise MigrationError(
                f"upgrade {upgrade.name} failed to apply and no concurrent open stamped it: "
                "the script is wrong, or the shape is already there without a stamp - "
                "applied by hand - so recreate the database or fix forward with a new script"
            ) from error
        duration_ms = (time.perf_counter() - started) * 1000
        log.info(
            "db upgrade applied dialect=%s name=%s sha256=%s statements=%d duration_ms=%.1f",
            dialect,
            upgrade.name,
            upgrade.sha256,
            len(upgrade.statements),
            duration_ms,
            extra={
                "operation": "db.upgrade",
                "outcome": "applied",
                "count": len(upgrade.statements),
                "duration_ms": duration_ms,
            },
        )
        ran.append(upgrade)
    return ran


class _RepairRaced(Exception):
    """The superseded stamp is gone: a concurrent open repaired the store first."""


def _check_repair(conn: _Connection, dialect: Dialect, upgrade: Upgrade) -> None:
    """Inside the repair's transaction: hold its stamp and the table it checks
    (postgres; sqlite's BEGIN IMMEDIATE already holds off writers), and refuse -
    naming the count, changing nothing - when rows already break the rule it adds."""
    lock = " FOR UPDATE" if dialect == "postgres" else ""  # sqlite: BEGIN IMMEDIATE holds it
    row = conn.execute(
        f"SELECT sha256 FROM {_STAMP_TABLE[dialect]} WHERE name = '{upgrade.name}'{lock}"
    ).fetchone()
    if row is None or str(row[0]) != upgrade.superseded:
        raise _RepairRaced(upgrade.name)
    repair = _REPAIRS[(dialect, upgrade.name, str(upgrade.superseded))]
    if repair.lock:
        conn.execute(repair.lock)
    count = int(conn.execute(repair.violations).fetchone()[0])
    if count:
        raise MigrationError(
            f"upgrade {upgrade.name} is stamped with a superseded digest and its repair "
            f"refuses this store: {count} row(s) already break the rule it adds "
            f"({repair.rule}). The upgrade channel never changes data: correct those "
            "rows, then open the store again"
        )


def stamp_channel(
    conn: _Connection, dialect: Dialect, *, root: Path | None = None
) -> list[Upgrade]:
    """Mark every shipped script as applied, in one transaction: a store from
    before the channel, presumed current, starts on it at the head.

    The stamping is the channel's first act on such a store - the marker that it
    is on the routine, at the start. Nothing is verified about the live shape: a
    store someone changed by hand is that operator's to resolve when a later
    script refuses what does not fit. A store already on the channel is never
    stamped over: known and current is a no-op, known and behind is refused (run
    the channel, never stamp over pending work), and drift is refused either
    way. A concurrent open that wins the stamping makes this one a no-op.
    Returns what it stamped - nothing when the channel already knows the store.
    """
    existed = bool(conn.execute(_EXISTS[dialect]).fetchall())
    if not existed:
        try:
            for statement in stamp_table_statements(dialect):
                conn.execute(statement)
        except Exception:
            if not conn.execute(_EXISTS[dialect]).fetchall():  # a concurrent open won the create
                raise
    applied = applied_upgrades(conn, dialect)
    if applied or existed:
        # on the channel: with stamps (known - current is a no-op, behind is
        # refused) or without them (rolled back to its start - run it forward,
        # never stamp over the rollback)
        remaining = pending_upgrades(dialect, applied, root=root)  # drift refused inside
        if remaining:
            raise MigrationError(
                "the store is on the channel and behind ("
                f"{', '.join(upgrade.name for upgrade in remaining)}): run the channel, "
                "never stamp over its pending or rolled-back work"
            )
        log.debug(
            "db channel stamp dialect=%s already known",
            dialect,
            extra={"operation": "db.channel.stamp", "outcome": "known"},
        )
        return []
    to_stamp = pending_upgrades(dialect, {}, root=root)
    if not to_stamp:
        return []
    try:
        conn.execute(_BEGIN[dialect])
        for upgrade in to_stamp:
            conn.execute(
                f"INSERT INTO {_STAMP_TABLE[dialect]} (name, sha256) "
                f"VALUES ('{upgrade.name}', '{upgrade.sha256}')"
            )
        conn.execute("COMMIT")
    except Exception:
        with contextlib.suppress(Exception):
            conn.execute("ROLLBACK")
        stamped = applied_upgrades(conn, dialect)
        if all(stamped.get(upgrade.name) == upgrade.sha256 for upgrade in to_stamp):
            log.info(  # a concurrent open stamped the store first: nothing of ours to do
                "db channel stamp raced away dialect=%s names=%s",
                dialect,
                [upgrade.name for upgrade in to_stamp],
                extra={"operation": "db.channel.stamp", "outcome": "raced"},
            )
            return []
        if not stamped:
            # nothing committed and the stamp table is this attempt's empty
            # bookkeeping: drop it, restoring the pre-channel state a retry
            # expects - an empty table must never read as an enrolled store
            conn.execute(f"DROP TABLE {_STAMP_TABLE[dialect]}")
        raise
    log.info(
        "db channel stamped dialect=%s scripts=%d names=%s - presumed current, at the head",
        dialect,
        len(to_stamp),
        [upgrade.name for upgrade in to_stamp],
        extra={"operation": "db.channel.stamp", "outcome": "stamped", "count": len(to_stamp)},
    )
    return to_stamp
