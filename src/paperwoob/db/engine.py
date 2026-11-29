"""SQLite engine factory."""

from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.engine import URL

#: Applied to every new connection.
_PRAGMAS = (
    "PRAGMA foreign_keys=ON",
    "PRAGMA journal_mode=WAL",
    "PRAGMA synchronous=NORMAL",
    "PRAGMA busy_timeout=10000",
    # Overwrite deleted content: removed secrets do not linger in free pages.
    "PRAGMA secure_delete=ON",
    # Never run SQL functions from the schema in an untrusted context.
    "PRAGMA trusted_schema=OFF",
)


def _ensure_private_file(path: Path) -> None:
    """Create the database file with mode 0600 before SQLite opens it.

    SQLite gives its WAL and shared-memory files the same permissions as the
    main database file, so they are private too. Existing files with looser
    permissions (restored backup, manual copy) are tightened.
    """
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        for candidate in (
            path,
            path.with_name(path.name + "-wal"),
            path.with_name(path.name + "-shm"),
        ):
            if candidate.exists() and stat.S_IMODE(candidate.stat().st_mode) & 0o077:
                candidate.chmod(0o600)
        return
    os.close(fd)


def _apply_pragmas(dbapi_connection: sqlite3.Connection, _record: Any) -> None:
    cursor = dbapi_connection.cursor()
    try:
        for pragma in _PRAGMAS:
            cursor.execute(pragma)
    finally:
        cursor.close()


def create_db_engine(path: Path) -> Engine:
    """Return an engine on the SQLite file at ``path`` (created 0600 if missing)."""
    _ensure_private_file(path)
    engine = create_engine(
        URL.create("sqlite+pysqlite", database=str(path)),
        connect_args={"check_same_thread": False, "timeout": 10},
    )
    event.listen(engine, "connect", _apply_pragmas)
    return engine
