"""
SpiderX OSS (Layer 3: Unified SQLite WAL Connection Helper).

Standardizes WAL mode, NORMAL sync, busy_timeout=20000ms, and guaranteed
connection close semantics across all persistence stores.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from typing import Iterator


@contextmanager
def connect_sqlite_wal(db_path: str, *, timeout: float = 20.0, row_factory: bool = False) -> Iterator[sqlite3.Connection]:
    """Open a SQLite DB with WAL + busy_timeout and automatic commit/rollback + close."""
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=timeout)
    if row_factory:
        conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA busy_timeout={int(timeout * 1000)};")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
    except sqlite3.DatabaseError:
        pass
    try:
        with conn:
            yield conn
    finally:
        conn.close()
