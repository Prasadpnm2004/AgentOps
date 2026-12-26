"""Smoke tests for the baseline AgentOps M0 environment and packaging scaffold."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import agentops


def test_package_import_and_version() -> None:
    """Verify agentops imports from the src/ editable install with expected version."""
    assert agentops.__version__ == "0.1.0.dev0"
    assert agentops.__file__ is not None

    package_dir = Path(agentops.__file__).resolve().parent
    expected_dir = (Path(__file__).resolve().parent.parent / "src" / "agentops").resolve()
    assert package_dir == expected_dir


def test_python_version_supported() -> None:
    """Verify runtime Python meets the minimum supported version (>= 3.12)."""
    assert sys.version_info >= (3, 12)


def test_sqlite_supports_strict_tables() -> None:
    """Verify bundled SQLite supports STRICT tables (>= 3.37.0) and closes cleanly."""
    assert sqlite3.sqlite_version_info >= (3, 37, 0)

    conn = sqlite3.connect(":memory:")
    try:
        with conn:
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY) STRICT;")
            conn.execute("DROP TABLE t;")
    finally:
        conn.close()
