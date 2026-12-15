"""Verify FORMAT.md stays aligned with the SQLite schemas defined by the sync scripts."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import sync
import sync_casks
import sync_linux_apps
import sync_vulns

REPO_ROOT = Path(__file__).resolve().parents[2]


def _created_tables(db_path: Path) -> set[str]:
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        # Exclude SQLite internal FTS5 shadow tables (*_fts_data, *_fts_idx, etc.) and sqlite_sequence.
        tables = {row[0] for row in rows if row[0] != "sqlite_sequence"}
        return {
            t
            for t in tables
            if not any(
                t.endswith(suffix)
                for suffix in ("_fts_data", "_fts_idx", "_fts_docsize", "_fts_config", "_fts_content")
            )
        }
    finally:
        conn.close()


def test_format_md_documents_all_generated_sqlite_tables(tmp_path: Path):
    doc = (REPO_ROOT / "FORMAT.md").read_text(encoding="utf-8")

    formulas_db = tmp_path / "formulas.db"
    conn = sync.create_database(formulas_db)
    conn.close()

    casks_db = tmp_path / "casks.db"
    conn = sync_casks.create_database(casks_db)
    conn.close()

    linux_db = tmp_path / "linux_apps.db"
    sync_linux_apps.create_database([], linux_db)

    vulns_db = tmp_path / "vulns.db"
    conn = sync_vulns.create_database(vulns_db)
    conn.close()

    expected_tables = (
        _created_tables(formulas_db)
        | _created_tables(casks_db)
        | _created_tables(linux_db)
        | _created_tables(vulns_db)
    )
    assert expected_tables == {
        "formulas",
        "formulas_fts",
        "dependencies",
        "bottles",
        "aliases",
        "casks",
        "casks_fts",
        "cask_artifacts",
        "cask_dependencies",
        "linux_apps",
        "linux_apps_fts",
        "vulnerabilities",
        "affected_packages",
        "stats",
        "meta",
    }

    for table in expected_tables:
        assert f"`{table}`" in doc, f"FORMAT.md does not document table {table!r}"

    for token in ("stout_min_version", "version", "keys/stout-index.pub", "zstd -d", "sqlite3"):
        assert token in doc, f"FORMAT.md missing documented token {token!r}"
    assert "FORMAT.md" in (REPO_ROOT / "README.md").read_text(encoding="utf-8")
