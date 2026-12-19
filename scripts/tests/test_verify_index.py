"""Tests for scripts/verify_index.py."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import zstandard as zstd

from verify_index import INDEX_SPECS, sha256_file, verify_indexes


def _write_sqlite_zst(dest: Path, tables: dict[str, int]) -> tuple[str, int]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    raw_db = dest.with_suffix("")
    conn = sqlite3.connect(raw_db)
    try:
        for name, row_count in tables.items():
            conn.execute(f"CREATE TABLE {name} (id INTEGER PRIMARY KEY, name TEXT)")
            if row_count:
                conn.executemany(
                    f"INSERT INTO {name} (id, name) VALUES (?, ?)",
                    [(i, f"item-{i}") for i in range(row_count)],
                )
        conn.commit()
    finally:
        conn.close()

    cctx = zstd.ZstdCompressor(level=3)
    with raw_db.open("rb") as fin, dest.open("wb") as fout:
        cctx.copy_stream(fin, fout)
    raw_db.unlink()
    return sha256_file(dest), dest.stat().st_size


def _build_fixture_repo(root: Path, counts: dict[str, int] | None = None) -> dict:
    counts = counts or {
        "formulas": 20,
        "casks": 20,
        "linux_apps": 20,
        "vulnerabilities": 10,
    }
    manifest_indexes: dict[str, dict] = {}
    for key, spec in INDEX_SPECS.items():
        n = counts[key]
        tables = {t: (n if t == spec["main_table"] else 0) for t in spec["tables"]}
        db_zst = root / spec["dir"] / "index.db.zst"
        digest, size = _write_sqlite_zst(db_zst, tables)
        manifest_indexes[key] = {
            "count": n,
            "db_sha256": digest,
            "db_size": size,
            "updated_at": "2026-12-15T00:00:00Z",
        }
    manifest = {
        "version": "2026.12.15.0000",
        "created_at": "2026-12-15T00:00:00Z",
        "stout_min_version": "0.1.0",
        "indexes": manifest_indexes,
    }
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def test_verify_good_index_passes(tmp_path: Path):
    baseline = _build_fixture_repo(tmp_path)
    assert verify_indexes(tmp_path, baseline_manifest=baseline) == []


def test_verify_detects_bad_checksum(tmp_path: Path):
    _build_fixture_repo(tmp_path)
    manifest_path = tmp_path / "manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["indexes"]["formulas"]["db_sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    errors = verify_indexes(tmp_path)
    assert any("db_sha256 mismatch" in e and "formulas" in e for e in errors)


def test_verify_detects_missing_table(tmp_path: Path):
    _build_fixture_repo(tmp_path)
    casks_db = tmp_path / "casks" / "index.db.zst"
    digest, size = _write_sqlite_zst(casks_db, {"casks": 20, "meta": 0})
    manifest_path = tmp_path / "manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["indexes"]["casks"]["db_sha256"] = digest
    data["indexes"]["casks"]["db_size"] = size
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    errors = verify_indexes(tmp_path)
    assert any("missing expected SQLite tables" in e and "casks" in e for e in errors)


def test_verify_detects_count_drop_unless_forced(tmp_path: Path):
    baseline = {
        "indexes": {
            "formulas": {"count": 100},
            "casks": {"count": 100},
            "linux_apps": {"count": 100},
            "vulnerabilities": {"count": 20},
        }
    }
    # Drop formulas from 100 -> 80 (20% drop > 10% limit).
    _build_fixture_repo(
        tmp_path,
        counts={"formulas": 80, "casks": 95, "linux_apps": 100, "vulnerabilities": 20},
    )
    errors = verify_indexes(tmp_path, baseline_manifest=baseline, max_drop=0.10, force=False)
    assert any("formulas: count dropped from 100 to 80" in e for e in errors)
    assert not any("casks:" in e for e in errors)

    assert verify_indexes(tmp_path, baseline_manifest=baseline, max_drop=0.10, force=True) == []


def test_verify_detects_count_mismatch(tmp_path: Path):
    _build_fixture_repo(tmp_path)
    manifest_path = tmp_path / "manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["indexes"]["linux_apps"]["count"] = 999
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    errors = verify_indexes(tmp_path)
    assert any("count mismatch" in e and "linux_apps" in e for e in errors)


def test_update_manifest_vulnerabilities_count_key(tmp_path: Path):
    from update_manifest import update_manifest

    vulns_dir = tmp_path / "vulnerabilities"
    vulns_dir.mkdir(parents=True)
    local_manifest = vulns_dir / "manifest.json"
    local_manifest.write_text(
        json.dumps({
            "formula_count": 19,
            "vulnerability_count": 349,
            "updated_at": "2026-12-15T00:00:00Z",
        })
    )

    manifest = update_manifest(tmp_path)
    assert manifest["indexes"]["vulnerabilities"]["count"] == 349
