#!/usr/bin/env python3
"""Verify generated stout-index databases and manifest before committing."""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import zstandard as zstd

INDEX_SPECS: dict[str, dict[str, Any]] = {
    "formulas": {
        "dir": "formulas",
        "main_table": "formulas",
        "tables": ("formulas", "formulas_fts", "dependencies", "bottles", "aliases", "meta"),
    },
    "casks": {
        "dir": "casks",
        "main_table": "casks",
        "tables": ("casks", "casks_fts", "cask_artifacts", "cask_dependencies", "meta"),
    },
    "linux_apps": {
        "dir": "linux-apps",
        "main_table": "linux_apps",
        "tables": ("linux_apps", "linux_apps_fts", "meta"),
    },
    "vulnerabilities": {
        "dir": "vulnerabilities",
        "main_table": "vulnerabilities",
        "tables": ("vulnerabilities", "affected_packages", "meta"),
    },
}


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def load_head_manifest(repo_root: Path) -> dict[str, Any] | None:
    """Load manifest.json from git HEAD, or return None if unavailable."""
    proc = subprocess.run(
        ["git", "show", "HEAD:manifest.json"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        data = json.loads(proc.stdout)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def decompress_zst(src: Path, dst: Path) -> None:
    """Decompress a .zst file into ``dst``."""
    dctx = zstd.ZstdDecompressor()
    with src.open("rb") as fin, dst.open("wb") as fout:
        dctx.copy_stream(fin, fout)


def verify_single_index(
    base_dir: Path,
    index_key: str,
    entry: dict[str, Any],
    baseline_entry: dict[str, Any] | None = None,
    *,
    max_drop: float = 0.10,
    force: bool = False,
) -> list[str]:
    """Verify one index entry against its compressed SQLite database and baseline."""
    errors: list[str] = []
    if index_key not in INDEX_SPECS:
        return [f"unknown index key in manifest.json: {index_key!r}"]

    spec = INDEX_SPECS[index_key]
    db_path = base_dir / spec["dir"] / "index.db.zst"
    if not db_path.is_file():
        return [f"{index_key}: missing compressed database at {db_path}"]

    actual_size = db_path.stat().st_size
    expected_size = entry.get("db_size")
    if actual_size != expected_size:
        errors.append(f"{index_key}: db_size mismatch (manifest={expected_size}, actual={actual_size})")

    actual_sha = sha256_file(db_path)
    expected_sha = entry.get("db_sha256")
    if actual_sha != expected_sha:
        errors.append(
            f"{index_key}: db_sha256 mismatch (manifest={expected_sha}, actual={actual_sha})"
        )

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_db = Path(tmpdir) / f"{index_key}.db"
        try:
            decompress_zst(db_path, tmp_db)
        except Exception as exc:
            errors.append(f"{index_key}: failed to decompress {db_path}: {exc}")
            return errors

        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(tmp_db)
            integrity_rows = conn.execute("PRAGMA integrity_check").fetchall()
            if integrity_rows != [("ok",)]:
                errors.append(f"{index_key}: PRAGMA integrity_check failed: {integrity_rows}")

            existing_tables = {
                row[0]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            missing = [t for t in spec["tables"] if t not in existing_tables]
            if missing:
                errors.append(f"{index_key}: missing expected SQLite tables: {missing}")

            main_table = spec["main_table"]
            if main_table in existing_tables:
                row = conn.execute(f"SELECT COUNT(*) FROM {main_table}").fetchone()
                actual_count = int(row[0]) if row else 0
                manifest_count = entry.get("count")
                if manifest_count != actual_count:
                    errors.append(
                        f"{index_key}: count mismatch (manifest={manifest_count}, {main_table}={actual_count})"
                    )
        except sqlite3.Error as exc:
            errors.append(f"{index_key}: SQLite verification failed: {exc}")
            return errors
        finally:
            if conn is not None:
                conn.close()

    if not force and baseline_entry is not None:
        prev_count = baseline_entry.get("count")
        cur_count = entry.get("count")
        if isinstance(prev_count, int) and isinstance(cur_count, int) and prev_count > 0:
            drop_frac = (prev_count - cur_count) / prev_count
            if drop_frac > max_drop:
                errors.append(
                    f"{index_key}: count dropped from {prev_count} to {cur_count} "
                    f"({drop_frac:.1%} > allowed {max_drop:.1%}); rerun with --force to override"
                )

    return errors


def verify_indexes(
    output_dir: Path,
    *,
    baseline_manifest: dict[str, Any] | None = None,
    max_drop: float = 0.10,
    force: bool = False,
) -> list[str]:
    """Verify all indexes declared in ``output_dir / 'manifest.json'``."""
    manifest_path = output_dir / "manifest.json"
    if not manifest_path.is_file():
        return [f"missing manifest.json at {manifest_path}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"failed to read manifest.json: {exc}"]

    indexes = manifest.get("indexes")
    if not isinstance(indexes, dict):
        return ["manifest.json is missing an 'indexes' object"]

    missing_keys = [k for k in INDEX_SPECS if k not in indexes]
    errors: list[str] = []
    if missing_keys:
        errors.append(f"manifest.json is missing expected index entries: {missing_keys}")

    baseline_indexes = (baseline_manifest or {}).get("indexes")
    if not isinstance(baseline_indexes, dict):
        baseline_indexes = {}

    for key, entry in indexes.items():
        if not isinstance(entry, dict):
            errors.append(f"{key}: index entry must be a JSON object")
            continue
        base_entry = baseline_indexes.get(key)
        errors.extend(
            verify_single_index(
                output_dir,
                key,
                entry,
                base_entry if isinstance(base_entry, dict) else None,
                max_drop=max_drop,
                force=force,
            )
        )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify generated stout-index artifacts before pushing.")
    parser.add_argument("--output", "-o", type=Path, default=Path(".."), help="Index repository root")
    parser.add_argument(
        "--max-drop",
        type=float,
        default=0.10,
        help="Maximum allowed fractional row-count drop vs HEAD (default: 0.10)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow count drops exceeding --max-drop",
    )
    args = parser.parse_args(argv)

    output_dir = args.output.resolve()
    baseline = None if args.force else load_head_manifest(output_dir)
    errors = verify_indexes(
        output_dir,
        baseline_manifest=baseline,
        max_drop=args.max_drop,
        force=args.force,
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"Verified all indexes in {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
