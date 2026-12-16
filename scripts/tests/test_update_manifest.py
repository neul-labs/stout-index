"""get_index_info reads each index's own count field (no network)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from update_manifest import get_index_info  # noqa: E402


def make_index(base: Path, name: str, manifest: dict) -> None:
    d = base / name
    d.mkdir()
    (d / "index.db.zst").write_bytes(b"db")
    (d / "manifest.json").write_text(json.dumps(manifest))


def test_vulnerability_count_not_formula_count(tmp_path):
    make_index(tmp_path, "vulnerabilities",
               {"vulnerability_count": 349, "affected_mapping_count": 360, "formula_count": 19})
    assert get_index_info(tmp_path, "vulnerabilities")["count"] == 349


def test_other_indexes(tmp_path):
    make_index(tmp_path, "formulas", {"formula_count": 8784})
    make_index(tmp_path, "casks", {"cask_count": 7936})
    make_index(tmp_path, "linux-apps", {"count": 4698})
    assert get_index_info(tmp_path, "formulas")["count"] == 8784
    assert get_index_info(tmp_path, "casks")["count"] == 7936
    assert get_index_info(tmp_path, "linux-apps")["count"] == 4698
