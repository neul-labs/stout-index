"""Tests for extract_fixed_version in sync_vulns.py (#40).

Hand-written OSV fixtures only; no network calls.
"""

from sync_vulns import extract_fixed_version

GIT_RANGE = {
    "type": "GIT",
    "repo": "https://github.com/example/example",
    "events": [
        {"introduced": "0"},
        {"fixed": "0123456789abcdef0123456789abcdef01234567"},
    ],
}

ECOSYSTEM_RANGE = {
    "type": "ECOSYSTEM",
    "events": [{"introduced": "0"}, {"fixed": "1.2.3"}],
}

SEMVER_RANGE = {
    "type": "SEMVER",
    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
}


def _vuln(*ranges: dict) -> dict:
    return {"affected": [{"ranges": list(ranges)}]}


def test_git_only_returns_none():
    # A GIT "fixed" event is a commit hash, not an upgradeable version.
    assert extract_fixed_version(_vuln(GIT_RANGE)) is None


def test_git_plus_ecosystem_returns_ecosystem_fix():
    assert extract_fixed_version(_vuln(GIT_RANGE, ECOSYSTEM_RANGE)) == "1.2.3"


def test_semver_returns_fix():
    assert extract_fixed_version(_vuln(SEMVER_RANGE)) == "2.0.0"
    assert extract_fixed_version(_vuln(GIT_RANGE, SEMVER_RANGE)) == "2.0.0"


def test_first_non_git_range_wins():
    # Deterministic: document order decides between ECOSYSTEM and SEMVER.
    assert extract_fixed_version(_vuln(ECOSYSTEM_RANGE, SEMVER_RANGE)) == "1.2.3"
    assert extract_fixed_version(_vuln(SEMVER_RANGE, ECOSYSTEM_RANGE)) == "2.0.0"


def test_no_fixed_event_returns_none():
    assert extract_fixed_version({"id": "OSV-2026-1"}) is None
    assert extract_fixed_version({"affected": [{}]}) is None
    unfixed = {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}
    assert extract_fixed_version(_vuln(unfixed)) is None
