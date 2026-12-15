"""The sync workflow passes --force to every sync script (#9)."""

import importlib

import pytest

SCRIPTS = ["sync", "sync_casks", "sync_linux_apps", "sync_vulns"]


@pytest.mark.parametrize("module_name", SCRIPTS)
def test_force_is_accepted(module_name: str) -> None:
    parser = importlib.import_module(module_name).build_parser()

    args = parser.parse_args(["--output", "out", "--force"])

    assert args.force is True


@pytest.mark.parametrize("module_name", SCRIPTS)
def test_force_defaults_to_off(module_name: str) -> None:
    parser = importlib.import_module(module_name).build_parser()

    args = parser.parse_args(["--output", "out"])

    assert args.force is False


@pytest.mark.parametrize("module_name", ["sync", "sync_casks"])
def test_full_is_kept_as_an_alias(module_name: str) -> None:
    parser = importlib.import_module(module_name).build_parser()

    args = parser.parse_args(["--full"])

    assert args.force is True


@pytest.mark.parametrize("module_name", SCRIPTS)
def test_unknown_flags_are_still_rejected(module_name: str) -> None:
    parser = importlib.import_module(module_name).build_parser()

    with pytest.raises(SystemExit):
        parser.parse_args(["--no-such-flag"])
