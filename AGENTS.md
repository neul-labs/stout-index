# AGENTS.md

Notes for coding agents (and humans) working on stout-index, the pre-built package index that [stout](https://github.com/neul-labs/stout) downloads.

## Do not clone the whole repository

The history is very large (see #1). Work on the scripts with a shallow, sparse clone:

```sh
git clone --depth 1 --filter=blob:none --sparse https://github.com/neul-labs/stout-index
cd stout-index
git sparse-checkout set scripts .github
```

## Commands

The scripts are Python 3.11+ managed with `uv` (`scripts/pyproject.toml`, `scripts/uv.lock`). These match `.github/workflows/sync.yml`:

```sh
cd scripts
uv sync
uv run python sync.py --output ../            # formulas
uv run python sync_casks.py --output ../      # casks
uv run python sync_linux_apps.py --output ../ # AppImage / Flatpak apps
uv run python sync_vulns.py --output ../      # OSV vulnerabilities
uv run python update_manifest.py --output ../ # manifest.json
uv run python verify_index.py --output ../    # verify checksums, DB integrity, counts
uv run pytest                                 # unit tests
uv run ruff check .                           # lint (ruff is in the dev group)
uv run mypy .                                 # type check (mypy is in the dev group)
```

The sync scripts download the full Homebrew and OSV data and write hundreds of MB of output. For most changes you do not need to run them end to end; test the transform functions directly instead (see #4).

## Layout

- `scripts/`: the sync scripts. Each fetches upstream data, transforms it into stout's format, builds a SQLite database and writes zstd-compressed files.
- `formulas/`, `casks/`, `linux-apps/`, `vulnerabilities/`: generated output (`index.db.zst` plus per-package `data/**/*.json.zst`).
- `manifest.json`: generated version, checksums and counts that stout reads first.
- `.github/workflows/sync.yml`: runs every 4 hours and commits the regenerated output to `main`.

## Conventions

- Never edit generated files (`*.zst`, `manifest.json`) by hand. Change the scripts; the scheduled sync regenerates the output.
- The output format is read by stout's `stout-index` crate (`crates/stout-index/src/` in the stout repo). A change to a field name or table schema needs a matching change there, so open the stout PR first or at the same time.
- Tests must not make network calls; use small hand-written fixtures.

## Do not touch

- `README.md`; it is being revised separately.
- `.github/workflows/sync.yml` and `keys/`, unless an issue specifically asks for it. The workflow pushes to `main` with maintainer secrets.

## Picking work

- Look for issues labelled [`agent-ready`](https://github.com/neul-labs/stout-index/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready): they name the files involved and list "Done when" criteria.
- All open work is on the roadmap board: https://github.com/orgs/neul-labs/projects/1
- Comment on the issue to claim it, keep the PR to one issue, and link it with `Fixes #N`.
- The organization [CONTRIBUTING.md](https://github.com/neul-labs/.github/blob/main/CONTRIBUTING.md) covers the PR flow.
