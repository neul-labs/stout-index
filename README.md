# stout-index

[![Sync Index](https://github.com/neul-labs/stout-index/actions/workflows/sync.yml/badge.svg)](https://github.com/neul-labs/stout-index/actions/workflows/sync.yml)
[![License](https://img.shields.io/github/license/neul-labs/stout-index)](LICENSE)

**The pre-computed package index that powers [stout](https://github.com/neul-labs/stout) — a fast, Rust-based drop-in replacement for the Homebrew CLI.** This repo ships ready-to-query formula, cask, Linux-app, and vulnerability indexes so stout can search and resolve packages instantly instead of parsing Ruby at runtime.

**[stout website](https://stout.neullabs.com) · [Documentation](https://docs.neullabs.com/stout) · [Neul Labs](https://www.neullabs.com)**

## Overview

This repository contains pre-processed package metadata that stout downloads for instant searches and queries. By pre-computing indexes at build time rather than runtime, stout answers searches and queries much faster than traditional package managers (a reproducible benchmark is tracked in [neul-labs/stout#31](https://github.com/neul-labs/stout/issues/31)).

For full SQLite table definitions, per-package JSON shapes, and Ed25519 signature verification details, see [FORMAT.md](FORMAT.md).

## Index Structure

```
stout-index/
├── manifest.json           # Version info, checksums, package counts
├── formulas/
│   ├── index.db.zst        # SQLite database with FTS5 search (~1.5MB)
│   └── data/
│       ├── a/
│       │   ├── aom.json.zst
│       │   └── ...
│       ├── b/
│       └── ...
├── casks/
│   ├── index.db.zst        # Cask metadata database
│   └── data/
│       └── <letter>/<token>.json.zst
├── linux-apps/
│   ├── index.db.zst        # AppImage/Flatpak index
│   └── data/
│       └── <id>.json.zst
└── vulnerabilities/
    └── index.db.zst        # CVE mappings for audit
```

## Automatic Updates

This index is automatically updated via GitHub Actions:

| Schedule | Workflow | Description |
|----------|----------|-------------|
| Every 4 hours | `sync.yml` | Full sync of all indexes |
| On push to main | `sync.yml` | Triggered on script changes |
| Manual | `sync.yml` | Dispatch via Actions UI |

## Data Sources

| Index | Source | Update Frequency |
|-------|--------|------------------|
| Formulas | [Homebrew Formula API](https://formulae.brew.sh/api/formula.json) | Daily |
| Casks | [Homebrew Cask API](https://formulae.brew.sh/api/cask.json) | Daily |
| Linux Apps | AppImageHub + Flathub | Daily |
| Vulnerabilities | [OSV Database](https://osv.dev) | Daily |

## Using the Index

### For stout Users

stout automatically downloads and caches this index:

```bash
# Update to latest index
stout update

# Force re-download
stout update --force
```

### For Developers

The index can be accessed directly:

```bash
# Base URL
https://raw.githubusercontent.com/neul-labs/stout-index/main/

# Manifest (version info)
curl -s https://raw.githubusercontent.com/neul-labs/stout-index/main/manifest.json

# Formula index (compressed SQLite)
curl -LO https://raw.githubusercontent.com/neul-labs/stout-index/main/formulas/index.db.zst

# Individual formula
curl -s https://raw.githubusercontent.com/neul-labs/stout-index/main/formulas/data/j/jq.json.zst | zstd -d
```

## Manifest Schema

```json
{
  "version": "2024.01.15.1200",
  "created_at": "2024-01-15T12:00:00Z",
  "stout_min_version": "0.1.0",
  "indexes": {
    "formulas": {
      "count": 8000,
      "db_sha256": "abc123...",
      "db_size": 1500000,
      "updated_at": "2024-01-15T12:00:00Z"
    },
    "casks": {
      "count": 6000,
      "db_sha256": "def456...",
      "db_size": 800000,
      "updated_at": "2024-01-15T12:00:00Z"
    },
    "linux_apps": {
      "count": 2000,
      "db_sha256": "789abc...",
      "db_size": 300000,
      "updated_at": "2024-01-15T12:00:00Z"
    },
    "vulnerabilities": {
      "count": 5000,
      "db_sha256": "xyz789...",
      "db_size": 200000,
      "updated_at": "2024-01-15T12:00:00Z"
    }
  }
}
```

## Local Development

### Prerequisites

- Python 3.11+
- [uv](https://github.com/astral-sh/uv) (recommended) or pip
- zstd

### Running Sync Scripts

```bash
# Install dependencies
cd scripts
uv sync

# Sync formulas
uv run python sync.py --output ../

# Sync casks
uv run python sync_casks.py --output ../

# Sync Linux apps
uv run python sync_linux_apps.py --output ../

# Sync vulnerabilities
uv run python sync_vulns.py --output ../

# Full sync (all indexes)
./sync_all.sh
```

### Testing Changes

```bash
# Verify manifest
python -c "import json; json.load(open('manifest.json'))"

# Check SQLite database
zstd -d formulas/index.db.zst -o /tmp/index.db
sqlite3 /tmp/index.db "SELECT COUNT(*) FROM formulas"

# Verify individual formula
zstd -d formulas/data/j/jq.json.zst | python -m json.tool
```

## Contributing

To improve the index:

1. Fork this repository
2. Make changes to sync scripts in `scripts/`
3. Test locally with `./scripts/sync_all.sh`
4. Submit a pull request

## Releasing

The index data is published continuously on `main`. Releases mark changes to the index format or the sync tooling:

1. Move the `## [Unreleased]` entries in `CHANGELOG.md` into a new `## [X.Y.Z] - YYYY-MM-DD` section and update the links at the bottom.
2. Merge, then tag `vX.Y.Z` on `main` and push the tag (`git push origin vX.Y.Z`).
3. The release workflow creates the GitHub Release with that changelog section as its notes. It fails if the section is missing.

## Part of the Neul Labs toolchain

stout-index powers [stout](https://github.com/neul-labs/stout), part of the Neul Labs command-line & filesystem toolchain:

| Project | What it does |
|---------|--------------|
| [stout](https://github.com/neul-labs/stout) | A fast, Rust-based drop-in replacement for the Homebrew CLI. |
| [recurl](https://github.com/neul-labs/recurl) | curl that just works — drop-in replacement with automatic anti-bot bypass. |
| [rewget](https://github.com/neul-labs/rewget) | wget, but it works everywhere. |
| [stratafs](https://github.com/neul-labs/stratafs) | A semantic filesystem for AI-era search. |

Explore the full toolchain at [neullabs.com](https://www.neullabs.com).

## License

MIT License - see [LICENSE](LICENSE) for details.

The index data is derived from:
- Homebrew (BSD 2-Clause)
- AppImageHub (various licenses)
- Flathub (various licenses)
- OSV Database (Apache 2.0)
