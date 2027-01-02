# Changelog

All notable changes to the index format and the sync tooling are documented in this file.
The index data itself is refreshed continuously on `main` by the Sync Index workflow and is not listed here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Pre-computed, zstd-compressed SQLite indexes with FTS5 search for Homebrew formulae, casks, Linux apps (AppImageHub and Flathub) and OSV vulnerabilities, plus per-package JSON files and a root `manifest.json` with counts, checksums and sizes.
- Ed25519 signatures for the indexes when a signing key is configured.
- Automatic sync every 4 hours, on changes to the sync scripts, and on manual dispatch.
- Integrity check before each commit: index checksums, SQLite tables and package counts are verified, and a large drop in counts stops the sync (#14).
- `FORMAT.md`, which documents the SQLite tables, per-package JSON, signatures and the stability guarantees for third-party consumers (#15).

### Changed
- Vulnerability severity is computed from the CVSS v4 or v3 base score with the standard ratings, so critical issues are now rated `critical` (#8).

### Fixed
- OSV query failures are retried with backoff and then fail the vulnerability sync, instead of publishing the affected package as having no vulnerabilities (#10).
- Every sync script accepts `--force`, so the workflow's "Force full rebuild" option no longer stops the run (#11).

[Unreleased]: https://github.com/neul-labs/stout-index/commits/main
