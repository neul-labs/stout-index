# stout-index Format Specification

This document describes the file layout, SQLite database schemas, per-package
JSON formats, Ed25519 signatures, and compatibility guarantees for `stout-index`.

## Compatibility and Versioning

Root [`manifest.json`](manifest.json) is the entry point for consumers:

- `version` (string, `YYYY.MM.DD.HHMM`): Snapshot timestamp of the index build.
- `stout_min_version` (string, SemVer): Minimum compatible client version.
  A bump in `stout_min_version` (or an incompatible root `version` scheme change)
  signals a breaking schema change that older clients may not understand.
- `indexes` (object): Entries for `formulas`, `casks`, `linux_apps`, and
  `vulnerabilities`, each carrying `count`, `db_sha256`, `db_size`, and
  `updated_at` (plus `signature` and `signed_at` when signed).

### Stability guarantees for third-party consumers

| Artifact / Field | Stability | Notes |
|---|---|---|
| Root `manifest.json` keys (`version`, `created_at`, `stout_min_version`, `indexes.<name>.{count,db_sha256,db_size,updated_at}`) | Stable | Safe for external tooling to cache and verify. |
| SQLite primary tables (`formulas`, `casks`, `linux_apps`, `vulnerabilities`, `meta`) and FTS5 tables (`formulas_fts`, `casks_fts`, `linux_apps_fts`) | Stable | Columns may be added in backward-compatible updates; check `stout_min_version`. |
| Normalized relation tables (`dependencies`, `bottles`, `aliases`, `cask_artifacts`, `cask_dependencies`, `affected_packages`) | Stable | Keyed cleanly to main package identifiers. |
| Per-package `.json.zst` top-level metadata (`name`, `token`, `version`, `desc`, `homepage`, `license`, `urls`, `bottles`, `dependencies`) | Stable | Mirrors Homebrew/app catalog metadata in stout's schema. |
| Internal `meta` nested metadata (`ruby_source_path`, `tap_git_head`) and SQLite internal `*_fts_*` shadow tables | Unstable / Internal | Used for upstream provenance or SQLite FTS5 storage; do not depend on them directly. |

---

## SQLite Databases (`index.db.zst`)

Each index directory publishes a Zstandard-compressed SQLite 3 database named
`index.db.zst` (plus auxiliary FTS5 shadow tables SQLite creates automatically).

### 1. `formulas/index.db.zst`

Built by `scripts/sync.py`.

#### Table `formulas`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `name` | `TEXT` | `PRIMARY KEY` | Formula name |
| `version` | `TEXT` | `NOT NULL` | Stable version |
| `revision` | `INTEGER` | `DEFAULT 0` | Formula revision |
| `desc` | `TEXT` | — | Short description |
| `homepage` | `TEXT` | — | Project URL |
| `license` | `TEXT` | — | SPDX/license string |
| `tap` | `TEXT` | `DEFAULT 'homebrew/core'` | Tap name |
| `deprecated` | `INTEGER` | `DEFAULT 0` | `1` if deprecated |
| `disabled` | `INTEGER` | `DEFAULT 0` | `1` if disabled |
| `has_bottle` | `INTEGER` | `DEFAULT 1` | `1` if binary bottles exist |
| `json_hash` | `TEXT` | — | SHA-256 hex of compressed formula JSON |
| `updated_at` | `INTEGER` | — | Unix timestamp |

#### Table `formulas_fts` (FTS5)

- Virtual FTS5 table backed by `formulas` (`content='formulas'`, `content_rowid='rowid'`), kept synchronized via `formulas_ai`, `formulas_ad`, and `formulas_au` triggers.
- Indexed columns: `name`, `desc`.

#### Table `dependencies`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `formula` | `TEXT` | `NOT NULL`, `FOREIGN KEY -> formulas(name)` | Formula name |
| `dep_name` | `TEXT` | `NOT NULL` | Dependency name |
| `dep_type` | `TEXT` | `NOT NULL` | One of `runtime`, `build`, `test`, `optional`, `recommended` |

Primary key: `(formula, dep_name, dep_type)`.

#### Table `bottles`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `formula` | `TEXT` | `NOT NULL`, `FOREIGN KEY -> formulas(name)` | Formula name |
| `platform` | `TEXT` | `NOT NULL` | Target tag (e.g. `arm64_sequoia`, `x86_64_linux`) |

Primary key: `(formula, platform)`.

#### Table `aliases`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `alias` | `TEXT` | `PRIMARY KEY` | Formula alias |
| `formula` | `TEXT` | `NOT NULL`, `FOREIGN KEY -> formulas(name)` | Canonical formula name |

#### Table `meta`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `key` | `TEXT` | `PRIMARY KEY` | Metadata key |
| `value` | `TEXT` | — | Metadata value |

Indexes: `idx_dependencies_formula`, `idx_dependencies_dep`, `idx_bottles_formula`, `idx_formulas_tap`.

---

### 2. `casks/index.db.zst`

Built by `scripts/sync_casks.py`.

#### Table `casks`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `token` | `TEXT` | `PRIMARY KEY` | Cask token identifier |
| `name` | `TEXT` | — | Display name(s) |
| `version` | `TEXT` | — | Cask version |
| `sha256` | `TEXT` | — | Installer SHA-256 or `"no_check"` |
| `url` | `TEXT` | — | Download URL |
| `homepage` | `TEXT` | — | Project URL |
| `desc` | `TEXT` | — | Short description |
| `tap` | `TEXT` | `DEFAULT 'homebrew/cask'` | Tap name |
| `auto_updates` | `INTEGER` | `DEFAULT 0` | `1` if self-updating |
| `deprecated` | `INTEGER` | `DEFAULT 0` | `1` if deprecated |
| `disabled` | `INTEGER` | `DEFAULT 0` | `1` if disabled |
| `json_hash` | `TEXT` | — | SHA-256 hex of compressed cask JSON |
| `updated_at` | `INTEGER` | — | Unix timestamp |

#### Table `casks_fts` (FTS5)

- Virtual FTS5 table backed by `casks` (`content='casks'`, `content_rowid='rowid'`), kept synchronized via `casks_ai`, `casks_ad`, and `casks_au` triggers.
- Indexed columns: `token`, `name`, `desc`.

#### Table `cask_artifacts`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `cask` | `TEXT` | `NOT NULL`, `FOREIGN KEY -> casks(token)` | Cask token |
| `artifact_type` | `TEXT` | `NOT NULL` | Artifact type (`app`, `pkg`, `binary`, `zap`, etc.) |
| `source` | `TEXT` | — | Source path/name |
| `target` | `TEXT` | — | Destination path |

#### Table `cask_dependencies`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `cask` | `TEXT` | `NOT NULL`, `FOREIGN KEY -> casks(token)` | Cask token |
| `dep_type` | `TEXT` | `NOT NULL` | Dependency kind (`formula`, `cask`, `macos`, etc.) |
| `dep_value` | `TEXT` | `NOT NULL` | Dependency value |

Primary key: `(cask, dep_type, dep_value)`.

#### Table `meta`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `key` | `TEXT` | `PRIMARY KEY` | Metadata key |
| `value` | `TEXT` | — | Metadata value |

Indexes: `idx_cask_artifacts_cask`, `idx_cask_artifacts_type`, `idx_cask_dependencies_cask`, `idx_casks_tap`.

---

### 3. `linux-apps/index.db.zst`

Built by `scripts/sync_linux_apps.py`.

#### Table `linux_apps`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `token` | `TEXT` | `PRIMARY KEY` | Normalized app token |
| `name` | `TEXT` | `NOT NULL` | Application name |
| `version` | `TEXT` | `NOT NULL` | Version string |
| `desc` | `TEXT` | — | Summary / description |
| `homepage` | `TEXT` | — | Homepage URL |
| `source` | `TEXT` | `NOT NULL` | Catalog source (e.g. `appimage`, `flatpak`) |
| `download_url` | `TEXT` | — | Download / releases URL |
| `sha256` | `TEXT` | — | Optional artifact SHA-256 |
| `icon_url` | `TEXT` | — | Icon path or URL |
| `categories` | `TEXT` | — | Comma-separated category list |
| `license` | `TEXT` | — | License string |
| `flatpak_id` | `TEXT` | — | Flathub application ID |
| `snap_name` | `TEXT` | — | Snap package name |
| `json_hash` | `TEXT` | — | SHA-256 hex of compressed app JSON |

#### Table `linux_apps_fts` (FTS5)

- Virtual FTS5 table backed by `linux_apps` (`content='linux_apps'`, `content_rowid='rowid'`), kept synchronized via `linux_apps_ai`, `linux_apps_ad`, and `linux_apps_au` triggers.
- Indexed columns: `token`, `name`, `desc`, `categories`.

#### Table `meta`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `key` | `TEXT` | `PRIMARY KEY` | Metadata key |
| `value` | `TEXT` | — | Metadata value |

Indexes: `idx_linux_apps_source`, `idx_linux_apps_name`.

---

### 4. `vulnerabilities/index.db.zst`

Built by `scripts/sync_vulns.py`.

#### Table `vulnerabilities`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `id` | `TEXT` | `PRIMARY KEY` | Advisory ID (e.g. `CVE-...`, `GHSA-...`) |
| `summary` | `TEXT` | — | Short advisory title |
| `details` | `TEXT` | — | Detailed description |
| `severity` | `TEXT` | — | Normalized severity: `critical`, `high`, `medium`, `low` |
| `published` | `TEXT` | — | RFC 3339 publication timestamp |
| `modified` | `TEXT` | — | RFC 3339 modification timestamp |
| `references_json` | `TEXT` | — | JSON array of reference URL strings |

#### Table `affected_packages`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Row ID |
| `vuln_id` | `TEXT` | `NOT NULL`, `FOREIGN KEY -> vulnerabilities(id)` | Advisory ID |
| `formula` | `TEXT` | `NOT NULL` | Affected stout formula name |
| `ecosystem` | `TEXT` | — | Upstream OSV ecosystem |
| `package` | `TEXT` | — | Upstream package name |
| `affected_versions` | `TEXT` | — | Version range summary |
| `fixed_version` | `TEXT` | — | First fixed version, if known |

#### Table `meta`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `key` | `TEXT` | `PRIMARY KEY` | Metadata key |
| `value` | `TEXT` | — | Metadata value |

#### Table `stats`

| Column | Type | Constraints / Default | Description |
|---|---|---|---|
| `ecosystem` | `TEXT` | `PRIMARY KEY` | Upstream ecosystem name |
| `vuln_count` | `INTEGER` | `DEFAULT 0` | Advisories affecting that ecosystem |
| `package_count` | `INTEGER` | `DEFAULT 0` | Packages affected in that ecosystem |

Indexes: `idx_affected_formula`, `idx_affected_vuln`.

---

## Per-Package JSON Files (`data/**/*.json.zst`)

Individual package metadata is stored as compact UTF-8 JSON compressed with
Zstandard (`zstd -d`).

### Formula (`formulas/data/<letter>/<name>.json.zst`)

Example (`formulas/data/j/jq.json.zst`, bottles trimmed for brevity):

```json
{
  "name": "jq",
  "version": "1.8.2",
  "revision": 0,
  "desc": "Lightweight and flexible command-line JSON processor",
  "homepage": "https://jqlang.github.io/jq/",
  "license": "MIT",
  "tap": "homebrew/core",
  "urls": {
    "stable": {
      "url": "https://github.com/jqlang/jq/releases/download/jq-1.8.2/jq-1.8.2.tar.gz",
      "sha256": "71b8d6e8f5fe81f6c6d0d110e3892251f6ce76ed095abd315e26e6e1193af3af"
    },
    "head": "https://github.com/jqlang/jq.git"
  },
  "bottles": {
    "arm64_sequoia": {
      "url": "https://ghcr.io/v2/homebrew/core/jq/blobs/sha256:ef70e236f58a8a781436ee400f9bdf847ad7d12e75115871fb6a94b9214a1a41",
      "sha256": "ef70e236f58a8a781436ee400f9bdf847ad7d12e75115871fb6a94b9214a1a41",
      "cellar": ":any"
    }
  },
  "dependencies": {
    "runtime": [],
    "build": ["oniguruma"],
    "test": [],
    "optional": [],
    "recommended": []
  },
  "aliases": [],
  "conflicts_with": [],
  "caveats": null,
  "flags": {
    "keg_only": false,
    "deprecated": false,
    "disabled": false,
    "has_post_install": false
  },
  "service": null,
  "meta": {
    "ruby_source_path": "Formula/j/jq.rb",
    "tap_git_head": "..."
  }
}
```

### Cask (`casks/data/<letter>/<token>.json.zst`)

Example (`casks/data/f/firefox.json.zst`, `zap` stanza trimmed for brevity):

```json
{
  "token": "firefox",
  "name": ["Mozilla Firefox"],
  "version": "162.0",
  "sha256": "5a4df3dcf430831b698bc5ba95a2bf607a05401aab25630223261e382bcdd536",
  "url": "https://download-installer.cdn.mozilla.net/pub/firefox/releases/162.0/mac/en-US/Firefox%20162.0.dmg",
  "homepage": "https://www.mozilla.org/firefox/",
  "desc": "Web browser",
  "tap": "homebrew/cask",
  "artifacts": [
    {"type": "app", "source": "Firefox.app"}
  ],
  "caveats": null,
  "depends_on": {},
  "conflicts_with": null,
  "auto_updates": true,
  "deprecated": false,
  "disabled": false,
  "container": null,
  "meta": {
    "ruby_source_path": "Casks/f/firefox.rb",
    "tap_git_head": "..."
  }
}
```

### Linux App (`linux-apps/data/<letter>/<token>.json.zst`)

AppImageHub entries without a download link are still indexed. Their
`download_url` is `null`. Missing or null category lists become `[]`.

Example (`linux-apps/data/f/f-crm.json.zst`):

```json
{
  "token": "f-crm",
  "name": "F-CRM",
  "version": "latest",
  "desc": "",
  "homepage": "https://github.com/jgaa",
  "source": "appimage",
  "download_url": "https://github.com/jgaa/f-crm/releases",
  "sha256": null,
  "icon_url": "F-CRM/icons/scalable/f-crm.svg",
  "categories": ["Office"],
  "license": "GPL-3.0",
  "flatpak_id": null,
  "snap_name": null
}
```

---

## Signatures (`sign_index.py` & `keys/stout-index.pub`)

When `STOUT_SIGNING_KEY` is configured during a sync run, `scripts/sign_index.py`
signs each per-index `manifest.json` using an **Ed25519** private key whose
matching 32-byte raw public key (hex-encoded) is published at
[`keys/stout-index.pub`](keys/stout-index.pub).

The signed UTF-8 message string has format version `v1`:

```text
stout-index:v1:{index_sha256}:{signed_at}:{index_version}:{formula_count}:{cask_count}
```

Each signed `<index>/manifest.json` stores `version`, `index_version`,
`index_sha256` (SHA-256 hex of `index.db.zst`), `index_size`, `signed_at` (Unix
seconds), `formula_count`, `cask_count`, `signature` (hex-encoded 64-byte Ed25519
signature), and `created_at`.

To verify a downloaded index manifest locally:

```bash
cd scripts
uv run python sign_index.py verify --key ../keys/stout-index.pub --manifest ../formulas/manifest.json
```

---

## Query It Yourself

Download the formula SQLite index, decompress it with `zstd`, and run an FTS5
search with `sqlite3`:

```bash
curl -LO https://raw.githubusercontent.com/neul-labs/stout-index/main/formulas/index.db.zst
zstd -d index.db.zst -o formulas.db
sqlite3 formulas.db \
  "SELECT f.name, f.version, f.desc FROM formulas_fts JOIN formulas f ON formulas_fts.rowid = f.rowid WHERE formulas_fts MATCH 'json' LIMIT 5;"
```
