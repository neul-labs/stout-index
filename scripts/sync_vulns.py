#!/usr/bin/env python3
"""
stout vulnerability index sync script.

Fetches vulnerability data from OSV (Open Source Vulnerabilities) and builds:
1. SQLite vulnerability database (vulnerabilities/index.db.zst)
2. Manifest file with checksums

Data sources:
- OSV API: https://api.osv.dev/v1/query
- Formula-to-ecosystem mappings from local mappings file
"""

import argparse
import asyncio
import hashlib
import json
import logging
import sqlite3
from datetime import datetime
from pathlib import Path

import aiohttp
import zstandard as zstd
from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger(__name__)

# OSV API endpoint
OSV_API = "https://api.osv.dev/v1/query"

# Compression level (19 = max)
ZSTD_LEVEL = 19

# Concurrency settings
MAX_CONCURRENT_QUERIES = 10
OSV_MAX_ATTEMPTS = 4
OSV_RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


class OsvQueryError(RuntimeError):
    """An OSV query failed after retries; never publish it as no vulnerabilities."""


class _RetryableOsvError(OsvQueryError):
    """A failure worth retrying, unlike a permanent 4xx."""

# Default ecosystem mappings for common formulas
# Maps formula name -> (ecosystem, package_name)
DEFAULT_MAPPINGS = {
    # Languages / Runtimes
    "node": ("npm", "node"),
    "node@20": ("npm", "node"),
    "node@22": ("npm", "node"),
    "python@3.11": ("PyPI", "cpython"),
    "python@3.12": ("PyPI", "cpython"),
    "python@3.13": ("PyPI", "cpython"),
    "ruby": ("RubyGems", "ruby"),
    "go": ("Go", "stdlib"),
    "rust": ("crates.io", "rust"),
    # Common tools
    "openssl": ("OSS-Fuzz", "openssl"),
    "openssl@3": ("OSS-Fuzz", "openssl"),
    "curl": ("OSS-Fuzz", "curl"),
    "wget": ("OSS-Fuzz", "wget"),
    "git": ("OSS-Fuzz", "git"),
    "sqlite": ("OSS-Fuzz", "sqlite3"),
    "zlib": ("OSS-Fuzz", "zlib"),
    "libpng": ("OSS-Fuzz", "libpng"),
    "libjpeg": ("OSS-Fuzz", "libjpeg-turbo"),
    "libxml2": ("OSS-Fuzz", "libxml2"),
    "libxslt": ("OSS-Fuzz", "libxslt"),
    "pcre2": ("OSS-Fuzz", "pcre2"),
    "jq": ("GitHub", "jqlang/jq"),
    "ripgrep": ("crates.io", "ripgrep"),
    "fd": ("crates.io", "fd-find"),
    "bat": ("crates.io", "bat"),
    "exa": ("crates.io", "exa"),
    "eza": ("crates.io", "eza"),
    "fzf": ("Go", "github.com/junegunn/fzf"),
    "gh": ("Go", "github.com/cli/cli"),
    # Databases
    "postgresql": ("OSS-Fuzz", "postgresql"),
    "postgresql@15": ("OSS-Fuzz", "postgresql"),
    "postgresql@16": ("OSS-Fuzz", "postgresql"),
    "mysql": ("OSS-Fuzz", "mysql-server"),
    "redis": ("OSS-Fuzz", "redis"),
    # Web / Network
    "nginx": ("OSS-Fuzz", "nginx"),
    "apache-httpd": ("OSS-Fuzz", "httpd"),
    "haproxy": ("OSS-Fuzz", "haproxy"),
    # Development tools
    "cmake": ("OSS-Fuzz", "cmake"),
    "meson": ("PyPI", "meson"),
    "ninja": ("GitHub", "ninja-build/ninja"),
    # Crypto
    "gnupg": ("OSS-Fuzz", "gnupg"),
    "gpg": ("OSS-Fuzz", "gnupg"),
    "libsodium": ("OSS-Fuzz", "libsodium"),
    # Image / Media
    "ffmpeg": ("OSS-Fuzz", "ffmpeg"),
    "imagemagick": ("OSS-Fuzz", "imagemagick"),
    # JSON / Data
    "yq": ("Go", "github.com/mikefarah/yq"),
    "jsonnet": ("GitHub", "google/jsonnet"),
}


def load_mappings(mappings_file: Path | None) -> dict[str, tuple[str, str]]:
    """Load formula-to-ecosystem mappings."""
    mappings = DEFAULT_MAPPINGS.copy()

    if mappings_file and mappings_file.exists():
        log.info(f"Loading additional mappings from {mappings_file}")
        with open(mappings_file) as f:
            custom = json.load(f)
            for formula, info in custom.items():
                mappings[formula] = (info["ecosystem"], info["package"])

    return mappings


async def query_osv(
    session: aiohttp.ClientSession,
    ecosystem: str,
    package: str,
    semaphore: asyncio.Semaphore,
) -> list[dict]:
    """Query OSV API for vulnerabilities affecting a package."""
    payload = {"package": {"name": package, "ecosystem": ecosystem}}
    for attempt in range(1, OSV_MAX_ATTEMPTS + 1):
        delay = 2 ** (attempt - 1)
        try:
            async with semaphore, session.post(OSV_API, json=payload) as response:
                if response.status in OSV_RETRYABLE_STATUSES:
                    retry_after = response.headers.get("Retry-After")
                    if retry_after:
                        try:
                            delay = min(float(retry_after), 60.0)
                        except ValueError:
                            pass
                    raise _RetryableOsvError(f"OSV returned {response.status}")
                if response.status >= 400:
                    # A permanent 4xx (other than 429 above) will not succeed on retry.
                    raise OsvQueryError(
                        f"OSV query failed for {ecosystem}/{package}: "
                        f"OSV returned {response.status}"
                    )
                data = await response.json()
                return data.get("vulns", [])
        except (aiohttp.ClientError, TimeoutError, _RetryableOsvError) as e:
            if attempt == OSV_MAX_ATTEMPTS:
                raise OsvQueryError(f"OSV query failed for {ecosystem}/{package}: {str(e) or type(e).__name__}") from e
            log.warning(f"OSV query failed for {ecosystem}/{package} "
                        f"(attempt {attempt}/{OSV_MAX_ATTEMPTS}), retrying in {delay}s: {str(e) or type(e).__name__}")
            await asyncio.sleep(delay)
    raise AssertionError("unreachable")


def _cvss_rating(score: float) -> str | None:
    """The CVSS qualitative rating of a base score (the same scale for v3 and v4)."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return None


def _cvss_severity(severities: list[dict]) -> str | None:
    """The rating of the best CVSS vector: v4 first, then v3.

    CVSS_V2 entries are skipped: OSV rarely has them without a v3 vector,
    and v2 uses a different rating scale.
    """
    calculators = {"CVSS_V4": CVSS4, "CVSS_V3": CVSS3}
    for kind, calculator in calculators.items():
        for sev in severities:
            if sev.get("type") != kind:
                continue
            try:
                score = float(calculator(sev.get("score", "")).base_score)
            except CVSSError:
                continue
            if rating := _cvss_rating(score):
                return rating
    return None


def extract_severity(vuln: dict) -> str | None:
    """Extract severity from vulnerability data."""
    # Compute the CVSS base score from the vector (v4, then v3)
    if severity := _cvss_severity(vuln.get("severity") or []):
        return severity

    # Try database_specific severity
    if db_specific := vuln.get("database_specific", {}):
        if severity := db_specific.get("severity"):
            return severity.lower()

    # Try ecosystem_specific severity
    for affected in vuln.get("affected", []):
        if eco_specific := affected.get("ecosystem_specific", {}):
            if severity := eco_specific.get("severity"):
                return severity.lower()

    return None


def extract_fixed_version(vuln: dict) -> str | None:
    """Extract the fixed version from vulnerability data."""
    for affected in vuln.get("affected", []):
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                if fixed := event.get("fixed"):
                    return fixed
    return None


def extract_affected_versions(vuln: dict) -> str | None:
    """Extract affected version range as a string."""
    ranges = []
    for affected in vuln.get("affected", []):
        # Try versions list first
        if versions := affected.get("versions"):
            return ", ".join(versions[:5])  # Limit to first 5

        # Try ranges
        for rng in affected.get("ranges", []):
            range_str = ""
            for event in rng.get("events", []):
                if introduced := event.get("introduced"):
                    range_str = f">={introduced}"
                if fixed := event.get("fixed"):
                    range_str += f", <{fixed}"
                if last_affected := event.get("last_affected"):
                    range_str += f", <={last_affected}"
            if range_str:
                ranges.append(range_str)

    return "; ".join(ranges) if ranges else None


def create_database(db_path: Path) -> sqlite3.Connection:
    """Create SQLite database with vulnerability schema."""
    log.info(f"Creating database at {db_path}")

    # Remove existing database
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(db_path)

    # Create schema
    conn.executescript(
        """
        -- Vulnerability records
        CREATE TABLE vulnerabilities (
            id TEXT PRIMARY KEY,              -- CVE-2023-50246 or GHSA-xxx
            summary TEXT,
            details TEXT,
            severity TEXT,                    -- critical, high, medium, low
            published TEXT,
            modified TEXT,
            references_json TEXT              -- JSON array of reference URLs
        );

        -- Affected formula packages
        CREATE TABLE affected_packages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vuln_id TEXT NOT NULL,
            formula TEXT NOT NULL,            -- stout formula name
            ecosystem TEXT,                   -- Original ecosystem (npm, PyPI, etc.)
            package TEXT,                     -- Original package name
            affected_versions TEXT,           -- Version range expression
            fixed_version TEXT,
            FOREIGN KEY (vuln_id) REFERENCES vulnerabilities(id)
        );

        -- Formula to vulnerability mapping (quick lookups)
        CREATE INDEX idx_affected_formula ON affected_packages(formula);
        CREATE INDEX idx_affected_vuln ON affected_packages(vuln_id);

        -- Index metadata
        CREATE TABLE meta (
            key TEXT PRIMARY KEY,
            value TEXT
        );

        -- Statistics
        CREATE TABLE stats (
            ecosystem TEXT PRIMARY KEY,
            vuln_count INTEGER DEFAULT 0,
            package_count INTEGER DEFAULT 0
        );
    """
    )

    return conn


def compress_database(db_path: Path) -> tuple[bytes, str]:
    """Compress database with zstd and return (compressed_bytes, hash)."""
    db_bytes = db_path.read_bytes()
    compressor = zstd.ZstdCompressor(level=ZSTD_LEVEL)
    compressed = compressor.compress(db_bytes)
    hash_val = hashlib.sha256(compressed).hexdigest()
    return compressed, hash_val


async def fetch_vulns_for_formula(
    session: aiohttp.ClientSession,
    formula: str,
    ecosystem: str,
    package: str,
    semaphore: asyncio.Semaphore,
) -> tuple[str, str, str, list[dict]]:
    """Fetch vulnerabilities for a single formula. Returns (formula, ecosystem, package, vulns)."""
    vulns = await query_osv(session, ecosystem, package, semaphore)
    return formula, ecosystem, package, vulns


async def sync_vulnerabilities(
    output_dir: Path,
    mappings: dict[str, tuple[str, str]],
) -> dict:
    """
    Sync vulnerabilities from OSV API.

    Returns manifest dict.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    # Create vulnerabilities directory
    vulns_dir = output_dir / "vulnerabilities"
    vulns_dir.mkdir(exist_ok=True)

    # Create database
    db_path = vulns_dir / "index.db"
    conn = create_database(db_path)
    cursor = conn.cursor()

    vuln_count = 0
    affected_count = 0
    package_count = 0
    stats: dict[str, dict] = {}

    log.info(f"Querying OSV for {len(mappings)} formula mappings...")

    # Query OSV in parallel using async
    semaphore = asyncio.Semaphore(MAX_CONCURRENT_QUERIES)

    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=30)
    ) as session:
        tasks = [
            fetch_vulns_for_formula(session, formula, eco, pkg, semaphore)
            for formula, (eco, pkg) in mappings.items()
        ]

        results = await asyncio.gather(*tasks, return_exceptions=True)

    # Process results
    formula_vulns: dict[str, tuple[str, str, list[dict]]] = {}
    failures: list[Exception] = []
    for result in results:
        if isinstance(result, Exception):
            log.error(f"Error fetching vulnerabilities: {result}")
            failures.append(result)
            continue
        formula, ecosystem, package, vulns = result
        if vulns:
            formula_vulns[formula] = (ecosystem, package, vulns)
            log.debug(f"  {formula}: {len(vulns)} vulnerabilities")

    if failures:
        # A failed query must not publish as "no vulnerabilities" (#10):
        # fail the sync so the previous index stays in place.
        raise OsvQueryError(
            f"{len(failures)} OSV quer{'y' if len(failures) == 1 else 'ies'} failed; "
            "refusing to publish an incomplete vulnerability index"
        )
    log.info(f"Found vulnerabilities for {len(formula_vulns)} formulas")

    # Process results and insert into database
    seen_vulns: set[str] = set()

    for formula, (ecosystem, package, vulns) in formula_vulns.items():
        package_count += 1

        # Track ecosystem stats
        if ecosystem not in stats:
            stats[ecosystem] = {"vuln_count": 0, "package_count": 0}
        stats[ecosystem]["package_count"] += 1

        for vuln in vulns:
            vuln_id = vuln.get("id", "")
            if not vuln_id:
                continue

            # Insert vulnerability if not seen
            if vuln_id not in seen_vulns:
                seen_vulns.add(vuln_id)
                vuln_count += 1
                stats[ecosystem]["vuln_count"] += 1

                # Extract references
                references = [
                    ref.get("url") for ref in vuln.get("references", []) if ref.get("url")
                ]

                cursor.execute(
                    """
                    INSERT OR IGNORE INTO vulnerabilities
                    (id, summary, details, severity, published, modified, references_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        vuln_id,
                        vuln.get("summary"),
                        vuln.get("details"),
                        extract_severity(vuln),
                        vuln.get("published"),
                        vuln.get("modified"),
                        json.dumps(references) if references else None,
                    ),
                )

            # Insert affected package mapping
            cursor.execute(
                """
                INSERT INTO affected_packages
                (vuln_id, formula, ecosystem, package, affected_versions, fixed_version)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    vuln_id,
                    formula,
                    ecosystem,
                    package,
                    extract_affected_versions(vuln),
                    extract_fixed_version(vuln),
                ),
            )
            affected_count += 1

    # Insert stats
    for ecosystem, data in stats.items():
        cursor.execute(
            "INSERT INTO stats (ecosystem, vuln_count, package_count) VALUES (?, ?, ?)",
            (ecosystem, data["vuln_count"], data["package_count"]),
        )

    # Set metadata
    version = datetime.utcnow().strftime("%Y.%m.%d.%H%M")
    cursor.execute("INSERT INTO meta (key, value) VALUES ('version', ?)", (version,))
    cursor.execute(
        "INSERT INTO meta (key, value) VALUES ('created_at', ?)",
        (datetime.utcnow().isoformat(),),
    )
    cursor.execute(
        "INSERT INTO meta (key, value) VALUES ('vuln_count', ?)", (str(vuln_count),)
    )
    cursor.execute(
        "INSERT INTO meta (key, value) VALUES ('affected_count', ?)", (str(affected_count),)
    )
    cursor.execute(
        "INSERT INTO meta (key, value) VALUES ('formula_count', ?)", (str(package_count),)
    )

    conn.commit()
    conn.close()

    log.info(f"Processed {vuln_count} unique vulnerabilities")
    log.info(f"Mapped to {affected_count} formula-vulnerability pairs")
    log.info(f"Covered {package_count} formulas")

    # Compress database
    log.info("Compressing database...")
    compressed, db_hash = compress_database(db_path)

    compressed_path = vulns_dir / "index.db.zst"
    compressed_path.write_bytes(compressed)

    db_size = db_path.stat().st_size

    # Remove uncompressed database
    db_path.unlink()

    log.info(
        f"Database: {db_size} bytes -> {len(compressed)} bytes "
        f"({len(compressed)/db_size*100:.1f}%)"
    )

    # Create manifest
    manifest = {
        "version": version,
        "index_version": version,
        "index_sha256": db_hash,
        "index_size": len(compressed),
        "vulnerability_count": vuln_count,
        "affected_mapping_count": affected_count,
        "formula_count": package_count,
        "ecosystems": list(stats.keys()),
        "created_at": datetime.utcnow().isoformat() + "Z",
    }

    manifest_path = vulns_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))

    log.info(f"Created manifest: {manifest_path}")

    return manifest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Sync stout vulnerability index from OSV"
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=Path("."),
        help="Output directory (default: current directory)",
    )
    parser.add_argument(
        "--mappings",
        "-m",
        type=Path,
        help="Path to formula_ecosystems.json mappings file",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be done without writing files",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help=(
            "Accepted so the workflow's \"Force full rebuild\" input works. Every run "
            "already rebuilds the index and rewrites every file, so this changes nothing."
        ),
    )
    return parser


async def main_async():
    args = build_parser().parse_args()

    # Load mappings
    mappings = load_mappings(args.mappings)
    log.info(f"Loaded {len(mappings)} formula mappings")

    if args.dry_run:
        log.info("Dry run mode - no files will be written")
        log.info(f"Would query OSV for {len(mappings)} formulas:")
        for formula, (eco, pkg) in sorted(mappings.items())[:20]:
            log.info(f"  {formula} -> {eco}/{pkg}")
        if len(mappings) > 20:
            log.info(f"  ... and {len(mappings) - 20} more")
        return

    manifest = await sync_vulnerabilities(args.output, mappings)

    log.info("Sync complete!")
    log.info(f"  Version: {manifest['version']}")
    log.info(f"  Vulnerabilities: {manifest['vulnerability_count']}")
    log.info(f"  Mappings: {manifest['affected_mapping_count']}")
    log.info(f"  Formulas: {manifest['formula_count']}")
    log.info(f"  Index size: {manifest['index_size']} bytes")


def main():
    asyncio.run(main_async())


if __name__ == "__main__":
    main()
