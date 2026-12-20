"""Command-line interface for the first platform module: CVE intelligence ingestion."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

from vuln_assess.config import Settings
from vuln_assess.nvd.client import NvdApiError, NvdClient, utc_api_timestamp
from vuln_assess.nvd.parser import parse_cve_item
from vuln_assess.storage.database import VulnerabilityDatabase


LOG_FORMAT = "%(asctime)s | %(levelname)s | %(name)s | %(message)s"


def _settings_and_db() -> tuple[Settings, VulnerabilityDatabase]:
    settings = Settings.from_env()
    database = VulnerabilityDatabase(settings.database_path)
    database.initialize()
    return settings, database


def _safe_excerpt(value: str | None, max_length: int = 88) -> str:
    if not value:
        return ""
    value = " ".join(value.split())
    return value if len(value) <= max_length else value[: max_length - 3] + "..."


def _print_table(rows: list[dict[str, Any]]) -> None:
    if not rows:
        print("No vulnerability records found.")
        return
    columns = ["CVE ID", "CVSS", "Severity", "KEV", "Published", "Description"]
    formatted = []
    for row in rows:
        score = f"{row['cvss_score']:.1f}" if row.get("cvss_score") is not None else "N/A"
        formatted.append(
            [
                str(row.get("cve_id") or ""),
                score,
                str(row.get("cvss_severity") or "UNKNOWN"),
                "Yes" if row.get("cisa_kev") else "No",
                str(row.get("published") or "")[:10],
                _safe_excerpt(row.get("description"), 62),
            ]
        )
    widths = [max(len(columns[i]), *(len(row[i]) for row in formatted)) for i in range(len(columns))]
    print(" | ".join(columns[i].ljust(widths[i]) for i in range(len(columns))))
    print("-+-".join("-" * width for width in widths))
    for row in formatted:
        print(" | ".join(row[i].ljust(widths[i]) for i in range(len(columns))))


def cmd_init_db(_: argparse.Namespace) -> int:
    settings, database = _settings_and_db()
    print(f"Database initialized: {database.path.resolve()}")
    print(f"Configured NVD endpoint: {settings.nvd_base_url}")
    print("NVD API key: configured" if settings.nvd_api_key else "NVD API key: not configured (lower request rate)")
    return 0


def _ingest(
    *,
    database: VulnerabilityDatabase,
    iterator,
    label: str,
) -> int:
    seen = 0
    inserted_or_updated = 0
    batch = []
    try:
        for raw_item in iterator:
            batch.append(parse_cve_item(raw_item))
            seen += 1
            if len(batch) >= 100:
                inserted_or_updated += database.upsert_many(batch)
                batch.clear()
                print(f"Processed {seen} records...", flush=True)
        if batch:
            inserted_or_updated += database.upsert_many(batch)
    except (NvdApiError, ValueError) as exc:
        print(f"Ingestion failed: {exc}", file=sys.stderr)
        return 2
    print(f"{label}: received {seen}; inserted/updated {inserted_or_updated} records.")
    print(f"Local database now contains {database.count_cves()} CVE records.")
    return 0


def cmd_fetch(args: argparse.Namespace) -> int:
    settings, database = _settings_and_db()
    client = NvdClient(settings)
    if args.cve_id:
        iterator = client.iter_cves(cve_id=args.cve_id, limit=1)
        label = f"CVE lookup {args.cve_id.upper()}"
    else:
        iterator = client.iter_cves(keyword=args.keyword, limit=args.limit)
        label = f"Keyword search '{args.keyword}'"
    return _ingest(
        database=database,
        iterator=iterator,
        label=label,
    )


def cmd_sync(args: argparse.Namespace) -> int:
    settings, database = _settings_and_db()
    client = NvdClient(settings)
    end = datetime.now(timezone.utc)
    previous = database.get_state("last_successful_nvd_sync")
    if args.days is not None:
        start = end - timedelta(days=args.days)
    elif previous:
        try:
            start = datetime.fromisoformat(previous.replace("Z", "+00:00")) - timedelta(minutes=2)
        except ValueError:
            print("Stored sync timestamp is invalid; using the initial lookback window.", file=sys.stderr)
            start = end - timedelta(days=args.initial_days)
    else:
        start = end - timedelta(days=args.initial_days)

    # NVD permits a maximum 120-day range per date-filtered request. Use <=119-day slices.
    records_seen = 0
    records_saved = 0
    window_start = start
    try:
        while window_start < end:
            window_end = min(window_start + timedelta(days=119), end)
            print(
                f"Syncing modified CVEs: {utc_api_timestamp(window_start)} to "
                f"{utc_api_timestamp(window_end)}",
                flush=True,
            )
            batch = []
            iterator = client.iter_cves(
                last_modified_start=utc_api_timestamp(window_start),
                last_modified_end=utc_api_timestamp(window_end),
            )
            for raw_item in iterator:
                batch.append(parse_cve_item(raw_item))
                records_seen += 1
                if len(batch) >= 100:
                    records_saved += database.upsert_many(batch)
                    batch.clear()
            if batch:
                records_saved += database.upsert_many(batch)
            window_start = window_end
    except (NvdApiError, ValueError) as exc:
        print(f"Synchronization failed: {exc}", file=sys.stderr)
        return 2

    database.set_state("last_successful_nvd_sync", utc_api_timestamp(end))
    print(f"Sync complete: received {records_seen}; inserted/updated {records_saved} records.")
    print(f"Local database now contains {database.count_cves()} CVE records.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    _, database = _settings_and_db()
    _print_table(
        database.list_cves(severity=args.severity, kev_only=args.kev_only, limit=args.limit)
    )
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    _, database = _settings_and_db()
    record = database.get_cve(args.cve_id)
    if not record:
        print(f"{args.cve_id.upper()} is not in the local database.", file=sys.stderr)
        return 1
    record = database.decode_json_fields(record)
    print(json.dumps(record, indent=2, ensure_ascii=False))
    return 0


def cmd_stats(_: argparse.Namespace) -> int:
    _, database = _settings_and_db()
    print(f"Total CVE records: {database.count_cves()}")
    counts = database.severity_counts()
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"):
        if severity in counts:
            print(f"{severity:>8}: {counts[severity]}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln-assess",
        description="Vulnerability Assessment Platform — CVE/NVD intelligence module",
    )
    parser.add_argument("--verbose", action="store_true", help="enable debug logging")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init-db", help="create or update the local SQLite schema")
    init_parser.set_defaults(func=cmd_init_db)

    fetch_parser = subparsers.add_parser("fetch", help="retrieve CVEs from the NVD API")
    selector = fetch_parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--cve-id", help="retrieve one CVE, e.g. CVE-2021-44228")
    selector.add_argument("--keyword", help="search NVD CVE metadata using a keyword")
    fetch_parser.add_argument("--limit", type=int, default=100, help="maximum records for keyword search (default: 100)")
    fetch_parser.set_defaults(func=cmd_fetch)

    sync_parser = subparsers.add_parser("sync", help="synchronize recently modified CVEs")
    sync_parser.add_argument(
        "--days",
        type=int,
        default=None,
        help="explicit lookback period (1–120 days); otherwise continue from the previous successful sync",
    )
    sync_parser.add_argument(
        "--initial-days",
        type=int,
        default=7,
        help="lookback on the first run when there is no saved sync cursor (default: 7)",
    )
    sync_parser.set_defaults(func=cmd_sync)

    list_parser = subparsers.add_parser("list", help="list locally stored vulnerabilities")
    list_parser.add_argument(
        "--severity", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]
    )
    list_parser.add_argument("--kev-only", action="store_true", help="show records with a CISA KEV date")
    list_parser.add_argument("--limit", type=int, default=20, help="number of records to display (1–1000)")
    list_parser.set_defaults(func=cmd_list)

    show_parser = subparsers.add_parser("show", help="display one locally stored CVE as JSON")
    show_parser.add_argument("cve_id", help="CVE identifier")
    show_parser.set_defaults(func=cmd_show)

    stats_parser = subparsers.add_parser("stats", help="show local database counts")
    stats_parser.set_defaults(func=cmd_stats)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "sync":
        if args.days is not None and not 1 <= args.days <= 120:
            parser.error("sync --days must be between 1 and 120")
        if not 1 <= args.initial_days <= 120:
            parser.error("sync --initial-days must be between 1 and 120")
    if args.command == "fetch" and args.limit < 1:
        parser.error("fetch --limit must be at least 1")
    if args.command == "list" and not 1 <= args.limit <= 1000:
        parser.error("list --limit must be between 1 and 1000")

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format=LOG_FORMAT)
    return int(args.func(args))
