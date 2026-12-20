"""SQLite persistence for normalized CVE records."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from vuln_assess.models import CVERecord


SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    description TEXT,
    source_identifier TEXT,
    published TEXT,
    last_modified TEXT,
    vuln_status TEXT,
    cvss_version TEXT,
    cvss_score REAL,
    cvss_severity TEXT,
    cvss_vector TEXT,
    cvss_source TEXT,
    cvss_metric_type TEXT,
    cwe_ids_json TEXT NOT NULL DEFAULT '[]',
    cpe_matches_json TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    affected_json TEXT,
    ssvc_json TEXT,
    cisa_kev INTEGER NOT NULL DEFAULT 0,
    raw_json TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cves_cvss_severity ON cves(cvss_severity);
CREATE INDEX IF NOT EXISTS idx_cves_cvss_score ON cves(cvss_score DESC);
CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published DESC);
CREATE INDEX IF NOT EXISTS idx_cves_last_modified ON cves(last_modified DESC);
CREATE INDEX IF NOT EXISTS idx_cves_cisa_kev ON cves(cisa_kev);

CREATE TABLE IF NOT EXISTS app_state (
    state_key TEXT PRIMARY KEY,
    state_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

UPSERT_SQL = """
INSERT INTO cves (
    cve_id, description, source_identifier, published, last_modified, vuln_status,
    cvss_version, cvss_score, cvss_severity, cvss_vector, cvss_source, cvss_metric_type,
    cwe_ids_json, cpe_matches_json, references_json, affected_json, ssvc_json,
    cisa_kev, raw_json, ingested_at, updated_at
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)
ON CONFLICT(cve_id) DO UPDATE SET
    description=excluded.description,
    source_identifier=excluded.source_identifier,
    published=excluded.published,
    last_modified=excluded.last_modified,
    vuln_status=excluded.vuln_status,
    cvss_version=excluded.cvss_version,
    cvss_score=excluded.cvss_score,
    cvss_severity=excluded.cvss_severity,
    cvss_vector=excluded.cvss_vector,
    cvss_source=excluded.cvss_source,
    cvss_metric_type=excluded.cvss_metric_type,
    cwe_ids_json=excluded.cwe_ids_json,
    cpe_matches_json=excluded.cpe_matches_json,
    references_json=excluded.references_json,
    affected_json=excluded.affected_json,
    ssvc_json=excluded.ssvc_json,
    cisa_kev=excluded.cisa_kev,
    raw_json=excluded.raw_json,
    updated_at=excluded.updated_at;
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class VulnerabilityDatabase:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).expanduser()
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path), timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        return connection

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA)

    def upsert_many(self, records: Iterable[CVERecord]) -> int:
        now = _utc_now()
        rows = []
        for record in records:
            db_values = list(record.to_db_tuple())
            db_values.extend([now, now])
            rows.append(tuple(db_values))
        if not rows:
            return 0
        with self.connect() as connection:
            connection.executemany(UPSERT_SQL, rows)
        return len(rows)

    def get_cve(self, cve_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM cves WHERE cve_id = ?", (cve_id.strip().upper(),)
            ).fetchone()
        return dict(row) if row else None

    def list_cves(
        self,
        *,
        severity: str | None = None,
        kev_only: bool = False,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be between 1 and 1000")
        clauses: list[str] = []
        params: list[Any] = []
        if severity:
            clauses.append("UPPER(COALESCE(cvss_severity, 'UNKNOWN')) = ?")
            params.append(severity.upper())
        if kev_only:
            clauses.append("cisa_kev = 1")
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT cve_id, description, published, last_modified, cvss_version,
                   cvss_score, cvss_severity, cisa_kev, vuln_status
            FROM cves {where}
            ORDER BY COALESCE(cvss_score, -1) DESC, published DESC
            LIMIT ?
        """
        params.append(limit)
        with self.connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def count_cves(self) -> int:
        with self.connect() as connection:
            row = connection.execute("SELECT COUNT(*) AS total FROM cves").fetchone()
        return int(row["total"])

    def severity_counts(self) -> dict[str, int]:
        with self.connect() as connection:
            rows = connection.execute(
                """SELECT UPPER(COALESCE(cvss_severity, 'UNKNOWN')) AS severity,
                          COUNT(*) AS total FROM cves GROUP BY severity"""
            ).fetchall()
        return {str(row["severity"]): int(row["total"]) for row in rows}

    def set_state(self, key: str, value: str) -> None:
        now = _utc_now()
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO app_state(state_key, state_value, updated_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(state_key) DO UPDATE SET
                     state_value=excluded.state_value,
                     updated_at=excluded.updated_at""",
                (key, value, now),
            )

    def get_state(self, key: str) -> str | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT state_value FROM app_state WHERE state_key = ?", (key,)
            ).fetchone()
        return str(row["state_value"]) if row else None

    @staticmethod
    def decode_json_fields(record: dict[str, Any]) -> dict[str, Any]:
        """Decode JSON-text columns for clean programmatic consumption."""
        for key in (
            "cwe_ids_json",
            "cpe_matches_json",
            "references_json",
            "affected_json",
            "ssvc_json",
            "raw_json",
        ):
            value = record.get(key)
            if value is not None:
                try:
                    record[key.removesuffix("_json")] = json.loads(value)
                except (TypeError, json.JSONDecodeError):
                    record[key.removesuffix("_json")] = value
        return record
