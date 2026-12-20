"""Typed records shared by the ingestion and storage layers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class CVERecord:
    cve_id: str
    description: str | None
    source_identifier: str | None
    published: str | None
    last_modified: str | None
    vuln_status: str | None
    cvss_version: str | None
    cvss_score: float | None
    cvss_severity: str | None
    cvss_vector: str | None
    cvss_source: str | None
    cvss_metric_type: str | None
    cwe_ids: list[str]
    cpe_matches: list[dict[str, Any]]
    references: list[dict[str, Any]]
    affected: Any
    ssvc: Any
    cisa_kev: bool
    raw_json: dict[str, Any]

    def to_db_tuple(self) -> tuple[Any, ...]:
        """Return values in the exact column order expected by the SQLite upsert."""
        import json

        return (
            self.cve_id,
            self.description,
            self.source_identifier,
            self.published,
            self.last_modified,
            self.vuln_status,
            self.cvss_version,
            self.cvss_score,
            self.cvss_severity,
            self.cvss_vector,
            self.cvss_source,
            self.cvss_metric_type,
            json.dumps(self.cwe_ids, ensure_ascii=False),
            json.dumps(self.cpe_matches, ensure_ascii=False),
            json.dumps(self.references, ensure_ascii=False),
            json.dumps(self.affected, ensure_ascii=False),
            json.dumps(self.ssvc, ensure_ascii=False),
            int(self.cisa_kev),
            json.dumps(self.raw_json, ensure_ascii=False),
        )
