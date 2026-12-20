"""Normalize NVD CVE API 2.0 records while retaining the complete source payload."""

from __future__ import annotations

import re
from typing import Any

from vuln_assess.models import CVERecord


_CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)
# Prefer the newest commonly supplied score first. CVSS v2 remains a fallback only.
_METRIC_PRIORITY = (
    "cvssMetricV40",
    "cvssMetricV31",
    "cvssMetricV30",
    "cvssMetricV2",
)


def _first_english(items: list[dict[str, Any]]) -> str | None:
    if not items:
        return None
    for item in items:
        if item.get("lang") == "en" and item.get("value"):
            return str(item["value"]).strip()
    for item in items:
        if item.get("value"):
            return str(item["value"]).strip()
    return None


def _select_cvss(metrics: dict[str, Any]) -> tuple[
    str | None, float | None, str | None, str | None, str | None, str | None
]:
    for metric_name in _METRIC_PRIORITY:
        entries = metrics.get(metric_name) or []
        if not entries:
            continue
        # Prefer a primary assessment if several sources are present.
        chosen = next((entry for entry in entries if entry.get("type") == "Primary"), entries[0])
        data = chosen.get("cvssData") or {}
        score = data.get("baseScore")
        try:
            score = float(score) if score is not None else None
        except (TypeError, ValueError):
            score = None

        severity = data.get("baseSeverity") or chosen.get("baseSeverity")
        version = data.get("version")
        vector = data.get("vectorString")
        source = chosen.get("source")
        metric_type = chosen.get("type")
        return (
            str(version) if version is not None else None,
            score,
            str(severity).upper() if severity else None,
            str(vector) if vector else None,
            str(source) if source else None,
            str(metric_type) if metric_type else None,
        )
    return (None, None, None, None, None, None)


def _extract_cwes(weaknesses: list[dict[str, Any]]) -> list[str]:
    found: set[str] = set()
    for weakness in weaknesses:
        for description in weakness.get("description") or []:
            value = str(description.get("value", "")).strip().upper()
            if _CWE_RE.fullmatch(value):
                found.add(value)
    return sorted(found)


def _extract_cpe_matches(configurations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Recursively flatten vulnerable/non-vulnerable CPE criteria from configuration trees."""
    output: list[dict[str, Any]] = []

    def walk_node(node: dict[str, Any], path: tuple[int, ...]) -> None:
        for index, match in enumerate(node.get("cpeMatch") or []):
            output.append(
                {
                    "criteria": match.get("criteria"),
                    "vulnerable": bool(match.get("vulnerable", False)),
                    "matchCriteriaId": match.get("matchCriteriaId"),
                    "versionStartIncluding": match.get("versionStartIncluding"),
                    "versionStartExcluding": match.get("versionStartExcluding"),
                    "versionEndIncluding": match.get("versionEndIncluding"),
                    "versionEndExcluding": match.get("versionEndExcluding"),
                    "operator": node.get("operator"),
                    "negate": bool(node.get("negate", False)),
                    "path": list(path),
                    "match_index": index,
                }
            )
        for child_index, child in enumerate(node.get("children") or []):
            walk_node(child, path + (child_index,))

    for config_index, configuration in enumerate(configurations):
        for node_index, node in enumerate(configuration.get("nodes") or []):
            walk_node(node, (config_index, node_index))
    return output


def _extract_references(references: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "url": item.get("url"),
            "source": item.get("source"),
            "tags": item.get("tags") or [],
        }
        for item in references
        if item.get("url")
    ]


def parse_cve_item(item: dict[str, Any]) -> CVERecord:
    """Convert one NVD API 2.0 `vulnerabilities[]` item to a normalized record."""
    cve = item.get("cve") or item
    cve_id = cve.get("id") or cve.get("cveId")
    if not cve_id:
        raise ValueError("NVD CVE item does not contain a CVE identifier")

    descriptions = cve.get("descriptions") or []
    description = _first_english(descriptions)
    cvss = _select_cvss(cve.get("metrics") or {})

    return CVERecord(
        cve_id=str(cve_id),
        description=description,
        source_identifier=cve.get("sourceIdentifier"),
        published=cve.get("published"),
        last_modified=cve.get("lastModified"),
        vuln_status=cve.get("vulnStatus"),
        cvss_version=cvss[0],
        cvss_score=cvss[1],
        cvss_severity=cvss[2],
        cvss_vector=cvss[3],
        cvss_source=cvss[4],
        cvss_metric_type=cvss[5],
        cwe_ids=_extract_cwes(cve.get("weaknesses") or []),
        cpe_matches=_extract_cpe_matches(cve.get("configurations") or []),
        references=_extract_references(cve.get("references") or []),
        # Keep these newer/additive NVD fields as opaque JSON until dedicated analyzers exist.
        affected=cve.get("affected"),
        ssvc=cve.get("ssvc"),
        cisa_kev=bool(cve.get("cisaExploitAdd")),
        raw_json=item,
    )
