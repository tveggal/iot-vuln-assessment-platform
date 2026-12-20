"""Resilient client for the NVD Vulnerabilities API 2.0."""

from __future__ import annotations

import logging
import random
import time
from collections.abc import Iterator
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

import requests

from vuln_assess.config import Settings

LOGGER = logging.getLogger(__name__)
TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}


class NvdApiError(RuntimeError):
    """Raised when an NVD API request cannot be completed."""


class NvdClient:
    def __init__(self, settings: Settings, session: requests.Session | None = None) -> None:
        self.settings = settings
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "User-Agent": "vulnerability-assessment-platform/0.1.0",
                "Accept": "application/json",
            }
        )
        if settings.nvd_api_key:
            # NVD API 2.0 accepts the API key as a request header.
            self.session.headers.update({"apiKey": settings.nvd_api_key})
        self._last_request_at: float | None = None

    def _respect_request_interval(self) -> None:
        if self._last_request_at is None:
            return
        elapsed = time.monotonic() - self._last_request_at
        remaining = self.settings.nvd_request_delay_seconds - elapsed
        if remaining > 0:
            time.sleep(remaining)

    @staticmethod
    def _retry_after_seconds(response: requests.Response | None) -> float | None:
        if response is None:
            return None
        value = response.headers.get("Retry-After")
        if not value:
            return None
        try:
            return max(0.0, float(value))
        except ValueError:
            try:
                retry_at = parsedate_to_datetime(value)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())
            except (TypeError, ValueError, OverflowError):
                return None

    def _get_page(self, params: dict[str, Any]) -> dict[str, Any]:
        last_error: Exception | None = None
        for attempt in range(self.settings.nvd_max_retries + 1):
            self._respect_request_interval()
            response: requests.Response | None = None
            try:
                response = self.session.get(
                    self.settings.nvd_base_url,
                    params=params,
                    timeout=self.settings.nvd_timeout_seconds,
                )
                self._last_request_at = time.monotonic()
                if response.status_code in TRANSIENT_STATUS_CODES:
                    retry_after = self._retry_after_seconds(response)
                    if attempt >= self.settings.nvd_max_retries:
                        raise NvdApiError(
                            f"NVD returned HTTP {response.status_code} after "
                            f"{self.settings.nvd_max_retries + 1} attempts"
                        )
                    delay = retry_after if retry_after is not None else min(60.0, 2**attempt)
                    delay += random.uniform(0.0, 0.25)
                    LOGGER.warning(
                        "NVD returned HTTP %s; retrying in %.1f seconds",
                        response.status_code,
                        delay,
                    )
                    time.sleep(delay)
                    continue

                if not response.ok:
                    body_excerpt = response.text[:500].replace("\n", " ")
                    raise NvdApiError(
                        f"NVD request failed with HTTP {response.status_code}: {body_excerpt}"
                    )

                try:
                    payload = response.json()
                except ValueError as exc:
                    raise NvdApiError("NVD returned a response that was not valid JSON") from exc
                if not isinstance(payload, dict):
                    raise NvdApiError("NVD returned an unexpected JSON response shape")
                return payload

            except (requests.Timeout, requests.ConnectionError) as exc:
                last_error = exc
                if attempt >= self.settings.nvd_max_retries:
                    break
                delay = min(60.0, 2**attempt) + random.uniform(0.0, 0.25)
                LOGGER.warning("NVD connection error; retrying in %.1f seconds", delay)
                time.sleep(delay)
            except NvdApiError:
                raise
            except requests.RequestException as exc:
                raise NvdApiError(f"NVD request failed: {exc}") from exc

        raise NvdApiError(
            f"Could not connect to the NVD API after {self.settings.nvd_max_retries + 1} attempts"
        ) from last_error

    def iter_cves(
        self,
        *,
        cve_id: str | None = None,
        keyword: str | None = None,
        last_modified_start: str | None = None,
        last_modified_end: str | None = None,
        no_rejected: bool = True,
        limit: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Yield raw CVE API items page-by-page.

        The API supports at most 2,000 records per page. A date window must include both
        last-modified bounds and may span no more than 120 consecutive days.
        """
        if sum(value is not None for value in (cve_id, keyword)) > 1:
            raise ValueError("Specify either cve_id or keyword, not both")
        if (last_modified_start is None) != (last_modified_end is None):
            raise ValueError("Both last-modified date bounds must be provided")
        if not any((cve_id, keyword, last_modified_start)):
            raise ValueError("Provide cve_id, keyword, or a last-modified date range")
        if limit is not None and limit < 1:
            raise ValueError("limit must be at least 1")

        base_params: dict[str, Any] = {"resultsPerPage": self.settings.nvd_results_per_page}
        if no_rejected:
            # This is a valueless flag in the NVD API.
            base_params["noRejected"] = ""
        if cve_id:
            base_params["cveId"] = cve_id.strip().upper()
        if keyword:
            base_params["keywordSearch"] = keyword.strip()
        if last_modified_start and last_modified_end:
            base_params["lastModStartDate"] = last_modified_start
            base_params["lastModEndDate"] = last_modified_end

        start_index = 0
        total_results: int | None = None
        yielded = 0

        while total_results is None or start_index < total_results:
            params = dict(base_params)
            params["startIndex"] = start_index
            payload = self._get_page(params)
            vulnerabilities = payload.get("vulnerabilities") or []
            total_results = int(payload.get("totalResults", len(vulnerabilities)))

            if not vulnerabilities:
                break

            for item in vulnerabilities:
                yield item
                yielded += 1
                if limit is not None and yielded >= limit:
                    return

            # Use actual returned count rather than assuming the requested page size.
            start_index += len(vulnerabilities)
            if len(vulnerabilities) == 0:
                break


def utc_api_timestamp(value: datetime) -> str:
    """Format a timezone-aware datetime in the ISO-8601 shape accepted by NVD."""
    if value.tzinfo is None:
        raise ValueError("Datetime must be timezone-aware")
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
