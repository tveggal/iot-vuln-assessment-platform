"""Application configuration loaded from environment variables and an optional .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


@dataclass(frozen=True, slots=True)
class Settings:
    nvd_api_key: str | None
    nvd_base_url: str
    nvd_timeout_seconds: float
    nvd_max_retries: int
    nvd_request_delay_seconds: float
    nvd_results_per_page: int
    database_path: Path
    llm_provider: str
    ollama_base_url: str
    ollama_model: str

    @classmethod
    def from_env(cls, env_file: str | Path = ".env") -> "Settings":
        """Load settings. Environment variables override values in the .env file."""
        load_dotenv(dotenv_path=Path(env_file), override=False)

        api_key = os.getenv("NVD_API_KEY", "").strip() or None
        configured_delay = os.getenv("NVD_REQUEST_DELAY_SECONDS", "").strip()
        if configured_delay:
            delay = float(configured_delay)
        else:
            # NVD's published guidance recommends 6 seconds without a key.
            # With an API key, NVDLib documents the supported 0.6-second interval.
            delay = 0.7 if api_key else 6.0

        page_size = int(os.getenv("NVD_RESULTS_PER_PAGE", "2000"))
        if not 1 <= page_size <= 2000:
            raise ValueError("NVD_RESULTS_PER_PAGE must be between 1 and 2000")
        if delay < 0:
            raise ValueError("NVD_REQUEST_DELAY_SECONDS cannot be negative")
        timeout = float(os.getenv("NVD_TIMEOUT_SECONDS", "30"))
        retries = int(os.getenv("NVD_MAX_RETRIES", "5"))
        if timeout <= 0:
            raise ValueError("NVD_TIMEOUT_SECONDS must be greater than zero")
        if retries < 0:
            raise ValueError("NVD_MAX_RETRIES cannot be negative")

        db_path = Path(os.getenv("DATABASE_PATH", "data/vulnerability_assessment.db")).expanduser()

        return cls(
            nvd_api_key=api_key,
            nvd_base_url=os.getenv(
                "NVD_BASE_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"
            ).strip(),
            nvd_timeout_seconds=timeout,
            nvd_max_retries=retries,
            nvd_request_delay_seconds=delay,
            nvd_results_per_page=page_size,
            database_path=db_path,
            llm_provider=os.getenv("LLM_PROVIDER", "ollama").strip().lower(),
            ollama_base_url=os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/"),
            ollama_model=os.getenv("OLLAMA_MODEL", "llama3.1").strip(),
        )
