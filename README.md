# Vulnerability Assessment and Risk Prioritization Platform

A modular Python application for CVE intelligence, CVSS-aware prioritization, machine-learning classification, local-LLM analysis, and STRIDE threat modeling for IoT/embedded systems.

**Current implementation:** Project setup + Module 1 (NVD/CVE ingestion and SQLite vulnerability store). The remaining modules have package placeholders and are planned for subsequent implementation steps.

## 1. Architecture and module boundaries

```text
Asset inventory / software / IoT device / CVE identifier
                         |
                         v
              NVD Vulnerability API 2.0
                         |
                         v
             Normalize and validate CVE data
                         |
                         v
                 SQLite CVE store
                         |
        +----------------+----------------+
        |                |                |
        v                v                v
  ML classifier     Local LLM          Risk engine
  (scikit-learn)    (Ollama)         (CVSS + context)
        |                |                |
        +----------------+----------------+
                         |
                         v
                STRIDE threat model
                         |
                         v
           Streamlit dashboard and reports
```

Planned modules:

| Package | Planned responsibility | Status |
|---|---|---|
| `nvd/` | NVD API 2.0 client and CVE parser | Implemented in this step |
| `storage/` | SQLite persistence | Implemented in this step |
| `ml/` | TF-IDF and Scikit-learn classification | Scaffold only |
| `llm/` | Local Ollama analysis and remediation | Scaffold only |
| `risk/` | CVSS and asset-context prioritization | Scaffold only |
| `stride/` | IoT/embedded STRIDE threat assessment | Scaffold only |
| `dashboard/` | Streamlit interface | Scaffold only |
| `reports/` | Assessment exports | Scaffold only |

## 2. Requirements

- Python 3.10 or newer
- Internet access for NVD retrieval
- An NVD API key is optional, but recommended for larger ingestion workloads
- SQLite is included with Python; no database server is required
- Ollama is **not required yet**. The local-LLM settings are included for the later LLM module.

## 3. Setup

### Windows PowerShell

```powershell
cd vulnerability-assessment-platform
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[dev]"
Copy-Item .env.example .env
```

### macOS / Linux

```bash
cd vulnerability-assessment-platform
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e '.[dev]'
cp .env.example .env
```

Open `.env` and optionally add your own NVD API key to `NVD_API_KEY`. Request one from:
<https://nvd.nist.gov/developers/request-an-api-key>

Do not commit `.env` or share your API key. The client sends the key in the API request header and does not print it in logs.

## 4. First-run commands

Initialize the local database:

```bash
python -m vuln_assess init-db
```

Fetch one known CVE (good first connectivity test):

```bash
python -m vuln_assess fetch --cve-id CVE-2021-44228
```

Search for CVEs mentioning a product or vendor:

```bash
python -m vuln_assess fetch --keyword "OpenSSH" --limit 100
```

Synchronize CVEs modified recently:

```bash
python -m vuln_assess sync --initial-days 7
```

Run `sync` again later to continue from the saved successful synchronization timestamp (with a small overlap to avoid boundary gaps):

```bash
python -m vuln_assess sync
```

For an explicit lookback, use a window from 1 to 120 days:

```bash
python -m vuln_assess sync --days 30
```

View stored records:

```bash
python -m vuln_assess list
python -m vuln_assess list --severity CRITICAL
python -m vuln_assess list --kev-only
python -m vuln_assess show CVE-2021-44228
python -m vuln_assess stats
```

The default database is `data/vulnerability_assessment.db`. Override it through `DATABASE_PATH` in `.env`.

## 5. What Module 1 stores

Each normalized CVE record includes:

- CVE identifier, English description, source, publication and modification timestamps, and vulnerability status
- CVSS version, score, severity, vector, source, and assessment type
- CWE identifiers
- Flattened CPE match criteria, including vulnerable/non-vulnerable flags and version bounds
- Reference URLs and tags
- CISA KEV indicator when the NVD record includes the KEV addition date
- Newer NVD `affected` and `ssvc` fields when present
- The complete raw NVD record as JSON for traceability and forward compatibility

CVE records are upserted by identifier, so re-fetching an updated CVE refreshes its stored content instead of creating duplicates.

## 6. Important interpretation notes

1. **CVSS is severity, not organizational risk.** Module 1 stores the published CVSS assessment. A later risk module will combine severity with asset criticality, exposure, exploitation evidence, and compensating controls.
2. **A missing CVSS score is not zero.** NVD records can be unscored or awaiting enrichment. The application preserves the missing value as `NULL` and does not fabricate a severity.
3. **CVSS source matters.** A CVE may contain scores from different assessors. The parser selects a primary assessment when available and prefers CVSS v4.0, then v3.1, v3.0, and v2.0. The selected source and assessment type are stored.
4. **CPE configurations are logical expressions.** The flattened CPE list retains operator, negate, and vulnerable flags, but consumers must not treat every CPE entry as an independent affected product without evaluating its configuration tree.
5. **NVD enrichment may be incomplete.** The NVD's enrichment workflow and fields may change. Raw records are retained; downstream analysis should treat missing enrichment as unknown, not as evidence that a product is unaffected.
6. **Keyword search is discovery, not asset matching.** Reliable asset-to-CVE matching requires CPE/software inventory normalization. That will be a separate follow-on capability.

## 7. Tests

Run the unit tests (they do not make network calls):

```bash
pytest -q
```

## 8. Suggested next implementation step

After you confirm that a known-CVE fetch works on your machine, implement **Module 2: CVSS and risk prioritization**. It will separate the published CVSS base severity from an explainable, configurable asset-specific risk score. Then implement the Scikit-learn classifier, Ollama-backed analysis, STRIDE, dashboard, and reporting.

## 9. Data source references

- NVD Vulnerabilities API 2.0: <https://nvd.nist.gov/developers/vulnerabilities>
- NVD API key and usage guidance: <https://nvd.nist.gov/general/news/api-key-announcement>
- NVD CVSS explanation: <https://nvd.nist.gov/vuln-metrics/cvss>
- NIST NVD update notes covering SSVC/affected data and enrichment changes: <https://www.nist.gov/itl/nvd>

10. Technology Stack
+--------------------------------+------------------------------------+
|      Component	               |            Technology              |
+--------------------------------+------------------------------------+
|Programming                     | Python 3                           |
|Vulnerability                   | database	NVD API 2.0               |
|Vulnerability                   | identifiers	CVE|
|Severity assessment             | CVSS v3.1 / v4.0|
|Additional weakness information | CWE|
|Data processing	               | Pandas, NumPy|
|Machine learning	               | Scikit-learn|
|NLP                             | TF-IDF, NLP preprocessing|
|LLM integration                 | OpenAI API|
|Backend	                       | FastAPI|
|Database	                       | SQLite initially, PostgreSQL later|
|Dashboard	                     | Streamlit|
|Visualization                   |	Plotly|
|Reporting	                     |Pandas, ReportLab|
+--------------------------------+----------------------------------+
