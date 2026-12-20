from vuln_assess.config import Settings
from vuln_assess.nvd.client import NvdClient


class FakeResponse:
    def __init__(self, payload):
        self.status_code = 200
        self.ok = True
        self.headers = {}
        self.text = ""
        self._payload = payload

    def json(self):
        return self._payload


class FakeSession:
    def __init__(self, responses):
        self.headers = {}
        self.responses = list(responses)
        self.calls = []

    def get(self, url, params, timeout):
        self.calls.append({"url": url, "params": params, "timeout": timeout})
        return self.responses.pop(0)


def make_settings():
    return Settings(
        nvd_api_key=None,
        nvd_base_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
        nvd_timeout_seconds=2,
        nvd_max_retries=0,
        nvd_request_delay_seconds=0,
        nvd_results_per_page=1,
        database_path=__import__("pathlib").Path("test.db"),
        llm_provider="ollama",
        ollama_base_url="http://localhost:11434",
        ollama_model="llama3.1",
    )


def test_client_paginates_until_total_results_are_retrieved():
    session = FakeSession(
        [
            FakeResponse(
                {
                    "totalResults": 2,
                    "startIndex": 0,
                    "vulnerabilities": [{"cve": {"id": "CVE-2099-00001"}}],
                }
            ),
            FakeResponse(
                {
                    "totalResults": 2,
                    "startIndex": 1,
                    "vulnerabilities": [{"cve": {"id": "CVE-2099-00002"}}],
                }
            ),
        ]
    )
    client = NvdClient(make_settings(), session=session)
    results = list(client.iter_cves(keyword="example"))

    assert [item["cve"]["id"] for item in results] == [
        "CVE-2099-00001",
        "CVE-2099-00002",
    ]
    assert len(session.calls) == 2
    assert session.calls[0]["params"]["startIndex"] == 0
    assert session.calls[1]["params"]["startIndex"] == 1


def test_client_rejects_incomplete_date_window():
    client = NvdClient(make_settings(), session=FakeSession([]))
    try:
        list(client.iter_cves(last_modified_start="2099-01-01T00:00:00.000Z"))
    except ValueError as exc:
        assert "Both last-modified date bounds" in str(exc)
    else:
        raise AssertionError("Expected ValueError for an incomplete date window")
