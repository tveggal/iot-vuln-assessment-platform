from vuln_assess.nvd.parser import parse_cve_item


def sample_item():
    return {
        "cve": {
            "id": "CVE-2099-12345",
            "sourceIdentifier": "security@example.test",
            "published": "2099-01-01T00:00:00.000",
            "lastModified": "2099-01-02T00:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [
                {"lang": "fr", "value": "Description française"},
                {"lang": "en", "value": "An example vulnerability."},
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "source": "nvd@nist.gov",
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "baseScore": 9.8,
                            "baseSeverity": "CRITICAL",
                        },
                    }
                ],
                "cvssMetricV40": [
                    {
                        "source": "cna@example.test",
                        "type": "Primary",
                        "cvssData": {
                            "version": "4.0",
                            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                            "baseScore": 9.3,
                            "baseSeverity": "CRITICAL",
                        },
                    }
                ],
            },
            "weaknesses": [
                {"description": [{"lang": "en", "value": "CWE-78"}]},
                {"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},
            ],
            "configurations": [
                {
                    "nodes": [
                        {
                            "operator": "AND",
                            "negate": False,
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:example:product:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "2.0",
                                }
                            ],
                            "children": [
                                {
                                    "operator": "OR",
                                    "cpeMatch": [
                                        {
                                            "vulnerable": False,
                                            "criteria": "cpe:2.3:o:example:os:1:*:*:*:*:*:*:*",
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                }
            ],
            "references": [
                {
                    "url": "https://example.test/advisory",
                    "source": "example.test",
                    "tags": ["Vendor Advisory"],
                }
            ],
            "cisaExploitAdd": "2099-01-01",
            "affected": [{"vendor": "Example", "product": "Product"}],
            "ssvc": {"version": "2.0.3", "decision": "Track"},
        }
    }


def test_parse_cve_item_extracts_fields_and_prefers_cvss_v4():
    record = parse_cve_item(sample_item())
    assert record.cve_id == "CVE-2099-12345"
    assert record.description == "An example vulnerability."
    assert record.cvss_version == "4.0"
    assert record.cvss_score == 9.3
    assert record.cvss_severity == "CRITICAL"
    assert record.cvss_source == "cna@example.test"
    assert record.cwe_ids == ["CWE-78"]
    assert len(record.cpe_matches) == 2
    assert record.cpe_matches[0]["vulnerable"] is True
    assert record.cpe_matches[1]["vulnerable"] is False
    assert record.cisa_kev is True
    assert record.affected[0]["product"] == "Product"
    assert record.ssvc["decision"] == "Track"
    assert record.raw_json["cve"]["id"] == record.cve_id


def test_parse_unscored_record_keeps_score_missing():
    item = {"cve": {"id": "CVE-2099-00001", "descriptions": [], "metrics": {}}}
    record = parse_cve_item(item)
    assert record.cvss_score is None
    assert record.cvss_severity is None
