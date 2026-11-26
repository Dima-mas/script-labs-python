
import pytest

from labs.lab4 import analysis


CVE_ID = "CVE-2099-10001"


def make_payload(
    score=7.0,
    privileges="NONE",
    status:str|None="Analyzed",
    metrics=None):
    if metrics is None:
        metrics = [{
                "type": "Primary",
                "source": "test-source",
                "cvssData": {
                    "version": "3.1",
                    "vectorString": "CVSS:3.1/AV:N/PR:N",
                    "baseScore": score,
                    "privilegesRequired": privileges
                    }
                }]

    cve = {
        "id": CVE_ID,
        "descriptions": [
            {"lang": "en", "value": "Test vulnerability"}
        ],
        "metrics": {"cvssMetricV31": metrics},
    }

    if status is not None:
        cve["vulnStatus"] = status

    return {"vulnerabilities": [{"cve": cve}]}


def analyze_payload(payload):
    record = analysis.extract_record(payload, CVE_ID)
    return analysis.build_report(record, CVE_ID, 3)


@pytest.mark.parametrize(("score", "expected"),
                         [(6.9, "other"),
                          (7.0, "review"),
                          (7.1, "review")])

def test_score_threshold(score, expected):
    report = analyze_payload(make_payload(score=score))
    assert report["decision"] == expected


def test_wrong_privileges_with_high_score():
    report = analyze_payload(make_payload(score=9.8, privileges="LOW"))
    assert report["decision"] == "other"
    assert report["observed"] == "LOW"


def test_not_found():
    payload = {"vulnerabilities": []}
    report = analyze_payload(payload)

    assert report["decision"] == "not_found"
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected():
    report = analyze_payload(make_payload(score=9.8, status="Rejected"))

    assert report["decision"] == "rejected"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status():
    report = analyze_payload(make_payload(status=None))

    assert report["decision"] == "insufficient_data"
    assert report["vulnerability_status"] is None
    assert report["score"] is None


def test_missing_cvss_metrics():
    payload = make_payload()
    del payload["vulnerabilities"][0]["cve"]["metrics"]

    report = analyze_payload(payload)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_variant_field():
    payload = make_payload()
    cvss_data = (
        payload["vulnerabilities"][0]["cve"]["metrics"]
        ["cvssMetricV31"][0]["cvssData"]
    )
    del cvss_data["privilegesRequired"]

    report = analyze_payload(payload)

    assert report["decision"] == "insufficient_data"
    assert report["observed"] is None


@pytest.mark.parametrize("value", [None, "INVALID", 123])
def test_invalid_variant_field(value):
    payload = make_payload(privileges=value)

    with pytest.raises(ValueError):
        analyze_payload(payload)


def test_primary_metric_is_selected():
    metrics = [
        {
            "type": "Secondary",
            "source": "secondary-source",
            "cvssData": {
                "version": "3.1",
                "vectorString": "secondary-vector",
                "baseScore": 9.8,
                "privilegesRequired": "NONE",
            },
        },
        {
            "type": "Primary",
            "source": "primary-source",
            "cvssData": {
                "version": "3.1",
                "vectorString": "primary-vector",
                "baseScore": 6.0,
                "privilegesRequired": "LOW",
            },
        },
    ]

    report = analyze_payload(make_payload(metrics=metrics))

    assert report["score"] == 6.0
    assert report["score_source"] == "primary-source"
    assert report["decision"] == "other"


def test_first_metric_selected_without_primary():
    metrics = [
        {
            "type": "Secondary",
            "source": "first-source",
            "cvssData": {
                "version": "3.1",
                "vectorString": "first-vector",
                "baseScore": 7.5,
                "privilegesRequired": "NONE",
            },
        },
        {
            "type": "Secondary",
            "source": "second-source",
            "cvssData": {
                "version": "3.1",
                "vectorString": "second-vector",
                "baseScore": 9.8,
                "privilegesRequired": "LOW",
            },
        },
    ]

    report = analyze_payload(make_payload(metrics=metrics))

    assert report["score"] == 7.5
    assert report["score_source"] == "first-source"
    assert report["decision"] == "review"


def test_invalid_base_score():
    payload = make_payload(score=True)

    with pytest.raises(ValueError):
        analyze_payload(payload)


def test_wrong_cve_id():
    payload = make_payload()
    payload["vulnerabilities"][0]["cve"]["id"] = "CVE-2099-99999"

    with pytest.raises(ValueError):
        analyze_payload(payload)
