import math
from typing import Any

PARAMETERS = {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"}

FIELD = {"NONE", "LOW", "HIGH"}


def _optional_string(data: dict, key: str) -> str | None:
    """Returns optional argument"""
    if key not in data:
        return None

    value = data[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a string")

    return value


def extract_record(payload: Any, cve_id: str) -> dict | None:
    """
    checks NVD responce and returns internal log, or None if no CVE is found
    """
    if not isinstance(payload, dict):
        raise TypeError("Responce must be json object")

    if "vulnerabilities" not in payload:
        raise ValueError("vulnerabilities field absent from responce")

    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise ValueError("vulnerabilities field must be a list of 0 or 1 elements")

    if not vulnerabilities:
        return None

    item = vulnerabilities[0]
    if not isinstance(item, dict):
        raise TypeError("vulnerabilities field must be an object")

    if "cve" not in item or not isinstance(item["cve"], dict):
        raise ValueError("Поле cve має бути об'єктом.")

    cve = item["cve"]

    if cve.get("id") != cve_id:
        raise ValueError("CVE id is not the same as the one requested")

    vulnerability_status = _optional_string(cve, "vulnStatus")

    description = None
    if "descriptions" in cve:
        descriptions = cve["descriptions"]
        if not isinstance(descriptions, list):
            raise ValueError("descriptions field must be a list")

        for entry in descriptions:
            if not isinstance(entry, dict):
                raise TypeError("descriptions field must be an object")

            if "lang" not in entry or not isinstance(entry["lang"], str):
                raise ValueError("lang field in description must be a string")

            if "value" not in entry or not isinstance(entry["value"], str):
                raise ValueError("value field in description must be a string")

            if (
                entry["lang"].lower() == "en"
                and entry["value"].strip()
                and description is None
            ):
                description = entry["value"]

    record = {
        "description": description,
        "vulnerability_status": vulnerability_status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "observed_data": None,
    }

    if vulnerability_status is None or vulnerability_status == "Rejected":
        return record

    metrics = cve.get("metrics", {})
    if not isinstance(metrics, dict):
        raise TypeError("metrics field must be an object")

    if "cvssMetricV31" not in metrics:
        return record

    cvss_metrics = metrics["cvssMetricV31"]
    if not isinstance(cvss_metrics, list):
        raise TypeError("cvssMetricV31 field must be a list")

    if not cvss_metrics:
        return record

    for metric in cvss_metrics:
        if not isinstance(metric, dict):
            raise TypeError("cvssMetricV31 field must be an object")

    selected = next(
        (metric for metric in cvss_metrics if metric.get("type") == "Primary"),
        cvss_metrics[0],
    )

    if "cvssData" not in selected or not isinstance(selected["cvssData"], dict):
        raise ValueError("cvssData field must be an object")

    cvss_data = selected["cvssData"]

    if "baseScore" not in cvss_data:
        raise ValueError("no baseScore in field cvssData")

    score = cvss_data["baseScore"]
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or not math.isfinite(score)
        or not 0 <= score <= 10
    ):
        raise ValueError("baseScore must be an integer in range 0 to 10")

    version = _optional_string(cvss_data, "version")
    if version is not None and version != "3.1":
        raise ValueError("selected CVSS score must be version 3.1.")

    vector = _optional_string(cvss_data, "vectorString")
    source = _optional_string(selected, "source")

    record.update(
        {
            "cvss_version": version,
            "score": score,
            "score_source": source,
            "vector": vector,
            "observed_data": cvss_data,
        }
    )

    return record


def build_report(
    record: dict | None,
    cve_id: str,
    variant: int,
) -> dict:
    """Building the summary compatible with json file"""
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise TypeError("Variant must be an int")

    rule = PARAMETERS.copy()

    report = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vulnerability_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": None,
    }

    if record is None:
        report["decision"] = "not_found"
        return report

    report.update(
        {
            "description": record["description"],
            "vulnerability_status": record["vulnerability_status"],
        }
    )

    if record["vulnerability_status"] == "Rejected":
        report["decision"] = "rejected"
        return report

    if record["vulnerability_status"] is None:
        report["decision"] = "insufficient_data"
        return report

    report.update(
        {
            "cvss_version": record["cvss_version"],
            "score": record["score"],
            "score_source": record["score_source"],
            "vector": record["vector"],
        }
    )

    cvss_data = record["observed_data"]
    if cvss_data is None:
        report["decision"] = "insufficient_data"
        return report

    field = rule["field"]

    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report

    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in FIELD:
        raise ValueError(f"{field} field has bad data.")

    report["observed"] = observed

    if record["score"] >= rule["threshold"] and observed == rule["expected"]:
        report["decision"] = "review"
    else:
        report["decision"] = "other"

    return report
