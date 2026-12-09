import json

import pytest

from labs.lab4 import main as main_module


def test_load_response_success(tmp_path):
    data = {"vulnerabilities": []}
    file_path = tmp_path / "response.json"
    file_path.write_text(
        json.dumps(data, ensure_ascii=False),
        encoding="utf-8",
    )

    result = main_module.load_response(file_path)

    assert result == data


def test_load_response_invalid_json(tmp_path):
    file_path = tmp_path / "invalid.json"
    file_path.write_text("{invalid json}", encoding="utf-8")

    with pytest.raises(json.JSONDecodeError):
        main_module.load_response(file_path)


def test_load_response_missing_file(tmp_path):
    file_path = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):
        main_module.load_response(file_path)


def test_main_local_input(monkeypatch, tmp_path, capsys):
    """Checking local mode without API requests"""
    payload = {"vulnerabilities": []}
    file_path = tmp_path / "response.json"
    file_path.write_text(json.dumps(payload), encoding="utf-8")

    expected_report = {
        "cve_id": "CVE-2099-10001",
        "variant": 3,
        "decision": "not_found",
    }

    def fake_extract_record(received_payload, cve_id):
        assert received_payload == payload
        assert cve_id == "CVE-2099-10001"

    def fake_build_report(record, cve_id, variant):
        assert record is None
        assert cve_id == "CVE-2099-10001"
        assert variant == 3
        return expected_report

    def fail_fetch_response(cve_id):
        pytest.fail("API is not required for local requests")

    monkeypatch.setattr(
        main_module,
        "extract_record",
        fake_extract_record,
    )
    monkeypatch.setattr(
        main_module,
        "build_report",
        fake_build_report,
    )
    monkeypatch.setattr(
        main_module.api_client,
        "fetch_response",
        fail_fetch_response,
    )

    result = main_module.main(
        [
            "--cve",
            "CVE-2099-10001",
            "--input",
            str(file_path),
        ]
    )

    captured = capsys.readouterr()

    assert result == 0
    assert json.loads(captured.out) == expected_report
    assert captured.err == ""


def test_main_api_request(monkeypatch, capsys):
    """Tests GET requests to API without any input"""
    payload = {"vulnerabilities": []}
    expected_report = {
        "cve_id": "CVE-2099-10001",
        "variant": 3,
        "decision": "not_found",
    }

    def fake_fetch_response(cve_id):
        assert cve_id == "CVE-2099-10001"
        return payload

    monkeypatch.setattr(
        main_module.api_client,
        "fetch_response",
        fake_fetch_response,
    )
    monkeypatch.setattr(
        main_module,
        "extract_record",
        lambda received_payload, cve_id: None,
    )
    monkeypatch.setattr(
        main_module,
        "build_report",
        lambda record, cve_id, variant: expected_report,
    )

    result = main_module.main(["--cve", "CVE-2099-10001"])

    captured = capsys.readouterr()

    assert result == 0
    assert json.loads(captured.out) == expected_report
    assert captured.err == ""


def test_main_invalid_cve():
    """Tests the rejection of incorrect CVE ID"""
    with pytest.raises(SystemExit) as exc_info:
        main_module.main(["--cve", "invalid"])

    assert exc_info.value.code == 2


def test_main_invalid_variant(monkeypatch, capsys):
    """Tests the rejection of incorrect variant"""
    monkeypatch.setattr(main_module, "VARIANT_NUMBER", 16)

    result = main_module.main(["--cve", "CVE-2099-10001"])

    captured = capsys.readouterr()

    assert result == 2
    assert captured.out == ""
    assert "variant number" in captured.err.lower()


def test_main_missing_input_file(tmp_path, capsys):
    """Tests the handling in case of missing input file"""
    file_path = tmp_path / "missing.json"

    result = main_module.main(
        [
            "--cve",
            "CVE-2099-10001",
            "--input",
            str(file_path),
        ]
    )

    captured = capsys.readouterr()

    assert result == 1
    assert captured.out == ""
    assert "input file read error" in captured.err


def test_main_invalid_json_file(tmp_path, capsys):
    """Tests the handling in case of incorrect json input file"""
    file_path = tmp_path / "invalid.json"
    file_path.write_text("{invalid json}", encoding="utf-8")

    result = main_module.main(
        [
            "--cve",
            "CVE-2099-10001",
            "--input",
            str(file_path),
        ]
    )

    captured = capsys.readouterr()

    assert result == 1
    assert captured.out == ""
    assert "incorrect JSON" in captured.err
