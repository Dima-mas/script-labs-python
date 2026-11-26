
from unittest.mock import Mock

import pytest
import requests

from labs.lab4 import api_client


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

PAYLOAD = {
    "startIndex": 0,
    "totalResults": 0,
    "vulnerabilities": [],
}


def make_response(status_code=200, payload=None):
    """Creating response for testing"""
    response = Mock(spec=requests.Response)
    response.status_code = status_code
    response.json.return_value = PAYLOAD if payload is None else payload
    return response


def test_build_headers_without_api_key(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.setattr(api_client, "load_dotenv", lambda: False)

    headers = api_client.build_headers()

    assert headers == {"Accept": "application/json"}


def test_build_headers_with_api_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key  ")

    headers = api_client.build_headers()

    assert headers == {
        "Accept": "application/json",
        "apiKey": "fake-test-key",
    }


def test_build_headers_with_empty_api_key(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "   ")

    headers = api_client.build_headers()

    assert headers == {"Accept": "application/json"}


def test_fetch_response_success(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.setattr(api_client, "load_dotenv", lambda: False)
    
    response = make_response()
    fake_get = Mock(return_value=response)

    monkeypatch.setattr(api_client.requests, "get", fake_get)

    result = api_client.fetch_response("CVE-2099-10001")

    assert result == PAYLOAD

    fake_get.assert_called_once_with(
        NVD_API_URL,
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )

    response.raise_for_status.assert_called_once_with()
    response.json.assert_called_once_with()


def test_fetch_response_timeout(monkeypatch):
    fake_get = Mock(
        side_effect=requests.exceptions.Timeout
    )
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_response_connection_error(monkeypatch):
    fake_get = Mock(
        side_effect=requests.exceptions.ConnectionError
    )
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_response_http_error(monkeypatch):
    response = make_response(status_code=500)
    http_error = requests.exceptions.HTTPError(response=response)
    response.raise_for_status.side_effect = http_error

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_response_unexpected_status(monkeypatch):
    response = make_response(status_code=201)

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_response_invalid_json(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    with pytest.raises(api_client.NVDAPIError):
        api_client.fetch_response("CVE-2099-10001")
