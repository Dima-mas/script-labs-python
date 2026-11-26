import os
from typing import Any

import requests
from dotenv import load_dotenv


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDAPIError(RuntimeError):
    """NVD API decoding or response error"""


def build_headers() -> dict[str, str]:
    """Building HTTP headers for NVD API request"""
    load_dotenv()

    headers = {
        "Accept": "application/json",
        }

    api_key = os.getenv("NVD_API_KEY")
    # api_key = os.getenv("REAL_NVD_API_KEY")
    if api_key and api_key.strip():
        headers["apiKey"] = api_key.strip()

    return headers


def fetch_response(cve_id: str) -> Any:
    """Aquiring and decoding NVD API response for chosen CVE."""
    try:
        response = requests.get(NVD_API_URL,
                                params={"cveId": cve_id},
                                headers=build_headers(),
                                timeout=(3.05, 10),
                                allow_redirects=False,)
        response.raise_for_status()

    except requests.exceptions.Timeout as e:
        raise NVDAPIError("API responce timeout") from e

    except requests.exceptions.ConnectionError as e:
        raise NVDAPIError("API connection timeout") from e

    except requests.exceptions.HTTPError as e:
        status_code = (e.response.status_code if e.response is not None else "Unknown")
        raise NVDAPIError(f"API HTTP error, status: {status_code}") from e

    except requests.exceptions.RequestException as e:
        raise NVDAPIError("Request error") from e

    if response.status_code != 200:
        raise NVDAPIError(f"Not ok status code: {response.status_code}")

    try:
        return response.json()
    except requests.exceptions.JSONDecodeError as e:
        raise NVDAPIError("Json decoding error") from e
