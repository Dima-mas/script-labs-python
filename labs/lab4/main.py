
import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from shared.student import VARIANT_NUMBER

from labs.lab4 import api_client
from labs.lab4.analysis import build_report, extract_record


CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: str | Path) -> Any:
    """Loads input from a json file"""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8")
    return json.loads(content)


def main(argv: list[str] | None = None) -> int:
    """CLI argument handling and forming a json responce"""
    parser = argparse.ArgumentParser(
        description="CVE analysis according to NVD data"
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="CVE id in format: CVE-2024-12345",
    )
    parser.add_argument(
        "--input",
        help="Path to json response file",
    )

    args = parser.parse_args(argv)

    if CVE_PATTERN.fullmatch(args.cve) is None:
        parser.error("Wrong CVE ID format")

    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not 1 <= VARIANT_NUMBER <= 15
    ):
        print(
            "Error: variant number must be from 1 to 15",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)

        record = extract_record(payload, args.cve)
        report = build_report(record, args.cve, VARIANT_NUMBER)

        print(json.dumps(report, ensure_ascii=False))
        return 0

    except api_client.NVDAPIError as exc:
        print(f"NVD API error: {exc}", file=sys.stderr)
        return 1
    except (OSError, UnicodeError) as exc:
        print(f"input file read error: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError:
        print("Error: incorrect JSON in input file", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Data validation error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
