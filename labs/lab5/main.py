import argparse
import json
from pathlib import Path

import pandas as pd

from labs.lab5.analysis import calculate_correlations, clean_data, create_group_summary
from labs.lab5.parsing import parse_page
from shared.student import VARIANT_NUMBER

THRESHOLD = 500


def load_data(input_dir):
    records = []

    for filename in ["page_1.html", "page_2.html"]:
        file_path = input_dir / filename
        with open(file_path, "r", encoding="utf-8") as file:
            html = file.read()

        records.extend(parse_page(html, filename))

    return pd.DataFrame(records)


def save_results(
    output_dir, clean, rejected, group_summary, quality, mean_y, std_y, correlation
):

    clean.to_csv(output_dir / "clean.csv", index=False, date_format="%Y-%m-%d")

    rejected.to_csv(output_dir / "rejected.csv", index=False, date_format="%Y-%m-%d")

    group_summary.to_csv(output_dir / "group_summary.csv", index=False)

    summary = {
        "variant": VARIANT_NUMBER,
        "threshold": THRESHOLD,
        "quality": {key: int(value) for key, value in quality.items()},
        "numpy_summary": {"mean_y": mean_y, "std_y": std_y},
        "correlation": correlation,
    }

    with open(output_dir / "summary.json", "w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4, ensure_ascii=False, allow_nan=False)


def main():
    parser = argparse.ArgumentParser(description="HTML data parsing and analysis")

    parser.add_argument(
        "--input-dir",
        required=True,
        type=Path,
        help="Directory containing page_1.html and page_2.html",
    )

    parser.add_argument(
        "--output-dir", required=True, type=Path, help="Directory for output files"
    )

    args = parser.parse_args()
    try:
        output_dir = args.output_dir
        if output_dir.exists():
            if not output_dir.is_dir():
                raise ValueError("Output path is not a directory")
            if any(output_dir.iterdir()):
                raise ValueError("Output directory is not empty")

        raw = load_data(args.input_dir)
        clean, rejected, quality = clean_data(raw)
        if clean.empty:
            raise ValueError("No valid records found")

        group_summary, mean_y, std_y = create_group_summary(clean, THRESHOLD)
        correlation = calculate_correlations(clean)
        output_dir.mkdir(parents=True, exist_ok=True)
        save_results(
            output_dir,
            clean,
            rejected,
            group_summary,
            quality,
            mean_y,
            std_y,
            correlation,
        )

        print(f"""Analysis completed successfully
    Variant: {VARIANT_NUMBER}
    Output directory: {output_dir.resolve()}
    Created files:
    clean.csv
    rejected.csv
    group_summary.csv
    summary.json""")

    except pd.errors.ParserError as e:
        print(f"Pandas parser error: {e}")
        return 1
    except ValueError as e:
        print(f"Value error: {e}")
        return 1
    except KeyError as e:
        print(f"Key error: {e}")
        return 1
    except OSError as e:
        print(f"OS error: {e}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
