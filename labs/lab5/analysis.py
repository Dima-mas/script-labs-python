import math
from datetime import datetime

import numpy as np
import pandas as pd
from scipy.stats import pearsonr


def parse_number(value, allow_missing=False):
    value = str(value).strip()

    if allow_missing and value in ("", "—"):
        return None, None

    try:
        number = float(value.replace(",", "."))
    except ValueError:
        return None, "invalid number"

    if not math.isfinite(number) or number < 0:
        return None, "invalid number"

    return number, None


def clean_data(raw):
    clean_records = []
    rejected_records = []
    seen_ids = set()

    for _, row in raw.iterrows():
        record = row.to_dict()
        reason = None

        record_id = str(record["record_id"]).strip()
        date_text = str(record["observed_at"]).strip()
        group = str(record["group"]).strip()
        if not record_id:
            reason = "missing record_id"
        elif not date_text:
            reason = "missing observed_at"
        else:
            try:
                parsed_date = datetime.strptime(date_text, "%Y-%m-%d")
                if parsed_date.strftime("%Y-%m-%d") != date_text:
                    raise ValueError
            except ValueError:
                reason = "invalid observed_at"

        if reason is None and group not in {"group-1", "group-2", "group-3", "group-4"}:
            reason = "invalid group"

        if reason is None:
            x, error = parse_number(record["x"])
            if error:
                reason = "invalid x"

        if reason is None:
            y, error = parse_number(record["y"], allow_missing=True)
            if error:
                reason = "invalid y"

        if reason is not None:
            record["reason"] = reason
            rejected_records.append(record)
            continue

        # don't add duplicates
        if record_id in seen_ids:
            continue

        seen_ids.add(record_id)

        record["record_id"] = record_id
        record["observed_at"] = parsed_date.date()
        record["group"] = group
        record["x"] = x
        record["y"] = y
        clean_records.append(record)

    clean = pd.DataFrame(clean_records, columns=raw.columns)
    rejected = pd.DataFrame(rejected_records, columns=list(raw.columns) + ["reason"])
    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": len(raw) - len(rejected) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    return clean, rejected, quality


def create_group_summary(clean, threshold):
    summary = []
    for group, data in clean.groupby("group"):
        known_y = data["y"].dropna()
        summary.append(
            {
                "group": group,
                "rows": len(data),
                "known_y": len(known_y),
                "missing_y": data["y"].isna().sum(),
                "mean_y": known_y.mean() if len(known_y) > 0 else None,
                "median_y": known_y.median() if len(known_y) > 0 else None,
                "above_count": (known_y >= threshold).sum(),
            }
        )

    group_summary = pd.DataFrame(summary).sort_values("group")
    # group_summary = group_summary.sort_values("group")

    values = clean["y"].dropna().to_numpy(dtype=float)
    if len(values) > 0:
        mean_y = float(np.mean(values))
        std_y = float(np.std(values, ddof=0))
        if not np.isfinite(mean_y) or not np.isfinite(std_y):
            raise ValueError("Invalid NumPy calculation")

    else:
        mean_y = None
        std_y = None
    return group_summary, mean_y, std_y


def calculate(data):
    pairs = data[["x", "y"]].dropna()
    pair_count = len(pairs)

    if pair_count < 3:
        return {"pairs": pair_count, "r": None, "status": "insufficient_data"}
    if pairs["x"].nunique() == 1 or pairs["y"].nunique() == 1:
        return {"pairs": pair_count, "r": None, "status": "constant_input"}

    r, _ = pearsonr(pairs["x"], pairs["y"])
    r = float(r)  # type: ignore
    if not np.isfinite(r):
        raise ValueError("Invalid correlation calculation")
    return {"pairs": pair_count, "r": r, "status": "ok"}


def calculate_correlations(clean):
    overall = calculate(clean)

    by_group = {}
    for group, data in clean.groupby("group"):
        by_group[group] = calculate(data)

    return {"overall": overall, "by_group": by_group}
