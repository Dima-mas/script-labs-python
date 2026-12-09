import pandas as pd
import pytest

from labs.lab5.analysis import calculate_correlations, clean_data, create_group_summary
from labs.lab5.parsing import parse_page


def test_parse_page_ignores_elements_outside_container():
    html = """
    <article class="measurement" data-id="OUTSIDE">
        <time datetime="2026-10-19"></time>
        <span class="group">group-1</span>
        <span class="x">100</span>
        <span class="y">200</span>
    </article>

    <main id="measurements">
        <article class="measurement" data-id="INSIDE">
            <time datetime="2026-10-20"></time>
            <span class="group">group-2</span>
            <span class="x">150</span>
            <span class="y">300</span>
        </article>
    </main>
    """

    records = parse_page(html, "test.html")

    assert len(records) == 1
    assert records[0]["record_id"] == "INSIDE"
    assert records[0]["group"] == "group-2"
    assert records[0]["x"] == "150"
    assert records[0]["y"] == "300"


def test_clean_data_handles_decimal_comma_and_missing_y():
    raw = pd.DataFrame(
        [
            {
                "source_file": "test.html",
                "card_index": 1,
                "record_id": "A",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "12,5",
                "y": "450,5",
            },
            {
                "source_file": "test.html",
                "card_index": 2,
                "record_id": "B",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "20",
                "y": "—",
            },
            {
                "source_file": "test.html",
                "card_index": 3,
                "record_id": "C",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "30",
                "y": "помилка",
            },
        ]
    )

    clean, rejected, quality = clean_data(raw)

    assert len(clean) == 2
    assert len(rejected) == 1

    assert clean.iloc[0]["x"] == pytest.approx(12.5)
    assert clean.iloc[0]["y"] == pytest.approx(450.5)

    assert pd.isna(clean.iloc[1]["y"])
    assert rejected.iloc[0]["record_id"] == "C"
    assert rejected.iloc[0]["reason"] == "invalid y"

    assert quality["missing_y_count"] == 1


def test_clean_data_keeps_first_duplicate():
    raw = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "DUPLICATE",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "100",
            },
            {
                "source_file": "page_2.html",
                "card_index": 1,
                "record_id": "DUPLICATE",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "20",
                "y": "200",
            },
        ]
    )

    clean, rejected, quality = clean_data(raw)

    assert len(clean) == 1
    assert len(rejected) == 0

    assert clean.iloc[0]["source_file"] == "page_1.html"
    assert clean.iloc[0]["x"] == pytest.approx(10.0)
    assert quality["duplicate_count"] == 1


def test_control_example():
    clean = pd.DataFrame(
        [
            {"record_id": "A", "group": "group-1", "x": 1.0, "y": 10.0},
            {"record_id": "B", "group": "group-1", "x": 2.0, "y": None},
            {"record_id": "C", "group": "group-1", "x": 3.0, "y": 30.0},
        ]
    )

    group_summary, mean_y, std_y = create_group_summary(clean, 30)

    group = group_summary.iloc[0]

    assert group["rows"] == 3
    assert group["known_y"] == 2
    assert group["missing_y"] == 1
    assert group["mean_y"] == pytest.approx(20.0)
    assert group["median_y"] == pytest.approx(20.0)
    assert group["above_count"] == 1

    assert mean_y == pytest.approx(20.0)
    assert std_y == pytest.approx(10.0)

    correlation = calculate_correlations(clean)

    assert correlation["overall"]["pairs"] == 2
    assert correlation["overall"]["r"] is None
    assert correlation["overall"]["status"] == "insufficient_data"

    assert correlation["by_group"]["group-1"]["status"] == "insufficient_data"


def test_pearson_correlation():
    clean = pd.DataFrame(
        [
            {"group": "group-1", "x": 1.0, "y": 3.0},
            {"group": "group-1", "x": 2.0, "y": 2.0},
            {"group": "group-1", "x": 3.0, "y": 1.0},
        ]
    )

    correlation = calculate_correlations(clean)

    assert correlation["overall"]["pairs"] == 3
    assert correlation["overall"]["status"] == "ok"
    assert correlation["overall"]["r"] == pytest.approx(-1.0)

    assert correlation["by_group"]["group-1"]["r"] == pytest.approx(-1.0)
