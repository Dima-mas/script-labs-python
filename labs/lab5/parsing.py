from bs4 import BeautifulSoup


def parse_page(html, source_file):
    soup = BeautifulSoup(html, "html.parser")

    container = soup.select_one("main#measurements")
    if container is None:
        raise ValueError(f"Missing measurements container in {source_file}")

    cards = container.select("article.measurement")
    if not cards:
        raise ValueError(f"No measurement cards found in {source_file}")

    records = []
    for i, card in enumerate(cards, start=1):
        time_el = card.select_one("time")
        group_el = card.select_one(".group")
        x_el = card.select_one(".x")
        y_el = card.select_one(".y")

        record = {
            "source_file": source_file,
            "card_index": i,
            "record_id": str(card.get("data-id") or "").strip(),
            "observed_at": (
                str(time_el.get("datetime", "")).strip() if time_el else ""
            ),
            "group": group_el.get_text(" ", strip=True) if group_el else "",
            "x": x_el.get_text(" ", strip=True) if x_el else "",
            "y": y_el.get_text(" ", strip=True) if y_el else "",
        }
        records.append(record)
    return records
