import json
import sqlite3
from pathlib import Path

from .database import get_connection

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"


def load_seed_data():
    with SEED_PATH.open("r", encoding="utf-8") as file:
        data = json.load(file)
    return data


def validate_seed_data(data):
    if not isinstance(data, dict):
        raise TypeError("JSON повинен містити об'єкт")

    categories = data.get("categories")
    records = data.get("records")

    if not isinstance(categories, list):
        raise TypeError("categories повинен бути списком")
    if not isinstance(records, list):
        raise TypeError("records повинен бути списком")
    return categories, records


def is_database_empty(connection):
    categories_count = connection.execute("SELECT COUNT(*) FROM categories").fetchone()[
        0
    ]

    records_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]

    return categories_count == 0 and records_count == 0


def insert_categories(connection, categories):
    connection.executemany(
        """
        INSERT INTO categories (id, name)
        VALUES (?, ?)
        """,
        [(category["id"], category["name"]) for category in categories],
    )


def insert_records(connection, records):
    connection.executemany(
        """
        INSERT INTO records (
            code,
            title,
            category_id,
            value,
            status
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        [
            (
                record["code"],
                record["title"],
                record["category_id"],
                record["value"],
                record["status"],
            )
            for record in records
        ],
    )


def seed_database():
    try:
        data = load_seed_data()
        categories, records = validate_seed_data(data)

        connection = get_connection()
        try:
            connection.execute("BEGIN IMMEDIATE")
            if not is_database_empty(connection):
                connection.rollback()
                print("База вже містить дані. Наповнення не виконано.")
                return

            insert_categories(connection, categories)
            insert_records(connection, records)
            connection.commit()

            print("Базу успішно наповнено.")

        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    except (OSError, ValueError) as e:
        print(f"Помилка початкового наповнення: {e}")

    except (json.JSONDecodeError, sqlite3.Error) as e:
        print(f"Помилка початкового наповнення: {e}")


if __name__ == "__main__":
    seed_database()
