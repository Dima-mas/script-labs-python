from collections.abc import Iterable, Mapping
from contextlib import closing
from sqlite3 import Connection
from typing import Any

from .database import get_connection


def get_categories() -> list[dict[str, Any]]:
    with closing(get_connection()) as connection:
        rows = connection.execute(
            """
            SELECT id, name
            FROM categories
            ORDER BY id ASC
            """
        ).fetchall()

    return [dict(row) for row in rows]


def get_category_by_id(category_id: int) -> dict[str, Any] | None:
    with closing(get_connection()) as connection:
        row = connection.execute(
            """
            SELECT id, name
            FROM categories
            WHERE id = ?
            """,
            (category_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def create_category(name: str) -> dict[str, Any]:
    """Створити категорію та повернути її."""
    with closing(get_connection()) as connection:
        cursor = connection.execute(
            """
            INSERT INTO categories (name)
            VALUES (?)
            """,
            (name,),
        )
        connection.commit()

        row = connection.execute(
            """
            SELECT id, name
            FROM categories
            WHERE id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()
    return dict(row)


def delete_category(category_id: int) -> bool:
    """Видалити категорію. Повернути False, якщо її не існує."""
    with closing(get_connection()) as connection:
        cursor = connection.execute(
            """
            DELETE FROM categories
            WHERE id = ?
            """,
            (category_id,),
        )
        connection.commit()

    return cursor.rowcount > 0


def get_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:

    conditions = []
    parameters = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        parameters.append(category_id)

    if status is not None:
        conditions.append("r.status = ?")
        parameters.append(status)

    if min_value is not None:
        conditions.append("r.value >= ?")
        parameters.append(min_value)

    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        parameters.append(q)

    sql = """
        SELECT
            r.id,
            r.code,
            r.title,
            r.category_id,
            c.name AS category_name,
            r.value,
            r.status
        FROM records AS r
        JOIN categories AS c ON c.id = r.category_id
        """

    if conditions:
        sql += " WHERE " + " AND ".join(conditions)

    sql += """
        ORDER BY r.id ASC
        LIMIT ? OFFSET ?
        """

    parameters.extend([limit, offset])

    with closing(get_connection()) as connection:
        rows = connection.execute(sql, parameters).fetchall()

    print(type(rows[0]))
    print(rows[0])

    return [dict(row) for row in rows]


def get_record_by_id(record_id: int) -> dict[str, Any] | None:
    with closing(get_connection()) as connection:
        row = connection.execute(
            """
            SELECT
                r.id,
                r.code,
                r.title,
                r.category_id,
                c.name AS category_name,
                r.value,
                r.status
            FROM records AS r
            JOIN categories AS c ON c.id = r.category_id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def create_record(
    code: str,
    title: str,
    category_id: int,
    value: float,
    status: str,
) -> dict[str, Any]:

    with closing(get_connection()) as connection:
        cursor = connection.execute(
            """
            INSERT INTO records (
                code, title, category_id, value, status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (code, title, category_id, value, status),
        )
        connection.commit()

        row = connection.execute(
            """
            SELECT
                r.id,
                r.code,
                r.title,
                r.category_id,
                c.name AS category_name,
                r.value,
                r.status
            FROM records AS r
            JOIN categories AS c ON c.id = r.category_id
            WHERE r.id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()
    return dict(row)


def update_record(
    record_id: int,
    code: str,
    title: str,
    category_id: int,
    value: float,
    status: str,
) -> dict[str, Any] | None:

    with closing(get_connection()) as connection:
        cursor = connection.execute(
            """
            UPDATE records
            SET
                code = ?,
                title = ?,
                category_id = ?,
                value = ?,
                status = ?
            WHERE id = ?
            """,
            (code, title, category_id, value, status, record_id),
        )
        if cursor.rowcount == 0:
            return None
        connection.commit()

        row = connection.execute(
            """
            SELECT
                r.id,
                r.code,
                r.title,
                r.category_id,
                c.name AS category_name,
                r.value,
                r.status
            FROM records AS r
            JOIN categories AS c
                ON c.id = r.category_id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()
    return dict(row)


def delete_record(record_id: int) -> bool:
    with closing(get_connection()) as connection:
        cursor = connection.execute(
            """
            DELETE FROM records
            WHERE id = ?
            """,
            (record_id,),
        )
        connection.commit()
    return cursor.rowcount > 0


def create_records_bulk(
    connection: Connection,
    records: Iterable[Mapping[str, Any]],
) -> list[int]:

    record_ids = []
    for record in records:
        cursor = connection.execute(
            """
            INSERT INTO records (
                code, title, category_id, value, status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                record["code"],
                record["title"],
                record["category_id"],
                record["value"],
                record["status"],
            ),
        )
        record_ids.append(cursor.lastrowid)

    created_records = []
    for record_id in record_ids:
        row = connection.execute(
            """
            SELECT
                r.id,
                r.code,
                r.title,
                r.category_id,
                c.name AS category_name,
                r.value,
                r.status
            FROM records AS r
            JOIN categories AS c ON c.id = r.category_id
            WHERE r.id = ?
            """,
            (record_id,),
        ).fetchone()
        created_records.append(dict(row))
    return created_records
