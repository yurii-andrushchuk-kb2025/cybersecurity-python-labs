"""Шар доступу до даних SQLite із параметризованими SQL-запитами."""

import sqlite3
from contextlib import closing
from typing import Any, Optional

from labs.lab03.database import get_connection

RECORD_SELECT_SQL = (
    "SELECT r.id, r.code, r.title, r.category_id, "
    "c.name AS category_name, r.value, r.status "
    "FROM records AS r "
    "JOIN categories AS c ON c.id = r.category_id"
)


class NotFoundError(Exception):
    """Виняток, коли запис або категорію не знайдено."""


class ConflictError(Exception):
    """Виняток при порушенні унікальності або зв'язків зовнішнього ключа."""


def _row_to_category(row: sqlite3.Row) -> dict[str, Any]:
    """Перетворити рядок таблиці categories на словник."""
    return {"id": row["id"], "name": row["name"]}


def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    """Перетворити рядок результату JOIN на словник запису."""
    return {
        "id": row["id"],
        "code": row["code"],
        "title": row["title"],
        "category_id": row["category_id"],
        "category_name": row["category_name"],
        "value": row["value"],
        "status": row["status"],
    }


def _category_exists(connection: sqlite3.Connection, category_id: int) -> bool:
    """Перевірити наявність категорії за ідентифікатором."""
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?",
        (category_id,),
    ).fetchone()
    return row is not None


def _fetch_record_by_id(
    connection: sqlite3.Connection,
    record_id: int,
) -> dict[str, Any]:
    """Отримати один запис із назвою категорії в межах відкритого з'єднання."""
    row = connection.execute(
        f"{RECORD_SELECT_SQL} WHERE r.id = ?",
        (record_id,),
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Запис з id={record_id} не знайдено.")
    return _row_to_record(row)


def list_categories() -> list[dict[str, Any]]:
    """Повернути список усіх категорій за зростанням id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id ASC"
        ).fetchall()
        return [_row_to_category(row) for row in rows]


def create_category(name: str) -> dict[str, Any]:
    """Створити нову категорію та повернути її дані."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)",
                    (name,),
                )
                category_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"Категорія з назвою '{name}' уже існує."
            ) from exc

        row = connection.execute(
            "SELECT id, name FROM categories WHERE id = ?",
            (category_id,),
        ).fetchone()
        return _row_to_category(row)


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію за ідентифікатором."""
    with closing(get_connection()) as connection:
        try:
            with connection:
                cursor = connection.execute(
                    "DELETE FROM categories WHERE id = ?",
                    (category_id,),
                )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"Неможливо видалити категорію id={category_id}, "
                "оскільки вона містить записи."
            ) from exc

        if cursor.rowcount == 0:
            raise NotFoundError(f"Категорію з id={category_id} не знайдено.")


def get_record(record_id: int) -> dict[str, Any]:
    """Отримати один запис за ідентифікатором."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        return _fetch_record_by_id(connection, record_id)


def list_records(
    category_id: Optional[int] = None,
    status: Optional[str] = None,
    min_value: Optional[float] = None,
    q: Optional[str] = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Отримати список записів із фільтрацією та пагінацією."""
    conditions: list[str] = []
    params: list[Any] = []

    if category_id is not None:
        conditions.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        conditions.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        conditions.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        conditions.append("instr(r.title, ?) > 0")
        params.append(q)

    query = RECORD_SELECT_SQL
    if conditions:
        query += " WHERE " + " AND ".join(conditions)
    query += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(query, tuple(params)).fetchall()
        return [_row_to_record(row) for row in rows]


def create_record(data: dict[str, Any]) -> dict[str, Any]:
    """Додати новий запис і повернути його разом із назвою категорії."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        if not _category_exists(connection, data["category_id"]):
            raise NotFoundError(
                f"Категорію з id={data['category_id']} не знайдено."
            )
        try:
            with connection:
                cursor = connection.execute(
                    "INSERT INTO records "
                    "(code, title, category_id, value, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        data["code"],
                        data["title"],
                        data["category_id"],
                        data["value"],
                        data["status"],
                    ),
                )
                record_id = cursor.lastrowid
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"Запис із кодом '{data['code']}' уже існує."
            ) from exc

        return _fetch_record_by_id(connection, int(record_id))


def replace_record(record_id: int, data: dict[str, Any]) -> dict[str, Any]:
    """Повністю оновити змінювані поля запису зі збереженням id."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        existing = connection.execute(
            "SELECT 1 FROM records WHERE id = ?",
            (record_id,),
        ).fetchone()
        if existing is None:
            raise NotFoundError(f"Запис з id={record_id} не знайдено.")

        if not _category_exists(connection, data["category_id"]):
            raise NotFoundError(
                f"Категорію з id={data['category_id']} не знайдено."
            )

        try:
            with connection:
                connection.execute(
                    "UPDATE records "
                    "SET code = ?, title = ?, category_id = ?, "
                    "value = ?, status = ? "
                    "WHERE id = ?",
                    (
                        data["code"],
                        data["title"],
                        data["category_id"],
                        data["value"],
                        data["status"],
                        record_id,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"Запис із кодом '{data['code']}' уже існує."
            ) from exc

        return _fetch_record_by_id(connection, record_id)


def delete_record(record_id: int) -> None:
    """Видалити запис за ідентифікатором."""
    with closing(get_connection()) as connection:
        with connection:
            cursor = connection.execute(
                "DELETE FROM records WHERE id = ?",
                (record_id,),
            )
        if cursor.rowcount == 0:
            raise NotFoundError(f"Запис з id={record_id} не знайдено.")


def bulk_create_records(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Атомарно додати пакет записів у межах однієї транзакції."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        created_ids: list[int] = []
        try:
            with connection:
                for item in items:
                    if not _category_exists(connection, item["category_id"]):
                        raise NotFoundError(
                            f"Категорію з id={item['category_id']} "
                            "не знайдено."
                        )
                    cursor = connection.execute(
                        "INSERT INTO records "
                        "(code, title, category_id, value, status) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            item["code"],
                            item["title"],
                            item["category_id"],
                            item["value"],
                            item["status"],
                        ),
                    )
                    created_ids.append(int(cursor.lastrowid))
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                "Пакет містить дублікат коду або порушує обмеження бази."
            ) from exc

        return [
            _fetch_record_by_id(connection, record_id)
            for record_id in created_ids
        ]
