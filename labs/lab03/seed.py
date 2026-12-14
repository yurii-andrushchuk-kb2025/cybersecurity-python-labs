"""Початкове заповнення SQLite-бази навчальними даними з JSON."""

import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from pydantic import ValidationError

from labs.lab03.database import (
    BASE_DIR,
    get_connection,
    initialize_database,
)
from labs.lab03.schemas import SeedData

SEED_PATH = BASE_DIR / "data" / "seed.json"


def load_seed_data(path: Path = SEED_PATH) -> SeedData:
    """Прочитати та перевірити початкові дані з JSON-файлу."""
    raw_text = path.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    return SeedData.model_validate(payload)


def seed_database(path: Path = SEED_PATH) -> bool:
    """Заповнити порожню базу категоріями та записами в одній транзакції."""
    initialize_database()
    seed_data = load_seed_data(path)

    with closing(get_connection()) as connection:
        categories_count = connection.execute(
            "SELECT COUNT(*) FROM categories"
        ).fetchone()[0]
        records_count = connection.execute(
            "SELECT COUNT(*) FROM records"
        ).fetchone()[0]

        if categories_count > 0 or records_count > 0:
            print(
                "База даних уже містить дані "
                f"(категорій: {categories_count}, записів: {records_count}). "
                "Початкове заповнення пропущено без змін."
            )
            return False

        with connection:
            connection.executemany(
                "INSERT INTO categories (id, name) VALUES (?, ?)",
                [(cat.id, cat.name) for cat in seed_data.categories],
            )
            connection.executemany(
                "INSERT INTO records "
                "(code, title, category_id, value, status) "
                "VALUES (?, ?, ?, ?, ?)",
                [
                    (
                        rec.code,
                        rec.title,
                        rec.category_id,
                        rec.value,
                        rec.status,
                    )
                    for rec in seed_data.records
                ],
            )

    print(
        "Початкове заповнення виконано успішно: "
        f"додано {len(seed_data.categories)} категорії та "
        f"{len(seed_data.records)} записів."
    )
    return True


def main() -> int:
    """Точка входу для запуску початкового заповнення з командного рядка."""
    try:
        seed_database()
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        print(f"Помилка читання або перевірки початкових даних: {exc}")
        return 1
    except sqlite3.Error as exc:
        print(f"Помилка запису в базу даних (транзакцію скасовано): {exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
