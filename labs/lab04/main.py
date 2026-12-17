"""Командний інтерфейс (CLI) утиліти перевірки CVE для ЛР №4."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def load_response(path: str | Path) -> Any:
    """Прочитати локальний UTF-8 JSON-файл із відповіддю NVD."""
    file_path = Path(path)
    raw_text = file_path.read_text(encoding="utf-8")
    return json.loads(raw_text)


def _build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перевірка запису CVE з NVD API або локального JSON.",
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор CVE у форматі CVE-YYYY-NNNN.",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Шлях до локального UTF-8 JSON-файлу відповіді NVD.",
    )
    return parser


def _print_error(message: str) -> None:
    """Вивести коротке повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу CLI: повернути код завершення 0, 1 або 2."""
    try:
        variant = analysis.validate_variant(VARIANT_NUMBER)
    except ValueError as exc:
        _print_error(str(exc))
        return 2

    parser = _build_parser()
    args = parser.parse_args(argv)

    if CVE_PATTERN.fullmatch(args.cve) is None:
        _print_error(
            "Некоректний формат --cve. Очікується CVE-YYYY-NNNN (верхній "
            "регістр, 4 цифри року та щонайменше 4 цифри номера)."
        )
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
    except requests.exceptions.Timeout:
        _print_error("Перевищено таймаут очікування відповіді від NVD API.")
        return 1
    except requests.exceptions.ConnectionError:
        _print_error("Не вдалося встановити мережеве з'єднання з NVD API.")
        return 1
    except requests.exceptions.HTTPError as exc:
        status_code = (
            exc.response.status_code if exc.response is not None else "unknown"
        )
        _print_error(f"NVD API повернув HTTP-помилку (статус {status_code}).")
        return 1
    except api_client.UnexpectedStatusError as exc:
        _print_error(
            f"NVD API повернув неочікуваний HTTP-статус ({exc.status_code})."
        )
        return 1
    except (requests.exceptions.JSONDecodeError, json.JSONDecodeError):
        _print_error("Не вдалося декодувати JSON-дані відповіді.")
        return 1
    except requests.exceptions.RequestException:
        _print_error("Помилка виконання мережевого запиту до NVD API.")
        return 1
    except (OSError, UnicodeDecodeError):
        _print_error("Не вдалося прочитати вказаний локальний файл відповіді.")
        return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except ValueError as exc:
        _print_error(str(exc))
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
