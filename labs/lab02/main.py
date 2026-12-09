"""Команди ЛР2: demo та analyze; очікувані помилки без traceback."""

import argparse
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from labs.lab02.task1 import run_demo
from labs.lab02.task2 import (
    analyze_log,
    export_report,
    show_report,
    validate_options,
    validate_paths,
)

LOGGER = logging.getLogger(__name__)


def positive_integer(value: str) -> int:
    """Приймати лише додатні цілі значення CLI."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("Потрібне ціле число") from error
    if number <= 0:
        raise argparse.ArgumentTypeError("Число має бути додатним")
    return number


def status_threshold(value: str) -> int:
    """Обмежити поріг кодами HTTP-помилок."""
    number = positive_integer(value)
    if not 400 <= number <= 599:
        raise argparse.ArgumentTypeError("Поріг має бути від 400 до 599")
    return number


def iso_datetime(value: str) -> datetime:
    """Прочитати ISO 8601 із зоною; naive-час не вгадувати."""
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.utcoffset() is None:
            raise ValueError("немає часового поясу")
        return result.astimezone(timezone.utc)
    except (ValueError, OverflowError) as error:
        raise argparse.ArgumentTypeError(
            "Потрібна дата із зоною, наприклад 2026-09-27T18:30:00+03:00"
        ) from error


def build_parser() -> argparse.ArgumentParser:
    """Описати команди та їхні перевірки в одному місці."""
    parser = argparse.ArgumentParser(description="ЛР2, варіант 1")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="Показати модель користувачів і сесій")
    analyze = commands.add_parser("analyze", help="Проаналізувати access.log")
    analyze.add_argument(
        "--log-file",
        type=Path,
        required=True,
        help="Вхідний навчальний access.log, UTF-8",
    )
    analyze.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Вихідний звіт; наявний звіт буде замінено",
    )
    analyze.add_argument(
        "--min-status",
        type=status_threshold,
        default=400,
        help="Поріг лише для топу помилок (400–599)",
    )
    analyze.add_argument(
        "--top",
        type=positive_integer,
        default=5,
        help="Кількість IP у топі, типово 5",
    )
    analyze.add_argument("--format", choices=["json", "csv"], default="json")
    analyze.add_argument(
        "--start", type=iso_datetime, help="Початок інтервалу ISO 8601 включно"
    )
    analyze.add_argument(
        "--end", type=iso_datetime, help="Кінець інтервалу ISO 8601 включно"
    )
    analyze.add_argument(
        "--verbose", action="store_true", help="Увімкнути рівень DEBUG"
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    """Валідувати CLI, виконати команду й перетворити I/O-помилки на exit 1."""
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG
        if getattr(args, "verbose", False)
        else logging.INFO,
        format="[%(levelname)s] %(message)s",
    )
    try:
        if args.command == "demo":
            run_demo()
            return 0
        validate_options(args.min_status, args.top, args.start, args.end)
        validate_paths(args.log_file, args.output)
        report = analyze_log(
            args.log_file, args.min_status, args.top, args.start, args.end
        )
        export_report(report, args.output, args.format)
        # Успішний підсумок показуємо лише після успішного запису.
        show_report(report)
        return 0
    except FileNotFoundError as error:
        LOGGER.error("Файл або частина шляху не існує: %s", error)
    except PermissionError as error:
        LOGGER.error("Немає дозволу на читання або запис: %s", error)
    except (IsADirectoryError, NotADirectoryError) as error:
        LOGGER.error("Переплутано файл і каталог: %s", error)
    except UnicodeError as error:
        LOGGER.error("Помилка кодування; потрібен коректний UTF-8: %s", error)
    except OSError as error:
        LOGGER.error("Помилка файлової системи: %s", error)
    except ValueError as error:
        LOGGER.error("Некоректні дані: %s", error)
    except KeyboardInterrupt:
        LOGGER.error("Виконання перервано користувачем")
        return 130
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
