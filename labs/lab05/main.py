"""Командний інтерфейс (CLI) та послідовність виконання ЛР №5."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pandas as pd

from labs.lab05.analysis import (
    VARIANT_1_THRESHOLD,
    AnalysisResult,
    CalculationError,
    analyze_dataset,
)
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

INPUT_FILES = ("page_1.html", "page_2.html")
EXPECTED_VARIANT = 1


def _build_parser() -> argparse.ArgumentParser:
    """Створити парсер аргументів командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Парсинг HTML та аналіз даних каталогу товарів (ЛР №5).",
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        help="Каталог із файлами page_1.html та page_2.html.",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Новий або порожній каталог для збереження результатів.",
    )
    return parser


def _print_error(message: str) -> None:
    """Вивести повідомлення про помилку у stderr."""
    print(f"Помилка: {message}", file=sys.stderr)


def _read_html_records(input_dir: Path) -> list[dict[str, Any]]:
    """Прочитати page_1.html та page_2.html і зібрати первинні записи."""
    all_records: list[dict[str, Any]] = []
    for filename in INPUT_FILES:
        file_path = input_dir / filename
        if not file_path.is_file():
            raise FileNotFoundError(
                f"Не знайдено обов'язковий файл '{file_path}'."
            )
        try:
            html_text = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise UnicodeDecodeError(
                exc.encoding,
                exc.object,
                exc.start,
                exc.end,
                f"Некоректне кодування UTF-8 у файлі '{file_path}'.",
            ) from exc
        all_records.extend(parse_page(html_text, filename))
    return all_records


def _prepare_output_dir(output_dir: Path) -> None:
    """Перевірити, що цільовий каталог порожній або може бути створений."""
    if output_dir.exists():
        if not output_dir.is_dir():
            raise OSError(
                f"Шлях '{output_dir}' існує і не є каталогом результатів."
            )
        if any(output_dir.iterdir()):
            raise FileExistsError(
                f"Каталог результатів '{output_dir}' не порожній. "
                "Виберіть новий або порожній каталог без перезапису."
            )
    else:
        output_dir.mkdir(parents=True, exist_ok=True)


def _write_outputs(output_dir: Path, result: AnalysisResult) -> None:
    """Записати чотири вихідні файли результатів у UTF-8."""
    clean_out = result.clean_df.copy()
    clean_out["observed_at"] = clean_out["observed_at"].map(
        lambda d: d.isoformat()
    )

    clean_out.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
    result.rejected_df.to_csv(
        output_dir / "rejected.csv",
        index=False,
        encoding="utf-8",
    )
    result.group_summary_df.to_csv(
        output_dir / "group_summary.csv",
        index=False,
        encoding="utf-8",
    )
    summary_text = json.dumps(
        result.summary,
        ensure_ascii=False,
        indent=2,
        allow_nan=False,
    )
    (output_dir / "summary.json").write_text(
        summary_text + "\n",
        encoding="utf-8",
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Точка входу програми: прочитати, проаналізувати й записати звіти."""
    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or VARIANT_NUMBER != EXPECTED_VARIANT
    ):
        _print_error(
            f"Реалізація підтримує лише варіант {EXPECTED_VARIANT}, "
            f"отримано VARIANT_NUMBER={VARIANT_NUMBER!r}."
        )
        return 2

    parser = _build_parser()
    args = parser.parse_args(argv)
    input_dir = Path(args.input_dir)
    output_dir = Path(args.output_dir)

    try:
        raw_records = _read_html_records(input_dir)
        raw_df = pd.DataFrame(raw_records)
        result = analyze_dataset(
            raw_df,
            variant=VARIANT_NUMBER,
            threshold=VARIANT_1_THRESHOLD,
        )
    except FileNotFoundError as exc:
        _print_error(str(exc))
        return 1
    except UnicodeDecodeError:
        _print_error(
            f"Помилка декодування UTF-8 під час читання з '{input_dir}'."
        )
        return 1
    except PageStructureError as exc:
        _print_error(str(exc))
        return 1
    except CalculationError as exc:
        _print_error(str(exc))
        return 1
    except OSError as exc:
        _print_error(
            f"Помилка читання вхідних даних із '{input_dir}': {exc.strerror}."
        )
        return 1

    if result.clean_df.empty:
        _print_error(
            f"Після очищення даних із '{input_dir}' не залишилося жодного "
            "придатного рядка."
        )
        return 1

    try:
        _prepare_output_dir(output_dir)
    except (FileExistsError, OSError) as exc:
        _print_error(str(exc))
        return 1

    try:
        _write_outputs(output_dir, result)
    except (OSError, ValueError) as exc:
        _print_error(
            f"Не вдалося завершити запис у '{output_dir}' "
            f"(результат неповний): {exc}."
        )
        return 1

    print(
        f"Аналіз завершено успішно. Збережено 4 файли у '{output_dir}' "
        f"(чистих рядків: {result.summary['quality']['clean_count']})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
