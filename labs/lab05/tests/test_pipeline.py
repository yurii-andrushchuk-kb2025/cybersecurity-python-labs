"""Автоматизовані перевірки парсингу, очищення та аналізу для ЛР №5."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05 import analysis, parsing
from labs.lab05 import main as lab_main

VARIANT_DATA_DIR = (
    Path(__file__).resolve().parent.parent / "data" / "variant_01"
)


def test_parse_page_extracts_cards_and_ignores_outside_elements() -> None:
    """Картка у контейнері потрапляє до таблиці, елемент поза ним — ні."""
    html = """
    <!doctype html>
    <html><body>
      <aside><span class="y">999999</span>Поза контейнером</aside>
      <article class="measurement" data-id="OUT-1">
        <time datetime="2026-10-19">2026-10-19</time>
        <span class="group">group-1</span>
        <span class="x">10</span>
        <span class="y">20</span>
      </article>
      <main id="measurements">
        <article class="measurement featured" data-id="V01-001">
          <h2>Спостереження <span>1</span></h2>
          <time datetime="2026-10-19">Дата: 2026-10-19</time>
          <span class="group"> group-1 </span>
          <span class="x"> 12,5 </span>
          <span class="y"> 50,00 </span>
        </article>
      </main>
    </body></html>
    """
    records = parsing.parse_page(html, "page_1.html")
    assert records == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "V01-001",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "12,5",
            "y": "50,00",
        }
    ]


def test_cleaning_comma_decimal_missing_y_and_invalid_y() -> None:
    """Кома перетворюється, пропуск y зберігається, текст у y відхиляється."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "R-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "12,5",
                "y": "100,25",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "R-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "0",
                "y": "—",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "R-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "5",
                "y": "помилка",
            },
        ]
    )
    clean_df, rejected_df, quality = analysis.clean_records(raw_df)

    assert quality == {
        "raw_count": 3,
        "rejected_count": 1,
        "duplicate_count": 0,
        "clean_count": 2,
        "missing_y_count": 1,
    }
    assert clean_df["record_id"].tolist() == ["R-1", "R-2"]
    assert clean_df.loc[0, "x"] == pytest.approx(12.5)
    assert clean_df.loc[0, "y"] == pytest.approx(100.25)
    assert pd.isna(clean_df.loc[1, "y"])
    assert rejected_df["record_id"].tolist() == ["R-3"]
    assert rejected_df.loc[0, "reason"] != ""


def test_duplicate_record_id_keeps_first_appearance() -> None:
    """Зберігається перший придатний запис, а повторення рахується окремо."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "100",
            },
            {
                "source_file": "page_2.html",
                "card_index": 4,
                "record_id": "DUP-1",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "20",
                "y": "200",
            },
        ]
    )
    clean_df, rejected_df, quality = analysis.clean_records(raw_df)

    assert rejected_df.empty
    assert quality == {
        "raw_count": 2,
        "rejected_count": 0,
        "duplicate_count": 1,
        "clean_count": 1,
        "missing_y_count": 0,
    }
    assert clean_df.loc[0, "source_file"] == "page_1.html"
    assert clean_df.loc[0, "card_index"] == 1
    assert clean_df.loc[0, "y"] == pytest.approx(100.0)


def test_control_example_from_section_6_2() -> None:
    """Контрольний приклад: x=[1,2,3], y=[10,None,30], поріг T=30."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "C-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "C-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "C-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )
    result = analysis.analyze_dataset(raw_df, variant=1, threshold=30)

    row = result.group_summary_df.iloc[0]
    assert row["group"] == "group-1"
    assert row["rows"] == 3
    assert row["known_y"] == 2
    assert row["missing_y"] == 1
    assert row["mean_y"] == pytest.approx(20.0)
    assert row["median_y"] == pytest.approx(20.0)
    assert row["above_count"] == 1

    assert result.summary == {
        "variant": 1,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {
            "mean_y": pytest.approx(20.0),
            "std_y": pytest.approx(10.0),
        },
        "correlation": {
            "overall": {
                "pairs": 2,
                "r": None,
                "status": "insufficient_data",
            },
            "by_group": {
                "group-1": {
                    "pairs": 2,
                    "r": None,
                    "status": "insufficient_data",
                }
            },
        },
    }


def test_negative_perfect_correlation() -> None:
    """Для x=[1,2,3] і y=[3,2,1] коефіцієнт Пірсона приблизно -1."""
    df = pd.DataFrame({"x": [1.0, 2.0, 3.0], "y": [3.0, 2.0, 1.0]})
    corr = analysis.compute_correlation(df)

    assert corr["pairs"] == 3
    assert corr["status"] == "ok"
    assert corr["r"] == pytest.approx(-1.0)


def test_full_cli_pipeline_on_variant_01_and_nonempty_dir_protection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Запуск на variant_01 дає контрольні кількості та захищає каталог."""
    out_dir = tmp_path / "run_01"
    code = lab_main.main(
        ["--input-dir", str(VARIANT_DATA_DIR), "--output-dir", str(out_dir)]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert captured.err == ""
    assert (out_dir / "clean.csv").is_file()
    assert (out_dir / "rejected.csv").is_file()
    assert (out_dir / "group_summary.csv").is_file()
    assert (out_dir / "summary.json").is_file()

    summary = json.loads(
        (out_dir / "summary.json").read_text(encoding="utf-8")
    )
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    assert summary["correlation"]["by_group"]["group-4"]["status"] == (
        "constant_input"
    )
    assert summary["correlation"]["by_group"]["group-4"]["r"] is None

    group_summary = pd.read_csv(out_dir / "group_summary.csv")
    assert group_summary["rows"].tolist() == [9, 9, 8, 8]
    assert group_summary["known_y"].tolist() == [8, 8, 8, 8]

    second_code = lab_main.main(
        ["--input-dir", str(VARIANT_DATA_DIR), "--output-dir", str(out_dir)]
    )
    second_captured = capsys.readouterr()
    assert second_code == 1
    assert "не порожній" in second_captured.err


def _make_html(cards_html: str) -> str:
    """Зібрати мінімальну HTML-сторінку з контейнером main#measurements."""
    return (
        "<!doctype html><html><body>"
        f'<main id="measurements">{cards_html}</main>'
        "</body></html>"
    )


def _card(
    record_id: str,
    observed_at: str,
    group: str,
    x_val: str,
    y_val: str,
) -> str:
    """Сформувати HTML-фрагмент однієї картки спостереження."""
    return (
        f'<article class="measurement" data-id="{record_id}">'
        f'<time datetime="{observed_at}">{observed_at}</time>'
        f'<span class="group">{group}</span>'
        f'<span class="x">{x_val}</span>'
        f'<span class="y">{y_val}</span>'
        "</article>"
    )


def test_all_missing_y_writes_tables_and_empty_rejected_headers(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Усі пропущені y зберігають таблиці, null у NumPy і шапку rejected."""
    in_dir = tmp_path / "in"
    out_dir = tmp_path / "out"
    in_dir.mkdir()
    (in_dir / "page_1.html").write_text(
        _make_html(_card("M-1", "2026-10-19", "group-1", "10", "—")),
        encoding="utf-8",
    )
    (in_dir / "page_2.html").write_text(
        _make_html(_card("M-2", "2026-10-20", "group-1", "20", "")),
        encoding="utf-8",
    )

    code = lab_main.main(
        ["--input-dir", str(in_dir), "--output-dir", str(out_dir)]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert captured.err == ""

    rejected_text = (out_dir / "rejected.csv").read_text(encoding="utf-8")
    assert rejected_text.splitlines() == [
        "source_file,card_index,record_id,observed_at,group,x,y,reason"
    ]

    group_summary = pd.read_csv(out_dir / "group_summary.csv")
    assert group_summary.loc[0, "rows"] == 2
    assert group_summary.loc[0, "known_y"] == 0
    assert group_summary.loc[0, "missing_y"] == 2
    assert pd.isna(group_summary.loc[0, "mean_y"])
    assert pd.isna(group_summary.loc[0, "median_y"])
    assert group_summary.loc[0, "above_count"] == 0

    summary = json.loads(
        (out_dir / "summary.json").read_text(encoding="utf-8")
    )
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    assert summary["correlation"]["overall"] == {
        "pairs": 0,
        "r": None,
        "status": "insufficient_data",
    }


@pytest.mark.parametrize(
    ("x_val", "y_val"),
    [
        ("nan", "100"),
        ("inf", "100"),
        ("-inf", "100"),
        ("10", "nan"),
        ("10", "inf"),
        ("10", "-inf"),
    ],
)
def test_nan_and_inf_strings_are_rejected(x_val: str, y_val: str) -> None:
    """Рядки nan, inf та -inf у x або y відхиляються як непридатні."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "N-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": x_val,
                "y": y_val,
            }
        ]
    )
    clean_df, rejected_df, quality = analysis.clean_records(raw_df)

    assert clean_df.empty
    assert len(rejected_df) == 1
    assert quality["rejected_count"] == 1
    assert quality["clean_count"] == 0


def test_invalid_row_rejected_before_deduplication() -> None:
    """Непридатний перший рядок із тим самим ID не блокує придатний другий."""
    raw_df = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "SAME-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "-5",
                "y": "100",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "SAME-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "200",
            },
            {
                "source_file": "page_2.html",
                "card_index": 1,
                "record_id": "SAME-1",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "20",
                "y": "300",
            },
        ]
    )
    clean_df, rejected_df, quality = analysis.clean_records(raw_df)

    assert quality == {
        "raw_count": 3,
        "rejected_count": 1,
        "duplicate_count": 1,
        "clean_count": 1,
        "missing_y_count": 0,
    }
    assert len(rejected_df) == 1
    assert clean_df.loc[0, "card_index"] == 2
    assert clean_df.loc[0, "y"] == pytest.approx(200.0)


def test_cli_file_and_structure_errors_write_nothing(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Відсутній файл, битий UTF-8, відсутній контейнер і 0 чистих дають 1."""
    # 1. Відсутній page_2.html
    d1 = tmp_path / "missing_page"
    d1.mkdir()
    (d1 / "page_1.html").write_text(
        _make_html(_card("A-1", "2026-10-19", "group-1", "1", "10")),
        encoding="utf-8",
    )
    out1 = tmp_path / "out1"
    assert (
        lab_main.main(["--input-dir", str(d1), "--output-dir", str(out1)]) == 1
    )
    assert not out1.exists()
    assert capsys.readouterr().err != ""

    # 2. Некоректний UTF-8
    d2 = tmp_path / "bad_utf8"
    d2.mkdir()
    (d2 / "page_1.html").write_bytes(b"\xff\xfe\xfd")
    (d2 / "page_2.html").write_text("", encoding="utf-8")
    out2 = tmp_path / "out2"
    assert (
        lab_main.main(["--input-dir", str(d2), "--output-dir", str(out2)]) == 1
    )
    assert not out2.exists()
    assert capsys.readouterr().err != ""

    # 3. Відсутній контейнер main#measurements
    d3 = tmp_path / "bad_structure"
    d3.mkdir()
    (d3 / "page_1.html").write_text(
        "<html><body></body></html>", encoding="utf-8"
    )
    (d3 / "page_2.html").write_text(
        "<html><body></body></html>", encoding="utf-8"
    )
    out3 = tmp_path / "out3"
    assert (
        lab_main.main(["--input-dir", str(d3), "--output-dir", str(out3)]) == 1
    )
    assert not out3.exists()
    assert capsys.readouterr().err != ""

    # 4. Жодного придатного рядка після очищення
    d4 = tmp_path / "all_invalid"
    d4.mkdir()
    (d4 / "page_1.html").write_text(
        _make_html(_card("", "2026-10-19", "group-1", "1", "10")),
        encoding="utf-8",
    )
    (d4 / "page_2.html").write_text(
        _make_html(_card("B-1", "2026-02-30", "group-1", "1", "10")),
        encoding="utf-8",
    )
    out4 = tmp_path / "out4"
    assert (
        lab_main.main(["--input-dir", str(d4), "--output-dir", str(out4)]) == 1
    )
    assert not out4.exists()
    assert capsys.readouterr().err != ""


def test_cli_output_dir_file_conflict_and_invalid_variant(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Шлях до файлу замість каталогу дає 1, а float/bool варіант — 2."""
    file_target = tmp_path / "not_a_dir.txt"
    file_target.write_text("keep", encoding="utf-8")
    code = lab_main.main(
        [
            "--input-dir",
            str(VARIANT_DATA_DIR),
            "--output-dir",
            str(file_target),
        ]
    )
    assert code == 1
    assert file_target.read_text(encoding="utf-8") == "keep"
    assert capsys.readouterr().err != ""

    for bad_variant in (1.0, True, 2, "1"):
        monkeypatch.setattr(lab_main, "VARIANT_NUMBER", bad_variant)
        v_code = lab_main.main(
            [
                "--input-dir",
                str(VARIANT_DATA_DIR),
                "--output-dir",
                str(tmp_path / "unused"),
            ]
        )
        assert v_code == 2
        assert capsys.readouterr().err != ""
