"""Очищення даних, групові зведення, NumPy-статистика та кореляція ЛР №5."""

from __future__ import annotations

import datetime as dt
import math
import re
from dataclasses import dataclass
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
GROUP_SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]

ALLOWED_GROUPS = frozenset({"group-1", "group-2", "group-3", "group-4"})
ALLOWED_MISSING_Y = frozenset({"", "—"})
DATE_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
MIN_CORRELATION_PAIRS = 3

VARIANT_1_THRESHOLD = 1000


class CalculationError(ValueError):
    """Помилка обчислення числових характеристик або кореляції."""


@dataclass(frozen=True)
class AnalysisResult:
    """Повний результат очищення та аналізу табличних даних."""

    clean_df: pd.DataFrame
    rejected_df: pd.DataFrame
    group_summary_df: pd.DataFrame
    summary: dict[str, Any]


def _parse_iso_date(raw_value: str) -> dt.date | None:
    """Перевірити рядок дати точно у форматі YYYY-MM-DD."""
    cleaned = raw_value.strip()
    if DATE_PATTERN.fullmatch(cleaned) is None:
        return None
    try:
        return dt.datetime.strptime(cleaned, "%Y-%m-%d").date()
    except ValueError:
        return None


def _normalize_numeric_series(series: pd.Series) -> pd.Series:
    """Підготувати рядковий стовпець до pd.to_numeric (кома -> крапка)."""
    return series.fillna("").astype(str).str.strip().str.replace(",", ".")


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Очистити первинну таблицю, відділити помилки та усунути дублікати."""
    if raw_df.empty:
        empty_clean = pd.DataFrame(columns=RAW_COLUMNS)
        empty_rejected = pd.DataFrame(columns=REJECTED_COLUMNS)
        quality = {
            "raw_count": 0,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 0,
            "missing_y_count": 0,
        }
        return empty_clean, empty_rejected, quality

    work = raw_df.loc[:, RAW_COLUMNS].copy()
    work["record_id"] = work["record_id"].fillna("").astype(str).str.strip()
    work["observed_at"] = (
        work["observed_at"].fillna("").astype(str).str.strip()
    )
    work["group"] = work["group"].fillna("").astype(str).str.strip()
    work["x"] = work["x"].fillna("").astype(str).str.strip()
    work["y"] = work["y"].fillna("").astype(str).str.strip()

    parsed_dates = work["observed_at"].map(_parse_iso_date)
    x_numeric = pd.to_numeric(
        _normalize_numeric_series(work["x"]),
        errors="coerce",
    )
    y_allowed_missing = work["y"].isin(ALLOWED_MISSING_Y)
    y_numeric = pd.to_numeric(
        _normalize_numeric_series(work["y"]),
        errors="coerce",
    )

    reasons: list[str] = []
    for idx in work.index:
        reason = ""
        if not work.at[idx, "record_id"]:
            reason = "Порожній ідентифікатор record_id."
        elif parsed_dates.at[idx] is None:
            reason = "Некоректна календарна дата observed_at."
        elif work.at[idx, "group"] not in ALLOWED_GROUPS:
            reason = "Недопустиме значення group."
        else:
            x_val = x_numeric.at[idx]
            if pd.isna(x_val) or not math.isfinite(float(x_val)):
                reason = "Некоректне або відсутнє числове значення x."
            elif float(x_val) < 0:
                reason = "Від'ємне значення x."
            elif not y_allowed_missing.at[idx]:
                y_val = y_numeric.at[idx]
                if pd.isna(y_val) or not math.isfinite(float(y_val)):
                    reason = "Некоректне числове значення y."
                elif float(y_val) < 0:
                    reason = "Від'ємне значення y."
        reasons.append(reason)

    reason_series = pd.Series(reasons, index=work.index, dtype="object")
    invalid_mask = reason_series != ""

    rejected_df = work.loc[invalid_mask].copy()
    rejected_df["reason"] = reason_series.loc[invalid_mask]
    rejected_df = rejected_df.reset_index(drop=True)

    valid_mask = ~invalid_mask
    valid_df = work.loc[valid_mask].copy()
    valid_df["observed_at"] = parsed_dates.loc[valid_mask]
    valid_df["x"] = x_numeric.loc[valid_mask].astype(float)
    valid_df["y"] = y_numeric.loc[valid_mask].astype(float)
    valid_df.loc[y_allowed_missing.loc[valid_mask], "y"] = np.nan

    before_dedup = len(valid_df)
    clean_df = valid_df.drop_duplicates(
        subset=["record_id"],
        keep="first",
    ).reset_index(drop=True)
    duplicate_count = before_dedup - len(clean_df)

    raw_count = len(work)
    rejected_count = len(rejected_df)
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum())

    if raw_count != rejected_count + duplicate_count + clean_count:
        raise CalculationError(
            "Порушено контрольну рівність кількості рядків."
        )

    quality = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": clean_count,
        "missing_y_count": missing_y_count,
    }
    return clean_df, rejected_df, quality


def build_group_summary(
    clean_df: pd.DataFrame,
    threshold: float,
) -> pd.DataFrame:
    """Побудувати групове зведення за стовпцем group."""
    if clean_df.empty:
        return pd.DataFrame(columns=GROUP_SUMMARY_COLUMNS)

    grouped = clean_df.groupby("group", sort=True)
    summary = grouped.agg(
        rows=("y", "size"),
        known_y=("y", "count"),
        mean_y=("y", "mean"),
        median_y=("y", "median"),
        above_count=(
            "y",
            lambda s: int((s.dropna() >= threshold).sum()),
        ),
    ).reset_index()

    summary["missing_y"] = summary["rows"] - summary["known_y"]
    summary = summary.loc[:, GROUP_SUMMARY_COLUMNS]
    summary = summary.sort_values("group", ascending=True).reset_index(
        drop=True
    )
    return summary


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    """Обчислити загальне середнє та стандартне відхилення (ddof=0) для y."""
    known_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if known_y.size == 0:
        return {"mean_y": None, "std_y": None}

    if not np.all(np.isfinite(known_y)):
        raise CalculationError("Масив відомих значень y містить нескінченні.")

    mean_y = float(np.mean(known_y))
    std_y = float(np.std(known_y, ddof=0))
    if not math.isfinite(mean_y) or not math.isfinite(std_y):
        raise CalculationError(
            "Обчислено некоректне середнє або стандартне відхилення."
        )
    return {"mean_y": mean_y, "std_y": std_y}


def compute_correlation(df: pd.DataFrame) -> dict[str, Any]:
    """Обчислити коефіцієнт кореляції Пірсона для повних пар (x, y)."""
    complete_mask = df["x"].notna() & df["y"].notna()
    pairs_df = df.loc[complete_mask]
    pairs_count = int(len(pairs_df))

    if pairs_count < MIN_CORRELATION_PAIRS:
        return {
            "pairs": pairs_count,
            "r": None,
            "status": "insufficient_data",
        }

    x_vals = pairs_df["x"].to_numpy(dtype=float)
    y_vals = pairs_df["y"].to_numpy(dtype=float)

    if np.all(x_vals == x_vals[0]) or np.all(y_vals == y_vals[0]):
        return {
            "pairs": pairs_count,
            "r": None,
            "status": "constant_input",
        }

    result = pearsonr(x_vals, y_vals)
    r_value = float(result.statistic)
    if not math.isfinite(r_value):
        raise CalculationError(
            "scipy.stats.pearsonr повернув невизначене або нескінченне r."
        )
    return {
        "pairs": pairs_count,
        "r": r_value,
        "status": "ok",
    }


def analyze_dataset(
    raw_df: pd.DataFrame,
    variant: int,
    threshold: float,
) -> AnalysisResult:
    """Виконати повний конвеєр очищення, агрегування та кореляції."""
    clean_df, rejected_df, quality = clean_records(raw_df)
    group_summary_df = build_group_summary(clean_df, threshold)
    numpy_summary = compute_numpy_summary(clean_df)

    overall_corr = compute_correlation(clean_df)
    by_group_corr: dict[str, dict[str, Any]] = {}
    if not clean_df.empty:
        for group_name, group_df in clean_df.groupby("group", sort=True):
            by_group_corr[str(group_name)] = compute_correlation(group_df)

    summary: dict[str, Any] = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }
    return AnalysisResult(
        clean_df=clean_df,
        rejected_df=rejected_df,
        group_summary_df=group_summary_df,
        summary=summary,
    )
