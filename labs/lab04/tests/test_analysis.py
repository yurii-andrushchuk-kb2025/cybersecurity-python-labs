"""Модульні тести перевірки структури відповіді та правила варіанта 1."""

from __future__ import annotations

import copy
import math
from typing import Any

import pytest

from labs.lab04 import analysis

SAMPLE_CVE = "CVE-2099-10001"
VARIANT_1 = 1


@pytest.mark.parametrize(
    ("score", "attack_vector", "expected_decision"),
    [
        (6.9, "NETWORK", "other"),
        (7.0, "NETWORK", "review"),
        (7.1, "NETWORK", "review"),
        (9.8, "LOCAL", "other"),
        (9.8, "ADJACENT_NETWORK", "other"),
        (9.8, "PHYSICAL", "other"),
    ],
)
def test_variant1_threshold_and_vector_decisions(
    sample_payload: dict[str, Any],
    score: float,
    attack_vector: str,
    expected_decision: str,
) -> None:
    """Перевірити межу порога 7.0 та ознаку attackVector для варіанта 1."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss["baseScore"] = score
    cvss["attackVector"] = attack_vector

    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == attack_vector
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "attackVector",
        "expected": "NETWORK",
    }


def test_not_found_returns_null_data_fields() -> None:
    """Перевірити стан not_found для порожнього списку vulnerabilities."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    record = analysis.extract_record(payload, SAMPLE_CVE)
    assert record is None

    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)
    assert report == {
        "cve_id": SAMPLE_CVE,
        "variant": 1,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {
            "threshold": 7.0,
            "field": "attackVector",
            "expected": "NETWORK",
        },
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_status_skips_cvss_analysis(
    sample_payload: dict[str, Any],
) -> None:
    """Статус Rejected дає rejected без аналізу оцінок навіть при 9.8."""
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert (
        report["description"]
        == "Synthetic vulnerability for offline API testing."
    )
    assert report["score"] is None
    assert report["cvss_version"] is None
    assert report["score_source"] is None
    assert report["vector"] is None
    assert report["observed"] is None


def test_missing_vuln_status_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутній vulnStatus формує insufficient_data без аналізу оцінок."""
    del sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"]
    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["score"] is None
    assert report["observed"] is None


@pytest.mark.parametrize("mode", ["no_metrics", "no_v31", "empty_v31"])
def test_missing_cvss_v31_gives_insufficient_data(
    sample_payload: dict[str, Any],
    mode: str,
) -> None:
    """Відсутні metrics або cvssMetricV31 дають стан insufficient_data."""
    cve = sample_payload["vulnerabilities"][0]["cve"]
    if mode == "no_metrics":
        del cve["metrics"]
    elif mode == "no_v31":
        cve["metrics"] = {}
    else:
        cve["metrics"]["cvssMetricV31"] = []

    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_variant_field_gives_insufficient_data(
    sample_payload: dict[str, Any],
) -> None:
    """Відсутнє поле attackVector у cvssData дає insufficient_data."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    del cvss["attackVector"]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad_value", [None, 123, "", "REMOTE", "network"])
def test_invalid_variant_field_raises_value_error(
    sample_payload: dict[str, Any],
    bad_value: Any,
) -> None:
    """Некоректний тип або значення attackVector викликає ValueError."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss["attackVector"] = bad_value

    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    with pytest.raises(ValueError):
        analysis.build_report(record, SAMPLE_CVE, VARIANT_1)


@pytest.mark.parametrize(
    "bad_score",
    [
        True,
        False,
        "9.8",
        None,
        -0.1,
        10.1,
        10**400,
        -(10**400),
        math.nan,
        math.inf,
        -math.inf,
    ],
)
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any],
    bad_score: Any,
) -> None:
    """Некоректний baseScore (bool, рядок, NaN, Inf, поза 0–10) є помилкою."""
    cvss = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]["cvssData"]
    cvss["baseScore"] = bad_score

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, SAMPLE_CVE)


def test_primary_metric_has_priority_over_preceding_secondary(
    sample_payload: dict[str, Any],
) -> None:
    """Перша оцінка Primary має пріоритет над попередньою Secondary."""
    primary_metric = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]
    secondary_metric = copy.deepcopy(primary_metric)
    secondary_metric["type"] = "Secondary"
    secondary_metric["source"] = "secondary@example.invalid"
    secondary_metric["cvssData"]["baseScore"] = 4.2
    secondary_metric["cvssData"]["attackVector"] = "LOCAL"

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary_metric,
        primary_metric,
    ]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "review"


def test_falls_back_to_first_metric_when_no_primary(
    sample_payload: dict[str, Any],
) -> None:
    """За відсутності Primary вибирається перша оцінка зі списку."""
    first = sample_payload["vulnerabilities"][0]["cve"]["metrics"][
        "cvssMetricV31"
    ][0]
    first["type"] = "Secondary"
    first["source"] = "first-secondary@example.invalid"
    first["cvssData"]["baseScore"] = 6.5

    second = copy.deepcopy(first)
    second["source"] = "second-secondary@example.invalid"
    second["cvssData"]["baseScore"] = 9.1

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first,
        second,
    ]

    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    report = analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert report["score"] == 6.5
    assert report["score_source"] == "first-secondary@example.invalid"
    assert report["decision"] == "other"


def test_extract_and_build_do_not_mutate_payload(
    sample_payload: dict[str, Any],
) -> None:
    """Функції аналізу не змінюють вхідний словник payload."""
    original = copy.deepcopy(sample_payload)
    record = analysis.extract_record(sample_payload, SAMPLE_CVE)
    analysis.build_report(record, SAMPLE_CVE, VARIANT_1)

    assert sample_payload == original


def test_mismatched_cve_id_and_wrong_version_raise_value_error(
    sample_payload: dict[str, Any],
) -> None:
    """Невідповідний cve.id або версія CVSS не 3.1 викликає ValueError."""
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, "CVE-2099-99999")

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]["version"] = "3.0"
    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, SAMPLE_CVE)
