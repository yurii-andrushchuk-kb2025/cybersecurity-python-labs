"""Перевірка структури відповіді NVD API та аналіз CVSS v3.1 за варіантом."""

from __future__ import annotations

import math
from typing import Any

ALLOWED_CVSS_FIELDS: dict[str, frozenset[str]] = {
    "attackVector": frozenset(
        {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}
    ),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {
        "threshold": 7.0,
        "field": "confidentialityImpact",
        "expected": "HIGH",
    },
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {
        "threshold": 6.0,
        "field": "confidentialityImpact",
        "expected": "LOW",
    },
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}


def validate_variant(variant: Any) -> int:
    """Перевірити, що номер варіанта є цілим числом від 1 до 15 (не bool)."""
    if isinstance(variant, bool) or not isinstance(variant, int):
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15.")
    if variant not in VARIANT_RULES:
        raise ValueError("Номер варіанта має бути в межах від 1 до 15.")
    return variant


def _validate_optional_nonempty_str(
    container: dict[str, Any],
    key: str,
    field_label: str,
) -> str | None:
    """Перевірити необов'язковий непорожній рядок у словнику."""
    if key not in container:
        return None
    value = container[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Поле {field_label} має бути непорожнім рядком.")
    return value


def _extract_english_description(cve: dict[str, Any]) -> str | None:
    """Перевірити descriptions і повернути перший непорожній опис (en)."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Поле cve.descriptions має бути списком.")

    english_description: str | None = None
    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError(
                "Кожен елемент cve.descriptions має бути словником."
            )
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError(
                "Елемент cve.descriptions повинен містити рядки lang і value."
            )
        if english_description is None and lang == "en" and value.strip():
            english_description = value
    return english_description


def _select_cvss_v31_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Перевірити metrics.cvssMetricV31 і вибрати одну оцінку CVSS v3.1."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле cve.metrics має бути словником.")
    if "cvssMetricV31" not in metrics:
        return None

    cvss_list = metrics["cvssMetricV31"]
    if not isinstance(cvss_list, list):
        raise ValueError("Поле metrics.cvssMetricV31 має бути списком.")
    if not cvss_list:
        return None

    for entry in cvss_list:
        if not isinstance(entry, dict):
            raise ValueError(
                "Кожен елемент metrics.cvssMetricV31 має бути словником."
            )

    for entry in cvss_list:
        if entry.get("type") == "Primary":
            return entry
    return cvss_list[0]


def _validate_base_score(cvss_data: dict[str, Any]) -> float:
    """Перевірити baseScore як скінченне число в межах від 0 до 10."""
    if "baseScore" not in cvss_data:
        raise ValueError("У cvssData відсутнє обов'язкове поле baseScore.")
    raw_score = cvss_data["baseScore"]
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        raise ValueError("Поле cvssData.baseScore має бути числом.")
    if isinstance(raw_score, float) and not math.isfinite(raw_score):
        raise ValueError(
            "Поле cvssData.baseScore має бути скінченним числом від 0 до 10."
        )
    if raw_score < 0 or raw_score > 10:
        raise ValueError(
            "Поле cvssData.baseScore має бути скінченним числом від 0 до 10."
        )
    return float(raw_score)


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD API та витягти внутрішній запис CVE.

    Повертає ``None``, якщо ``vulnerabilities`` порожній.
    Внутрішній запис є словником із ключами:
    - ``cve_id`` (str): ідентифікатор CVE;
    - ``description`` (str | None): перший непорожній опис англійською;
    - ``vuln_status`` (str | None): статус NVD або None;
    - ``cvss_version`` (str | None): ``"3.1"`` або None;
    - ``score`` (float | None): базова оцінка CVSS v3.1 або None;
    - ``score_source`` (str | None): джерело вибраної оцінки або None;
    - ``vector`` (str | None): вектор вибраної оцінки або None;
    - ``cvss_data`` (dict[str, Any] | None): копія ``cvssData`` вибраної
      оцінки для перевірки поля варіанта у ``build_report``, або None.
    """
    if not isinstance(payload, dict):
        raise ValueError("Відповідь NVD API має бути JSON-об'єктом.")
    if "vulnerabilities" not in payload:
        raise ValueError("У відповіді відсутнє поле vulnerabilities.")
    vulnerabilities = payload["vulnerabilities"]
    if not isinstance(vulnerabilities, list):
        raise ValueError("Поле vulnerabilities має бути списком.")
    if len(vulnerabilities) == 0:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError(
            "Для точного пошуку очікується нуль або один елемент "
            "у vulnerabilities."
        )

    wrapper = vulnerabilities[0]
    if not isinstance(wrapper, dict) or not isinstance(
        wrapper.get("cve"), dict
    ):
        raise ValueError(
            "Елемент vulnerabilities повинен містити словник cve."
        )
    cve = wrapper["cve"]
    if cve.get("id") != cve_id:
        raise ValueError(
            "Поле cve.id у відповіді не збігається із запитаним CVE."
        )

    vuln_status = _validate_optional_nonempty_str(
        cve, "vulnStatus", "cve.vulnStatus"
    )
    description = _extract_english_description(cve)

    record: dict[str, Any] = {
        "cve_id": cve_id,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return record

    selected_metric = _select_cvss_v31_metric(cve)
    if selected_metric is None:
        return record

    cvss_data = selected_metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("У вибраній оцінці поле cvssData має бути словником.")

    score = _validate_base_score(cvss_data)
    cvss_version = _validate_optional_nonempty_str(
        cvss_data, "version", "cvssData.version"
    )
    if cvss_version is not None and cvss_version != "3.1":
        raise ValueError("Поле cvssData.version має дорівнювати '3.1'.")

    vector = _validate_optional_nonempty_str(
        cvss_data, "vectorString", "cvssData.vectorString"
    )
    score_source = _validate_optional_nonempty_str(
        selected_metric, "source", "cvssMetricV31.source"
    )

    record["cvss_version"] = cvss_version
    record["score"] = score
    record["score_source"] = score_source
    record["vector"] = vector
    record["cvss_data"] = dict(cvss_data)
    return record


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    """Застосувати правило варіанта до запису та сформувати словник звіту."""
    valid_variant = validate_variant(variant)
    rule = dict(VARIANT_RULES[valid_variant])

    base_report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": valid_variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": rule,
        "observed": None,
        "decision": "not_found",
    }

    if record is None:
        return base_report

    if not isinstance(record, dict):
        raise ValueError("Внутрішній запис має бути словником або None.")

    vuln_status = record.get("vuln_status")
    base_report["description"] = record.get("description")
    base_report["vuln_status"] = vuln_status

    if vuln_status == "Rejected":
        base_report["decision"] = "rejected"
        return base_report

    if vuln_status is None:
        base_report["decision"] = "insufficient_data"
        return base_report

    score = record.get("score")
    cvss_data = record.get("cvss_data")
    if score is None or cvss_data is None:
        base_report["decision"] = "insufficient_data"
        return base_report

    if not isinstance(cvss_data, dict):
        raise ValueError("Поле cvss_data у записі має бути словником.")

    base_report["cvss_version"] = record.get("cvss_version")
    base_report["score"] = score
    base_report["score_source"] = record.get("score_source")
    base_report["vector"] = record.get("vector")

    field_name = rule["field"]
    if field_name not in cvss_data:
        base_report["decision"] = "insufficient_data"
        return base_report

    observed = cvss_data[field_name]
    allowed_values = ALLOWED_CVSS_FIELDS[field_name]
    if not isinstance(observed, str) or observed not in allowed_values:
        raise ValueError(
            f"Неприпустиме значення поля cvssData.{field_name} для CVSS v3.1."
        )

    base_report["observed"] = observed
    if score >= rule["threshold"] and observed == rule["expected"]:
        base_report["decision"] = "review"
    else:
        base_report["decision"] = "other"
    return base_report
