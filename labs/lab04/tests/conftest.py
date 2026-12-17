"""Спільні фікстури та ізоляція мережевого середовища для тестів ЛР №4."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

SAMPLE_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
)
_SAMPLE_DATA = json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Заборонити справжні HTTP-запити Requests і прибрати NVD_API_KEY."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture()
def sample_payload() -> dict[str, Any]:
    """Повернути свіжу глибоку копію синтетичної відповіді NVD."""
    return copy.deepcopy(_SAMPLE_DATA)
