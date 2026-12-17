"""HTTP-клієнт для отримання записів про вразливості з NVD CVE API 2.0."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT: tuple[float, float] = (3.05, 10)
API_KEY_ENV_VAR = "NVD_API_KEY"


class UnexpectedStatusError(Exception):
    """Виняток для неочікуваного HTTP-статусу відповіді (не 200)."""

    def __init__(self, status_code: int) -> None:
        """Зберегти код статусу відповіді."""
        super().__init__(f"Неочікуваний HTTP-статус: {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Сформувати HTTP-заголовки запиту до NVD API.

    Читає змінну середовища ``NVD_API_KEY`` під час кожного виклику.
    Якщо значення відсутнє, порожнє або містить лише пробіли,
    заголовок ``apiKey`` не додається.
    """
    headers: dict[str, str] = {"Accept": "application/json"}
    raw_key = os.getenv(API_KEY_ENV_VAR)
    if raw_key is not None:
        cleaned_key = raw_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконати один GET-запит до NVD API за точним ідентифікатором CVE.

    Вимикає перенаправлення, задає таймаут підключення та читання,
    перевіряє HTTP-статус 200 і декодує JSON-тіло відповіді.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
