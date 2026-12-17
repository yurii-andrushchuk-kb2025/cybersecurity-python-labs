"""Модульні тести HTTP-клієнта NVD API з підміною requests.get."""

from __future__ import annotations

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client


def test_build_headers_without_key() -> None:
    """Без NVD_API_KEY повертається лише заголовок Accept."""
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("raw_key", ["", "   ", "\t\n"])
def test_build_headers_ignores_blank_key(
    monkeypatch: pytest.MonkeyPatch,
    raw_key: str,
) -> None:
    """Порожнє або пробільне значення NVD_API_KEY ігнорується."""
    monkeypatch.setenv("NVD_API_KEY", raw_key)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_strips_fake_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Непорожній ключ очищається від пробілів і передається в apiKey."""
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key-123",
    }


def test_fetch_uses_expected_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Успішний запит передає cveId, заголовки, таймаут і вимикає редиректи."""
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.headers = {"Content-Type": "application/json; charset=utf-8"}
    response.json.return_value = payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_passes_api_key_header(monkeypatch: pytest.MonkeyPatch) -> None:
    """За наявності NVD_API_KEY клієнт передає його у заголовку apiKey."""
    monkeypatch.setenv("NVD_API_KEY", "fake-nvd-key")
    payload = {"vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_response("CVE-2099-10001")
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json", "apiKey": "fake-nvd-key"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )


def test_fetch_raises_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP-помилка піднімається через raise_for_status()."""
    response = Mock(spec=requests.Response)
    response.status_code = 500
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "500 Server Error",
        response=response,
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )

    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_rejects_unexpected_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Статус, відмінний від 200 (наприклад 302), викликає помилку."""
    response = Mock(spec=requests.Response)
    response.status_code = 302
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )

    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response("CVE-2099-10001")
    assert exc_info.value.status_code == 302


def test_fetch_raises_json_decode_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Некоректний JSON у тілі відповіді викликає JSONDecodeError."""
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(
        api_client.requests, "get", Mock(return_value=response)
    )

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_propagates_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Таймаут мережевого запиту передається викликачу."""
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("timed out")),
    )

    with pytest.raises(requests.exceptions.Timeout):
        api_client.fetch_response("CVE-2099-10001")
