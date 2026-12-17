"""Інтеграційні тести CLI утиліти ЛР №4."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import main as lab_main

SAMPLE_PATH = (
    Path(__file__).resolve().parent.parent / "data" / "nvd_sample.json"
)


def test_cli_local_sample_outputs_expected_report(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Локальний запуск із синтетичним файлом формує звіт без мережі."""
    code = lab_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)]
    )
    captured = capsys.readouterr()

    assert code == 0
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report == {
        "cve_id": "CVE-2099-10001",
        "variant": 1,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 7.0,
            "field": "attackVector",
            "expected": "NETWORK",
        },
        "observed": "NETWORK",
        "decision": "review",
    }


def test_cli_invalid_json_file_returns_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Некоректний JSON-файл завершується кодом 1 і повідомленням у stderr."""
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{not valid json", encoding="utf-8")

    code = lab_main.main(["--cve", "CVE-2099-10001", "--input", str(bad_file)])
    captured = capsys.readouterr()

    assert code == 1
    assert captured.out == ""
    assert "JSON" in captured.err


def test_cli_missing_file_returns_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Відсутній локальний файл повертає код 1 і повідомлення у stderr."""
    missing = tmp_path / "does_not_exist.json"
    code = lab_main.main(["--cve", "CVE-2099-10001", "--input", str(missing)])
    captured = capsys.readouterr()

    assert code == 1
    assert captured.out == ""
    assert captured.err.strip() != ""


@pytest.mark.parametrize(
    "bad_cve",
    ["cve-2099-10001", "CVE-209-10001", "CVE-2099-123", "2099-10001"],
)
def test_cli_invalid_cve_format_returns_code_2(
    bad_cve: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Неправильний формат --cve завершується кодом 2."""
    code = lab_main.main(["--cve", bad_cve, "--input", str(SAMPLE_PATH)])
    captured = capsys.readouterr()

    assert code == 2
    assert captured.out == ""
    assert "--cve" in captured.err


def test_cli_missing_cve_argument_exits_with_code_2() -> None:
    """Відсутній обов'язковий аргумент --cve викликає SystemExit(2)."""
    with pytest.raises(SystemExit) as exc_info:
        lab_main.main([])
    assert exc_info.value.code == 2


@pytest.mark.parametrize("bad_variant", [0, 16, True, "1"])
def test_cli_invalid_variant_returns_code_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_variant: object,
) -> None:
    """Некоректний VARIANT_NUMBER завершується кодом 2."""
    monkeypatch.setattr(lab_main, "VARIANT_NUMBER", bad_variant)
    code = lab_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)]
    )
    captured = capsys.readouterr()

    assert code == 2
    assert captured.out == ""
    assert captured.err.strip() != ""


def test_cli_http_404_is_error_not_not_found(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """HTTP 404 повертає код 1 і не трактується як стан not_found."""
    monkeypatch.setenv("NVD_API_KEY", "super-secret-fake-key")
    response = Mock(spec=requests.Response)
    response.status_code = 404
    err = requests.exceptions.HTTPError(
        "404 Not Found; secret=super-secret-fake-key",
        response=response,
    )
    monkeypatch.setattr(
        lab_main.api_client,
        "fetch_response",
        Mock(side_effect=err),
    )

    code = lab_main.main(["--cve", "CVE-2099-10001"])
    captured = capsys.readouterr()

    assert code == 1
    assert captured.out == ""
    assert "404" in captured.err
    assert "super-secret-fake-key" not in captured.err


def test_cli_other_variant_via_monkeypatch(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Для варіанта 8 на синтетичному файлі очікується стан other."""
    monkeypatch.setattr(lab_main, "VARIANT_NUMBER", 8)
    code = lab_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(SAMPLE_PATH)]
    )
    captured = capsys.readouterr()

    assert code == 0
    report = json.loads(captured.out)
    assert report["variant"] == 8
    assert report["decision"] == "other"
