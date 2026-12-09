"""Завдання 2, варіант 1: аналіз журналу вебсервера та запис звіту."""

import csv
import ipaddress
import json
import logging
import os
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import unquote_plus

LOGGER = logging.getLogger(__name__)

# URI може містити пробіли. Його кінець визначаємо за HTTP/версією.
# Після розміру допускаємо лише стандартні combined-поля referer і user-agent.
LOG_PATTERN = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<uri>.*?) HTTP/\d+(?:\.\d+)?" '
    r"(?P<status>\d{3}) (?P<size>\d+|-)"
    r'(?: "(?:[^"\\]|\\.)*" "(?:[^"\\]|\\.)*")?$'
)
# Власне відображення місяців не залежить від мови системної locale.
MONTHS = {
    name: number
    for number, name in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1
    )
}
ATTACK_PATTERNS = {
    "SQLi": re.compile(
        r"\bunion\s+select\b|\b(?:or|and)\s+['\"]?\w+['\"]?"
        r"\s*=\s*['\"]?\w+|\b(?:drop|select)\s+.+\b(?:table|from)\b",
        re.IGNORECASE,
    ),
    "Directory Traversal": re.compile(r"\.\.[/\\]"),
    "XSS": re.compile(
        r"<\s*script\b|javascript\s*:|\bon(?:error|load)\s*=",
        re.IGNORECASE,
    ),
}


@dataclass(frozen=True)
class LogEntry:
    """Один перевірений рядок access.log; час нормалізований до UTC."""

    ip: str
    time: datetime
    method: str
    uri: str
    status: int
    size: Optional[int]


def parse_log_time(value: str) -> datetime:
    """Перетворити Apache-час на aware datetime без залежності від locale."""
    match = re.fullmatch(
        r"(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})",
        value,
    )
    if match is None or match[2] not in MONTHS:
        raise ValueError("Неправильний формат дати журналу")
    numeric_date = (
        f"{match[3]}-{MONTHS[match[2]]:02}-{match[1]} {match[4]} {match[5]}"
    )
    try:
        return datetime.strptime(
            numeric_date, "%Y-%m-%d %H:%M:%S %z"
        ).astimezone(timezone.utc)
    except OverflowError as error:
        raise ValueError(
            "Дата виходить за підтримуваний діапазон UTC"
        ) from error


def parse_line(line: str) -> LogEntry:
    """Перевірити структуру, IP, дату й HTTP-статус одного рядка."""
    match = LOG_PATTERN.fullmatch(line.rstrip("\r\n"))
    if match is None:
        raise ValueError("Рядок не відповідає підтримуваному access.log")
    ipaddress.ip_address(match["ip"])
    status = int(match["status"])
    if not 100 <= status <= 599:
        raise ValueError("HTTP-статус поза діапазоном 100–599")
    return LogEntry(
        ip=match["ip"],
        time=parse_log_time(match["time"]),
        method=match["method"],
        uri=match["uri"],
        status=status,
        size=None if match["size"] == "-" else int(match["size"]),
    )


def detect_attacks(uri: str) -> list[str]:
    """Шукати навчальні сигнатури після одного URL-декодування."""
    decoded = unquote_plus(uri)
    return [
        name
        for name, pattern in ATTACK_PATTERNS.items()
        if pattern.search(decoded)
    ]


def validate_options(
    min_status: int,
    top: int,
    start: Optional[datetime],
    end: Optional[datetime],
) -> None:
    """Перевірити також прямий виклик функції, що обходить argparse."""
    if type(min_status) is not int or not 400 <= min_status <= 599:
        raise ValueError("min_status має бути цілим числом від 400 до 599")
    if type(top) is not int or top <= 0:
        raise ValueError("top має бути додатним цілим числом")
    for value in (start, end):
        if value is not None:
            if not isinstance(value, datetime) or value.utcoffset() is None:
                raise ValueError(
                    "Межа часу має бути datetime із часовим поясом"
                )
    if start is not None and end is not None and start > end:
        raise ValueError("Початок інтервалу пізніший за кінець")


def analyze_log(
    log_file: Path,
    min_status: int = 400,
    top: int = 5,
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
) -> dict:
    """Прочитати файл один раз; помилки I/O передати точці запуску."""
    validate_options(min_status, top, start, end)
    error_counts = Counter()
    statuses_by_ip = defaultdict(Counter)
    attacks = []
    total_lines = valid_lines = invalid_lines = selected_lines = 0
    first_time = last_time = None
    LOGGER.info("Читання журналу: %s", log_file)

    # with закриває файл і при успіху, і при винятку посеред читання.
    # Винятки open/read/close обробляє main: не повертаємо частковий успіх.
    with Path(log_file).open("r", encoding="utf-8") as source:
        for number, line in enumerate(source, 1):
            total_lines += 1
            try:
                entry = parse_line(line)
            except ValueError as error:
                invalid_lines += 1
                LOGGER.warning("Рядок %d пропущено: %s", number, error)
                continue
            valid_lines += 1
            LOGGER.debug(
                "Рядок %d: IP %s, час %s, статус %d",
                number,
                entry.ip,
                entry.time.isoformat(),
                entry.status,
            )
            if start is not None and entry.time < start:
                continue
            if end is not None and entry.time > end:
                continue
            selected_lines += 1
            first_time = (
                min(first_time, entry.time) if first_time else entry.time
            )
            last_time = max(last_time, entry.time) if last_time else entry.time
            # Часовий фільтр стосується всіх подій; поріг статусу — лише топу.
            if 400 <= entry.status <= 599 and entry.status >= min_status:
                error_counts[entry.ip] += 1
                statuses_by_ip[entry.ip][entry.status] += 1
            signatures = detect_attacks(entry.uri)
            if signatures:
                attacks.append(
                    {
                        "line_number": number,
                        "ip": entry.ip,
                        "time": entry.time.isoformat(),
                        "method": entry.method,
                        "uri": entry.uri,
                        "status": entry.status,
                        "signatures": signatures,
                    }
                )
                # %r екранує керувальні символи з недовіреного URI.
                LOGGER.warning(
                    "Сигнатури %s, IP %s, URI %r",
                    signatures,
                    entry.ip,
                    entry.uri,
                )
    if total_lines and not valid_lines:
        raise ValueError("Файл непорожній, але немає жодного придатного рядка")

    # За однакової частоти — порядок текстових IP; результат відтворюваний.
    ranked = sorted(error_counts.items(), key=lambda item: (-item[1], item[0]))
    report = {
        "variant": 1,
        "input_file": str(log_file),
        "filters": {
            "min_status": min_status,
            "top": top,
            "start": start.astimezone(timezone.utc).isoformat()
            if start
            else None,
            "end": end.astimezone(timezone.utc).isoformat() if end else None,
        },
        "total_lines": total_lines,
        "valid_lines": valid_lines,
        "invalid_lines": invalid_lines,
        "selected_lines": selected_lines,
        "first_time": first_time.isoformat() if first_time else None,
        "last_time": last_time.isoformat() if last_time else None,
        "error_responses": sum(error_counts.values()),
        "suspicious_requests": len(attacks),
        "signature_counts": dict(
            Counter(
                name for attack in attacks for name in attack["signatures"]
            )
        ),
        "top_ips": [
            {
                "ip": ip,
                "error_count": count,
                "statuses": {
                    str(status): amount
                    for status, amount in sorted(statuses_by_ip[ip].items())
                },
            }
            for ip, count in ranked[:top]
        ],
        "attacks": attacks,
    }
    LOGGER.info(
        "Прочитано %d; придатних %d; вибрано %d; помилок HTTP %d",
        total_lines,
        valid_lines,
        selected_lines,
        report["error_responses"],
    )
    return report


def validate_paths(log_file: Path, output: Path) -> None:
    """Не дозволити перезапис вхідного журналу, зокрема через інше ім'я."""
    source = Path(log_file)
    target = Path(output)
    if target.is_symlink():
        raise ValueError("Вихідний файл не може бути символічним посиланням")
    try:
        same_path = source.resolve() == target.resolve()
    except RuntimeError as error:
        # Python 3.9 повідомляє про цикл symlink через RuntimeError.
        raise ValueError("Циклічне символічне посилання у шляху") from error
    if same_path:
        raise ValueError("Вхідний журнал і вихідний звіт мають бути різними")
    if source.exists() and target.exists() and source.samefile(target):
        raise ValueError("Вихідний файл є жорстким посиланням на вхідний")
    if target.is_dir():
        raise IsADirectoryError(
            f"Замість вихідного файла задано каталог: {target}"
        )


def write_csv(report: dict, destination) -> None:
    """Записати підсумки, топ і сигнатури в одну таблицю з типом рядка."""
    fields = [
        "record_type",
        "name",
        "value",
        "ip",
        "error_count",
        "statuses",
        "time",
        "method",
        "uri",
        "status",
        "signatures",
        "line_number",
    ]
    writer = csv.DictWriter(
        destination, fieldnames=fields, lineterminator="\n"
    )
    writer.writeheader()
    for name, value in report.items():
        if name not in {"top_ips", "attacks"}:
            writer.writerow(
                {
                    "record_type": "summary",
                    "name": name,
                    "value": json.dumps(value, ensure_ascii=False),
                }
            )
    for row in report["top_ips"]:
        writer.writerow(
            {
                **row,
                "record_type": "top_ip",
                "statuses": json.dumps(row["statuses"]),
            }
        )
    for row in report["attacks"]:
        writer.writerow(
            {
                **row,
                "record_type": "attack",
                "signatures": json.dumps(row["signatures"]),
            }
        )


def export_report(report: dict, output: Path, file_format: str) -> None:
    """Атомарно замінити звіт; за збою залишити попередній файл цілим."""
    if file_format not in {"json", "csv"}:
        raise ValueError("Формат має бути json або csv")
    output = Path(output)
    validate_paths(Path(report["input_file"]), output)
    # mkdir, створення tmp, запис, flush/close та replace можуть дати OSError.
    # Усі такі помилки доходять до main і дають ненульовий код завершення.
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as destination:
            temporary = Path(destination.name)
            if file_format == "json":
                json.dump(report, destination, ensure_ascii=False, indent=2)
                destination.write("\n")
            else:
                write_csv(report, destination)
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(temporary, output)
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError as error:
                LOGGER.warning(
                    "Не вдалося прибрати тимчасовий файл %s: %s",
                    temporary,
                    error,
                )
    LOGGER.info("Звіт збережено: %s", output)


def show_report(report: dict) -> None:
    """Вивести підсумок аналізу, топ IP та знайдені сигнатури."""
    print(
        f"Рядків: {report['total_lines']}; "
        f"придатних: {report['valid_lines']}; "
        f"пропущено: {report['invalid_lines']}"
    )
    print(f"У часовому інтервалі: {report['selected_lines']}")
    print(f"Помилок HTTP за порогом: {report['error_responses']}")
    print("Топ IP:")
    for row in report["top_ips"]:
        print(f"  {row['ip']}: {row['error_count']} {row['statuses']}")
    print(
        f"Підозрілих запитів: {report['suspicious_requests']}; "
        f"сигнатури: {report['signature_counts']}"
    )
    for row in report["attacks"]:
        print(f"  {row['ip']} {row['signatures']}: {row['uri']!r}")
