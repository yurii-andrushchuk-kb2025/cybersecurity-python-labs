"""Перевірки логіки, реальних даних та контрольованих файлових збоїв ЛР2."""

import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from labs.lab02 import main, task1, task2

DATA = (
    Path(__file__).resolve().parents[1] / "labs/lab02/data/data_v01/access.log"
)
LINE = '192.0.2.1 - - [27/Sep/2026:18:30:00 +0300] "GET / HTTP/1.1" 404 10'


class UserTests(unittest.TestCase):
    """Пароль, пошта, наслідування та відсутність спільного mutable-стану."""

    def setUp(self):
        """Створити незалежного користувача для кожного тесту."""
        self.user = task1.User("student", "student@example.com")

    def test_password_success_failure_and_change(self):
        """Новий пароль працює, неправильний і старий — ні."""
        self.assertFalse(self.user.check_password("not-set"))
        self.user.set_password("first-password")
        self.assertTrue(self.user.check_password("first-password"))
        self.assertFalse(self.user.check_password("wrong"))
        self.user.set_password("second-password")
        self.assertTrue(self.user.check_password("second-password"))
        self.assertFalse(self.user.check_password("first-password"))

    def test_password_salt_is_random_and_plaintext_absent(self):
        """Однакові паролі двох користувачів мають різні солі й хеші."""
        other = task1.User("other", "other@example.com")
        for user in (self.user, other):
            user.set_password("same-password")
            self.assertNotIn("same-password", vars(user).values())
            self.assertNotIn("same-password", str(user))
        self.assertNotEqual(
            self.user._User__password_salt, other._User__password_salt
        )
        self.assertNotEqual(
            self.user._User__password_hash, other._User__password_hash
        )

    def test_bad_password_preserves_old_password(self):
        """Невдале встановлення не псує вже налаштований пароль."""
        self.user.set_password("valid-password")
        for value, error in [
            ("", ValueError),
            ("  ", ValueError),
            (None, TypeError),
            (123, TypeError),
        ]:
            with self.subTest(value=value), self.assertRaises(error):
                self.user.set_password(value)
        self.assertTrue(self.user.check_password("valid-password"))
        with self.assertRaises(TypeError):
            self.user.check_password(None)

    def test_email_boundaries_and_preserved_state(self):
        """Перевірити локальну частину 3–64, домен і відмову без присвоєння."""
        for value in [
            "abc@example.com",
            "a" * 64 + "@sub.example.com",
            "A_1@x.ua",
            "abc@a-b.example",
        ]:
            self.user.email = value
            self.assertEqual(self.user.email, value)
        old = self.user.email
        for value in [
            "ab@example.com",
            "a" * 65 + "@example.com",
            "1ab@example.com",
            "a.b@example.com",
            "abc@localhost",
            "abc@a..ua",
            "abc@-x.ua",
            "abc@x-.ua",
            "abc@x.ua\n",
        ]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.user.email = value
            self.assertEqual(self.user.email, old)
        with self.assertRaises(TypeError):
            self.user.email = None
        with self.assertRaises(ValueError):
            task1.User("student", "bad-email")

    def test_constructor_type_checks(self):
        """Анотації не замінюють явні перевірки типів."""
        with self.assertRaises(TypeError):
            task1.User(1, "abc@example.com")
        with self.assertRaises(TypeError):
            task1.User("abc", "abc@example.com", active=1)

    def test_admin_permissions_are_independent(self):
        """Дозволи належать конкретному Admin; відкликання ідемпотентне."""
        first = task1.Admin("first", "first@example.com")
        second = task1.Admin("second", "second@example.com")
        first.grant_permission("read_logs")
        first.grant_permission("read_logs")
        self.assertIsInstance(first, task1.User)
        self.assertEqual(len(first.permissions), 1)
        self.assertFalse(second.has_permission("read_logs"))
        self.assertIn("read_logs", str(first))
        first.revoke_permission("read_logs")
        first.revoke_permission("read_logs")
        self.assertFalse(first.has_permission("read_logs"))


class AccountTests(unittest.TestCase):
    """Сесія, аудит, ключі та поведінка при невдалому вході."""

    def setUp(self):
        """Підготувати обліковий запис з відомим навчальним паролем."""
        self.user = task1.User("student", "student@example.com")
        self.user.set_password("valid-password")
        self.account = task1.UserAccount(self.user)

    def login(self):
        """Виконати успішний навчальний вхід."""
        return self.account.login("student", "valid-password", "192.0.2.1")

    def test_login_failure_success_logout_and_audit(self):
        """Перевірити вхід, вихід і відсутність пароля в аудиті."""
        self.assertFalse(self.account.login("student", "wrong", "192.0.2.1"))
        self.assertIsNone(self.account.session)
        self.assertTrue(self.login())
        self.assertTrue(self.account.is_authenticated())
        self.account.logout()
        self.assertFalse(self.account.is_authenticated())
        self.assertIsNone(self.account.session)
        self.assertEqual(
            [r.action for r in self.account.audit.records],
            ["login_failure", "login_success", "logout"],
        )
        self.assertNotIn("valid-password", repr(self.account.audit.records))
        self.assertTrue(
            all(
                r.timestamp.utcoffset() == timedelta(0)
                for r in self.account.audit.records
            )
        )

    def test_wrong_name_and_inactive_user(self):
        """Самого правильного пароля недостатньо."""
        self.assertFalse(
            self.account.login("other", "valid-password", "192.0.2.1")
        )
        self.user.deactivate()
        self.assertFalse(self.login())
        self.assertIsNone(self.account.session)

    def test_failure_and_polling_do_not_extend_session(self):
        """Після невдачі й опитування last_activity не змінюється."""
        self.login()
        session = self.account.session
        before = session.last_activity
        self.assertFalse(self.account.login("student", "wrong", "192.0.2.1"))
        self.assertTrue(self.account.is_authenticated())
        self.assertIs(self.account.session, session)
        self.assertEqual(before, session.last_activity)

    def test_timeout_exact_boundary_and_future_time(self):
        """Контрольований годинник: 899с активна, 900с неактивна."""
        fixed = datetime(2026, 9, 27, tzinfo=timezone.utc)
        session = task1.Session("192.0.2.1", login_time=fixed)
        with patch.object(task1, "datetime") as clock:
            clock.now.return_value = fixed + timedelta(seconds=899)
            self.assertTrue(session.is_active(900))
            clock.now.return_value = fixed + timedelta(seconds=900)
            self.assertFalse(session.is_active(900))
            clock.now.return_value = fixed - timedelta(seconds=1)
            self.assertFalse(session.is_active(900))

    def test_touch_preserves_login_time(self):
        """Активність змінює лише last_activity."""
        old = datetime.now(timezone.utc) - timedelta(seconds=30)
        session = task1.Session("::1", login_time=old)
        session.touch()
        self.assertEqual(session.login_time, old)
        self.assertGreater(session.last_activity, old)
        for value in [0, -1]:
            with self.assertRaises(ValueError):
                session.is_active(value)
        for value in [True, 1.5, "900"]:
            with self.assertRaises(TypeError):
                session.is_active(value)

    def test_invalid_ip_or_naive_date(self):
        """Некоректна IP-адреса й дата без зони не створюють сесію."""
        with self.assertRaises(ValueError):
            self.account.login("student", "valid-password", "not-an-ip")
        self.assertIsNone(self.account.session)
        with self.assertRaises(ValueError):
            task1.Session("192.0.2.1", datetime(2026, 1, 1))

    def test_deactivation_revokes_existing_authentication(self):
        """Деактивація працює також після успішного входу."""
        self.login()
        self.user.deactivate()
        self.assertFalse(self.account.is_authenticated())

    def test_allowed_keys_types_and_user_replacement(self):
        """Перевірити ключі, типи й скидання сесії при заміні User."""
        self.login()
        self.assertIs(self.account["user"], self.user)
        self.assertIs(self.account["audit"], self.account.audit)
        for key in ["password_hash", "password_salt", "__dict__", "unknown"]:
            with self.subTest(key=key), self.assertRaises(KeyError):
                self.account[key]
            with self.assertRaises(KeyError):
                self.account[key] = "value"
        for key in ["user", "session", "audit"]:
            with self.subTest(key=key), self.assertRaises(TypeError):
                self.account[key] = "wrong-type"
        self.account["session"] = None
        self.login()
        self.account["user"] = task1.User("other", "other@example.com")
        self.assertIsNone(self.account.session)

    def test_audits_are_independent_and_actions_validated(self):
        """Два облікові записи не ділять список подій."""
        other = task1.UserAccount(self.user)
        self.login()
        self.assertEqual(other.audit.records, [])
        with self.assertRaises(ValueError):
            other.audit.add_log("student", "unknown")
        with self.assertRaises(TypeError):
            task1.UserAccount("not-user")


class AnalyzerTests(unittest.TestCase):
    """Парсинг, фільтри, сигнатури, експорт і файлові помилки."""

    def setUp(self):
        """Використати тимчасову папку, не змінюючи оригінальні дані."""
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.log = self.root / "access.log"
        self.log.write_text(LINE + "\n", encoding="utf-8")

    def analyze(self, *args, **kwargs):
        """Прибрати діагностику з успішного виведення тестів."""
        with patch.object(task2.LOGGER, "warning"):
            return task2.analyze_log(*args, **kwargs)

    def test_real_archive_numbers(self):
        """Зіставити аналізатор з незалежно перевіреними числами архіву."""
        report = self.analyze(DATA)
        self.assertEqual(report["total_lines"], 68)
        self.assertEqual(report["valid_lines"], 68)
        self.assertEqual(report["invalid_lines"], 0)
        self.assertEqual(report["error_responses"], 35)
        self.assertEqual(report["top_ips"][0]["ip"], "203.0.113.99")
        self.assertEqual(report["top_ips"][0]["error_count"], 18)
        self.assertEqual(
            [row["error_count"] for row in report["top_ips"]], [18, 7, 4, 3, 3]
        )
        self.assertEqual(
            report["signature_counts"],
            {"SQLi": 2, "Directory Traversal": 2, "XSS": 2},
        )
        self.assertEqual(report["suspicious_requests"], 6)
        self.assertEqual(report["first_time"], "2026-09-27T05:00:00+00:00")
        self.assertEqual(report["last_time"], "2026-09-27T16:06:00+00:00")

    def test_inclusive_time_filter_and_empty_interval(self):
        """Обидві часові межі включено; порожня вибірка — успішний нуль."""
        start = main.iso_datetime("2026-09-27T18:30:00+03:00")
        end = main.iso_datetime("2026-09-27T15:40:00Z")
        report = self.analyze(DATA, start=start, end=end)
        self.assertEqual(report["selected_lines"], 6)
        self.assertEqual(report["suspicious_requests"], 6)
        self.assertEqual(report["error_responses"], 6)
        single = self.analyze(DATA, start=start, end=start)
        self.assertEqual(single["selected_lines"], 1)
        empty = self.analyze(
            DATA, start=datetime(2030, 1, 1, tzinfo=timezone.utc)
        )
        self.assertEqual(empty["selected_lines"], 0)
        self.assertIsNone(empty["first_time"])

    def test_status_threshold_does_not_hide_attacks(self):
        """Поріг 500 змінює топ, але не прибирає сигнатури інших статусів."""
        report = self.analyze(DATA, min_status=500, top=1)
        self.assertEqual(report["error_responses"], 4)
        self.assertEqual(report["top_ips"][0]["error_count"], 2)
        self.assertEqual(len(report["top_ips"]), 1)
        self.assertEqual(report["suspicious_requests"], 6)
        self.log.write_text(
            LINE.replace('" 404 ', '" 200 ').replace(
                "GET / HTTP", "GET /?q=<script> HTTP"
            ),
            encoding="utf-8",
        )
        report = self.analyze(self.log)
        self.assertEqual(report["error_responses"], 0)
        self.assertEqual(report["suspicious_requests"], 1)

    def test_parser_spaces_combined_ipv6_and_missing_bytes(self):
        """URI з пробілами, combined і bytes='-' не губляться."""
        line = LINE.replace("192.0.2.1", "2001:db8::1").replace(
            "GET / HTTP", "GET /?q=1' UNION SELECT a FROM users HTTP"
        )
        entry = task2.parse_line(line)
        self.assertIn("UNION SELECT", entry.uri)
        self.assertEqual(entry.time.hour, 15)
        self.assertEqual(entry.time.utcoffset(), timedelta(0))
        self.assertIsNone(task2.parse_line(LINE[:-2] + "-").size)
        self.assertEqual(
            task2.parse_line(LINE + ' "-" "Test agent"').status, 404
        )

    def test_invalid_lines_are_counted_and_skipped(self):
        """Пошкоджені структура, IP, дата і статус рахуються окремо."""
        bad_lines = [
            "broken",
            LINE.replace("192.0.2.1", "999.0.0.1"),
            LINE.replace("27/Sep", "32/Sep"),
            LINE.replace("Sep", "Xxx"),
            LINE.replace("404", "700"),
        ]
        self.log.write_text("\n".join([LINE] + bad_lines), encoding="utf-8")
        report = self.analyze(self.log)
        self.assertEqual(report["total_lines"], 6)
        self.assertEqual(report["valid_lines"], 1)
        self.assertEqual(report["invalid_lines"], 5)

    def test_empty_and_completely_invalid_files_differ(self):
        """Порожній файл дає нулі; непідтримуваний непорожній — помилку."""
        self.log.write_text("", encoding="utf-8")
        self.assertEqual(self.analyze(self.log)["total_lines"], 0)
        self.log.write_text("not-a-log\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.analyze(self.log)

    def test_log_dates_outside_utc_range_are_invalid_lines(self):
        """Крайні дати з поясом пропускаються без аварійного завершення."""
        dates = ["01/Jan/0001:00:00:00 +0300", "31/Dec/9999:23:59:59 -0300"]
        bad_lines = []
        for date in dates:
            line = LINE.replace("27/Sep/2026:18:30:00 +0300", date)
            with self.subTest(date=date), self.assertRaises(ValueError):
                task2.parse_line(line)
            bad_lines.append(line)
        self.log.write_text("\n".join([LINE] + bad_lines), encoding="utf-8")
        report = self.analyze(self.log)
        self.assertEqual(report["valid_lines"], 1)
        self.assertEqual(report["invalid_lines"], 2)

    def test_invalid_options_on_direct_call(self):
        """Бібліотечна функція теж перевіряє параметри, незалежно від CLI."""
        for options in [
            {"top": 0},
            {"top": True},
            {"min_status": 300},
            {"start": datetime(2026, 1, 1)},
            {
                "start": main.iso_datetime("2026-09-28T00:00:00Z"),
                "end": main.iso_datetime("2026-09-27T00:00:00Z"),
            },
        ]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.analyze(self.log, **options)

    def test_encoded_signatures_and_ordinary_request(self):
        """Розпізнати закодовані сигнатури й відкинути звичайний запит."""
        self.assertEqual(task2.detect_attacks("/?q=%3Cscript%3E"), ["XSS"])
        self.assertEqual(
            task2.detect_attacks("/%2e%2e%2fetc/passwd"),
            ["Directory Traversal"],
        )
        self.assertEqual(task2.detect_attacks("/?q=1%27+OR+1%3D1--"), ["SQLi"])
        self.assertEqual(task2.detect_attacks("/static/app.js"), [])

    def test_missing_directory_and_invalid_utf8_input(self):
        """Справжні open/decode помилки доходять до викликача."""
        with self.assertRaises(FileNotFoundError):
            self.analyze(self.root / "missing.log")
        with self.assertRaises(IsADirectoryError):
            self.analyze(self.root)
        self.log.write_bytes(b"\xff\xfe")
        with self.assertRaises(UnicodeDecodeError):
            self.analyze(self.log)

    def test_input_open_permission_and_mid_read_failure(self):
        """Контрольовані PermissionError та збій після першого рядка."""
        with patch.object(Path, "open", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                self.analyze(self.log)

        def broken_reader():
            yield LINE
            raise OSError("disk read failed")

        with patch.object(Path, "open") as opened:
            opened.return_value.__enter__.return_value = broken_reader()
            with self.assertRaises(OSError):
                self.analyze(self.log)

    def test_json_and_csv_round_trip(self):
        """Обидва формати зберігають підсумки, топ та всі сигнатури."""
        report = self.analyze(DATA)
        for file_format in ["json", "csv"]:
            output = self.root / "new" / f"report.{file_format}"
            task2.export_report(report, output, file_format)
            with output.open(encoding="utf-8", newline="") as stream:
                if file_format == "json":
                    self.assertEqual(json.load(stream), report)
                else:
                    rows = list(csv.DictReader(stream))
                    summary = {
                        r["name"]: json.loads(r["value"])
                        for r in rows
                        if r["record_type"] == "summary"
                    }
                    self.assertEqual(summary["error_responses"], 35)
                    self.assertEqual(
                        summary["signature_counts"], report["signature_counts"]
                    )
                    self.assertEqual(
                        sum(r["record_type"] == "top_ip" for r in rows), 5
                    )
                    self.assertEqual(
                        sum(r["record_type"] == "attack" for r in rows), 6
                    )

    def test_refuse_same_input_symlink_hardlink_or_output_directory(self):
        """Звіт не може знищити вхід через прямий шлях або посилання."""
        report = self.analyze(self.log)
        before = self.log.read_bytes()
        targets = [self.log, self.root / "link", self.root / "hardlink"]
        targets[1].symlink_to(self.log)
        os.link(self.log, targets[2])
        for output in targets:
            with self.subTest(output=output), self.assertRaises(ValueError):
                task2.export_report(report, output, "json")
        self.assertEqual(before, self.log.read_bytes())
        with self.assertRaises(IsADirectoryError):
            task2.export_report(report, self.root, "json")

    def test_output_parent_is_file(self):
        """Створення каталогу відхиляє батьківський шлях, що є файлом."""
        report = self.analyze(self.log)
        with self.assertRaises(OSError):
            task2.export_report(report, self.log / "report.json", "json")

    def test_cyclic_input_symlink_has_readable_error(self):
        """Цикл посилань у вхідному шляху не має спричиняти traceback."""
        first = self.root / "loop-a"
        second = self.root / "loop-b"
        first.symlink_to(second)
        second.symlink_to(first)
        with self.assertLogs(main.LOGGER, level="ERROR"):
            result = main.main(
                [
                    "analyze",
                    "--log-file",
                    str(first),
                    "--output",
                    str(self.root / "out.json"),
                ]
            )
        self.assertEqual(result, 1)
        self.assertFalse((self.root / "out.json").exists())

    def test_write_fsync_and_replace_failures_preserve_old_output(self):
        """Кожний збій до replace залишає старий звіт і прибирає tmp."""
        report = self.analyze(self.log)
        output = self.root / "report.json"
        output.write_text("old report", encoding="utf-8")
        for target in ["json.dump", "os.fsync", "os.replace"]:
            with self.subTest(target=target):
                with patch(
                    f"labs.lab02.task2.{target}",
                    side_effect=OSError("simulated disk failure"),
                ):
                    with self.assertRaises(OSError):
                        task2.export_report(report, output, "json")
                self.assertEqual(
                    output.read_text(encoding="utf-8"), "old report"
                )
                self.assertEqual(list(self.root.glob("*.tmp")), [])
                self.assertEqual(list(self.root.glob(".*.tmp")), [])

    def test_temporary_file_permission_error(self):
        """Відсутність права створити tmp не видається за успіх."""
        report = self.analyze(self.log)
        with patch.object(
            task2.tempfile,
            "NamedTemporaryFile",
            side_effect=PermissionError("denied"),
        ):
            with self.assertRaises(PermissionError):
                task2.export_report(report, self.root / "out.json", "json")


class CliTests(unittest.TestCase):
    """Перевірки публічного інтерфейсу й кодів завершення процесу."""

    def test_invalid_cli_arguments(self):
        """Помилки CLI дають exit 2 до читання файлів."""
        base = ["analyze", "--log-file", "x", "--output", "y"]
        for extra in [
            ["--top", "0"],
            ["--top", "text"],
            ["--min-status", "300"],
            ["--format", "xml"],
            ["--start", "2026-09-27T18:30:00"],
            ["--end", "not-a-date"],
        ]:
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    main.main(base + extra)
                self.assertEqual(error.exception.code, 2)

    def test_extreme_cli_dates_are_argument_errors(self):
        """Дати поза діапазоном UTC дають exit 2 без traceback."""
        root = Path(__file__).resolve().parents[1]
        dates = [
            "0001-01-01T00:00:00+14:00",
            "9999-12-31T23:59:59-14:00",
        ]
        for date in dates:
            with self.subTest(date=date):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "labs.lab02.main",
                        "analyze",
                        "--log-file",
                        "unused.log",
                        "--output",
                        "unused.json",
                        "--start",
                        date,
                    ],
                    cwd=root,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_runtime_errors_are_reported_without_success(self):
        """Файлові та змістові помилки дають exit 1 і не запускають експорт."""
        for error in [
            FileNotFoundError("missing"),
            PermissionError("denied"),
            IsADirectoryError("directory"),
            NotADirectoryError("file"),
            UnicodeError("encoding"),
            OSError("disk"),
            ValueError("bad data"),
        ]:
            with self.subTest(error=type(error).__name__):
                with (
                    patch.object(main, "validate_paths"),
                    patch.object(main, "analyze_log", side_effect=error),
                    patch.object(main, "export_report") as export,
                ):
                    with self.assertLogs(main.LOGGER, level="ERROR"):
                        result = main.main(
                            ["analyze", "--log-file", "x", "--output", "y"]
                        )
                self.assertEqual(result, 1)
                export.assert_not_called()

    def test_failed_export_does_not_show_success(self):
        """Навіть після успішного аналізу помилка запису дає exit 1."""
        with (
            patch.object(main, "validate_paths"),
            patch.object(main, "analyze_log", return_value={}),
            patch.object(main, "export_report", side_effect=PermissionError()),
            patch.object(main, "show_report") as show,
        ):
            with self.assertLogs(main.LOGGER, level="ERROR"):
                result = main.main(
                    ["analyze", "--log-file", "x", "--output", "y"]
                )
        self.assertEqual(result, 1)
        show.assert_not_called()

    def test_import_is_silent_and_creates_no_files(self):
        """Імпортувати модулі тихо, без створення файлів і запуску demo."""
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    f"import sys; sys.path.insert(0, {str(root)!r}); "
                    "import labs.lab02.task1, labs.lab02.task2; "
                    "import labs.lab02.main",
                ],
                cwd=directory,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout + result.stderr, "")
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_real_missing_file_process_exit(self):
        """Перевірити exit 1 без traceback і без вихідного файла."""
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out.json"
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "labs.lab02.main",
                    "analyze",
                    "--log-file",
                    str(Path(directory) / "missing"),
                    "--output",
                    str(output),
                ],
                cwd=root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(output.exists())
            self.assertEqual(result.stdout, "")

    def test_demo_is_reproducible_and_has_no_password_output(self):
        """Демонстрація показує відмови й аудит без відкритого пароля."""
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main.main(["demo"]), 0)
        text = output.getvalue()
        self.assertIn("Після таймауту: False", text)
        self.assertIn("login_failure", text)
        self.assertIn("logout", text)
        self.assertNotIn("Demo-password-2026!", text)


if __name__ == "__main__":
    unittest.main()
