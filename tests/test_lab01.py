"""Перевірити правила паролів, доступу, CSV та журналювання входу."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from labs.lab01 import task1, task2, task3
from labs.lab01.variant import (
    BLOCKED_USERS,
    CRITERIA,
    FORBIDDEN_PASSWORDS,
    USERS,
)


class PasswordTests(unittest.TestCase):
    """Перевірити категорії та вплив повторів на надійність."""

    def test_categories(self):
        """Перевірити всі п'ять категорій на незалежних прикладах."""
        cases = (
            ("admin", "Заборонений"),
            ("Ab1!", "Заборонений"),
            ("abcdefgh", "Слабкий"),
            ("abcdefg1", "Слабкий"),
            ("Abcdefg1", "Середній"),
            ("Abcdef1!", "Сильний"),
            ("Abcdefghi12!", "Дуже сильний"),
        )
        for password, expected in cases:
            with self.subTest(password=password):
                actual = task1.evaluate_password(
                    password, 1, CRITERIA, FORBIDDEN_PASSWORDS
                )
                self.assertEqual(actual, expected)

    def test_forbidden_overrides_strength(self):
        """Заборонений список має пріоритет над складністю пароля."""
        password = "Abcdefghi12!"
        self.assertEqual(
            task1.evaluate_password(password, 1, CRITERIA, {password}),
            "Заборонений",
        )

    def test_long_duplicates_are_only_strong(self):
        """Довгий складний дублікат втрачає категорію «дуже сильний»."""
        rows = task1.analyze_passwords(
            ["Abcdefghi12!", "Abcdefghi12!"], CRITERIA, FORBIDDEN_PASSWORDS
        )
        self.assertEqual([row[1:] for row in rows], [(2, "Сильний")] * 2)

    def test_add_duplicates_preserves_source(self):
        """Перевірити вибір індексів без зміни початкового списку."""
        source = ["one", "two", "three", "four"]
        with patch.object(task1.random, "sample", return_value=[0, 2, 3]):
            result = task1.add_duplicates(source)
        self.assertEqual(result, source + ["one", "three", "four"])
        self.assertEqual(source, ["one", "two", "three", "four"])


class AccessTests(unittest.TestCase):
    """Перевірити всі причини відмови та пріоритет перевірок."""

    def test_decisions(self):
        """Порівняти дозволи й відмови з відомими даними варіанта."""
        cases = (
            ("admin001", 4, (True, "")),
            ("user123", 2, (True, "")),
            ("user123", 3, (False, "Insufficient clearance")),
            ("contractor99", 1, (False, "User is blocked")),
            ("temp_user", 1, (False, "User not found")),
        )
        for username, level, expected in cases:
            with self.subTest(username=username, level=level):
                self.assertEqual(
                    task2.check_access(username, level, USERS, BLOCKED_USERS),
                    expected,
                )

    def test_inactive_without_block(self):
        """Неактивному користувачу відмовляють і без блокування."""
        self.assertEqual(
            task2.check_access("contractor99", 1, USERS, set()),
            (False, "Account inactive"),
        )


class RegistrationTests(unittest.TestCase):
    """Перевірити реєстрацію та логування у тимчасовій папці."""

    def setUp(self):
        """Спрямувати файли тестів у власну тимчасову папку."""
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        directory = Path(self.temp.name) / "data"
        self.csv_path = directory / "users.csv"
        self.log_path = directory / "log.json"
        for name, value in (
            ("CSV_PATH", self.csv_path),
            ("LOG_PATH", self.log_path),
            ("users_db", []),
        ):
            patcher = patch.object(task3, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def register(self):
        """Створити десять навчальних записів для перевірки входу."""
        task3.create_users(task3.USERS_TO_REGISTER)

    def test_hash_and_salt(self):
        """Звірити порядок конкатенації й алгоритм із відомим хешем."""
        password = "Learning@2026!"
        expected = hashlib.sha3_512((password + "00001").encode()).hexdigest()
        self.assertEqual(task3.generate_hash(password, "00001"), expected)
        self.assertEqual(len(expected), 128)
        self.assertNotEqual(
            task3.generate_hash(password, "00001"),
            task3.generate_hash(password, "00002"),
        )

    def test_hash_validation(self):
        """Розрізнити порожній пароль, порожню сіль і короткий пароль."""
        for password, salt in (
            (None, "00001"),
            ("", "00001"),
            ("Learning@2026!", None),
            ("Learning@2026!", ""),
        ):
            with self.subTest(password=password, salt=salt):
                with self.assertRaises(ValueError):
                    task3.generate_hash(password, salt)
        with self.assertRaises(task3.ValidationError):
            task3.generate_hash("a" * 11)
        self.assertEqual(len(task3.generate_hash("a" * 12)), 128)

    def test_csv_roundtrip_and_repeated_registration(self):
        """CSV містить десять хешів, повторний запуск не дублює записи."""
        self.register()
        self.register()
        rows = task3.read_users()
        self.assertEqual(len(rows), 10)
        self.assertEqual(rows[0][0], "student01")
        self.assertEqual(len(rows[0][1]), 128)
        contents = self.csv_path.read_text()
        for _, password in task3.USERS_TO_REGISTER:
            self.assertNotIn(password, contents)

    def test_invalid_registration_keeps_existing_database(self):
        """Невалідний список не перезаписує попередню базу."""
        self.register()
        original = self.csv_path.read_bytes()
        with self.assertRaises(task3.ValidationError):
            task3.create_users((("bad", "short"),))
        with self.assertRaises(ValueError):
            task3.create_users(
                (
                    ("same", "Learning@2026!"),
                    ("same", "Learning@2026!"),
                )
            )
        self.assertEqual(self.csv_path.read_bytes(), original)

    def test_login_results_and_password_redaction(self):
        """Перевірити вхід і приховування позиційного та іменованого пароля."""
        self.register()
        self.assertTrue(task3.login("student01", "Learning@2026!"))
        self.assertFalse(task3.login("student01", "WrongPassword@2026!"))
        self.assertFalse(task3.login("unknown", "Learning@2026!"))
        self.assertTrue(
            task3.login(username="student01", password="Learning@2026!")
        )
        contents = self.log_path.read_text()
        self.assertNotIn("Learning@2026!", contents)
        self.assertNotIn("WrongPassword@2026!", contents)
        events = json.loads(contents)
        self.assertEqual(
            [event["result"] for event in events],
            ["success", "failure", "failure", "success"],
        )
        self.assertEqual(events[0]["args"][1], "<приховано>")
        self.assertEqual(events[-1]["kwargs"]["password"], "<приховано>")
        self.assertEqual(
            set(events[0]),
            {
                "event",
                "user",
                "result",
                "timestamp",
                "args",
                "kwargs",
            },
        )
        self.assertRegex(
            events[0]["timestamp"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$"
        )

    def test_invalid_login_attempts_are_logged(self):
        """Порожні та короткі паролі також утворюють записи failure."""
        self.register()
        for username, password, error in (
            ("", "Learning@2026!", ValueError),
            (None, "Learning@2026!", ValueError),
            ("student01", "", ValueError),
            ("student01", None, ValueError),
            ("student01", "short", task3.ValidationError),
        ):
            with self.subTest(username=username, password=password):
                with self.assertRaises(error):
                    task3.login(username, password)
        events = json.loads(self.log_path.read_text())
        self.assertEqual(len(events), 5)
        self.assertTrue(all(event["result"] == "failure" for event in events))

    def test_missing_database_is_logged(self):
        """Відсутній CSV спричиняє виняток і запис невдалої спроби."""
        with self.assertRaises(FileNotFoundError):
            task3.login("student01", "Learning@2026!")
        self.assertEqual(
            json.loads(self.log_path.read_text())[0]["result"], "failure"
        )

    def test_file_errors_are_reported_by_demo(self):
        """Демонстрація обробляє відсутній файл, відмову дозволу та IOError."""
        for error in (FileNotFoundError(), PermissionError(), IOError("disk")):
            with self.subTest(error=type(error)):
                with patch.object(task3, "login", side_effect=error):
                    with patch("builtins.print") as output:
                        task3.show_login("student01", "Learning@2026!")
                        self.assertTrue(output.called)

    def test_malformed_log_is_not_silently_replaced(self):
        """Пошкоджений журнал не замінюється порожнім списком."""
        self.log_path.parent.mkdir()
        self.log_path.write_text("broken json")
        with self.assertRaises(json.JSONDecodeError):
            task3.append_event({"event": "login"})
        self.assertEqual(self.log_path.read_text(), "broken json")


if __name__ == "__main__":
    unittest.main()
