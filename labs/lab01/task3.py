"""Завдання 3: навчальна реєстрація, CSV-база й JSON-журнал входів."""

import csv
import hashlib
import hmac
import json
from datetime import datetime
from functools import wraps
from pathlib import Path

from shared.student import VARIANT_NUMBER

# Параметри завдання 3 з окремої таблиці варіантів.
HASH_ALGORITHM = "sha3_512"
HASH_MIN_LENGTH = 12

# __file__ вказує на цей модуль: файли не залежать від поточної папки запуску.
DATA_DIR = Path(__file__).resolve().parent / "data"
CSV_PATH = DATA_DIR / "users.csv"
LOG_PATH = DATA_DIR / "log.json"
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(5)  # 1 -> "00001".

# Це лише вигадані навчальні облікові дані, не справжні паролі.
USERS_TO_REGISTER = (
    ("student01", "Learning@2026!"),
    ("student02", "Python@Lab2026!"),
    ("student03", "Security@Test1!"),
    ("student04", "Example@User04!"),
    ("student05", "Example@User05!"),
    ("student06", "Example@User06!"),
    ("student07", "Example@User07!"),
    ("student08", "Example@User08!"),
    ("student09", "Example@User09!"),
    ("student10", "Example@User10!"),
)
users_db = []  # Список пар (логін, хеш), завантажений із CSV.


class ValidationError(Exception):
    """Позначити пароль, що не відповідає мінімальній довжині."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повернути SHA3-512 від password + salt або повідомити про помилку."""
    if password is None or password == "" or salt is None or salt == "":
        raise ValueError("Пароль і сіль не можуть бути порожніми.")
    if len(password) < HASH_MIN_LENGTH:
        raise ValidationError(
            f"Пароль повинен містити щонайменше {HASH_MIN_LENGTH} символів."
        )
    # encode перетворює текст у байти, hexdigest — хеш у hex-рядок.
    value = (password + salt).encode("utf-8")
    return hashlib.new(HASH_ALGORITHM, value).hexdigest()


def create_user(username, password):
    """Повернути логін і хеш пароля з персональною сіллю студента."""
    if username is None or not username.strip():
        raise ValueError("Логін не може бути порожнім.")
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list):
    """Перевірити записи й перезаписати навчальну CSV-базу користувачів."""
    # Спочатку перевіряємо ВСІ записи: неправильний пароль не зітре базу.
    records = [
        create_user(username, password) for username, password in users_list
    ]
    usernames = [username for username, _ in records]
    if len(set(usernames)) != len(usernames):
        raise ValueError("Логіни користувачів повинні бути унікальними.")

    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    # newline="" потрібен csv-модулю для коректних переносів рядків.
    # Режим w замінює попередню навчальну базу, а не дописує дублікати.
    with CSV_PATH.open("w", encoding="utf-8", newline="") as file:
        csv.writer(file).writerows(records)
    return records


def read_users():
    """Зчитати CSV без заголовка у список users_db та повернути його."""
    records = []
    with CSV_PATH.open("r", encoding="utf-8", newline="") as file:
        for row in csv.reader(file):
            if len(row) != 2:
                raise ValueError("Некоректний CSV: очікується логін і хеш.")
            records.append((row[0], row[1]))
    # Заміна вмісту наявного списку, а не додавання до старих записів.
    users_db[:] = records
    return users_db


def append_event(event):
    """Додати подію до JSON-масиву, зберігши попередні спроби входу."""
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    events = []
    if LOG_PATH.exists():
        with LOG_PATH.open("r", encoding="utf-8") as file:
            events = json.load(file)
        if not isinstance(events, list):
            raise ValueError("JSON-журнал повинен містити список подій.")

    events.append(event)
    with LOG_PATH.open("w", encoding="utf-8") as file:
        json.dump(events, file, ensure_ascii=False, indent=2)
        file.write("\n")


def log_event(function):
    """Додати логування до функції входу без зміни її основної логіки."""

    # wraps зберігає ім'я та docstring початкової функції login.
    @wraps(function)
    def wrapper(*args, **kwargs):
        """Записати результат входу, навіть якщо виник виняток."""
        username = kwargs.get("username", args[0] if args else "")
        safe_args = list(args)
        safe_kwargs = dict(kwargs)
        # Пароль не записуємо відкритим текстом навіть у args та kwargs.
        if len(safe_args) > 1:
            safe_args[1] = "<приховано>"
        if "password" in safe_kwargs:
            safe_kwargs["password"] = "<приховано>"

        result = False
        try:
            result = function(*args, **kwargs)
            return result
        finally:
            # finally виконується і при return, і при винятку.
            # Виняток продовжить рух до try/except у демонстрації.
            append_event(
                {
                    "event": "login",
                    "user": username,
                    "result": "success" if result else "failure",
                    "timestamp": datetime.now()
                    .astimezone()
                    .strftime("%Y-%m-%d %H:%M:%S"),
                    "args": safe_args,
                    "kwargs": safe_kwargs,
                }
            )

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Перевірити наявність користувача та збіг хешу пароля з базою."""
    if (
        username is None
        or not username.strip()
        or password is None
        or password == ""
    ):
        raise ValueError("Логін і пароль не можуть бути порожніми.")

    entered_hash = generate_hash(password, PERSONAL_SALT)
    # Читаємо актуальну базу з диска, а не покладаємося на старий список.
    read_users()
    for stored_username, stored_hash in users_db:
        if stored_username == username:
            # compare_digest порівнює хеші без раннього виходу при різниці.
            return hmac.compare_digest(entered_hash, stored_hash)
    return False


def show_login(username, password):
    """Показати спробу входу й обробити конкретні очікувані помилки."""
    try:
        result = login(username, password)
        print(f"Вхід {username!r}: {'успішний' if result else 'відмова'}")
    except ValidationError as error:
        print(f"Вхід {username!r}: помилка довжини — {error}")
    except ValueError as error:
        print(f"Вхід {username!r}: некоректні дані — {error}")
    except FileNotFoundError:
        print("Помилка: CSV-базу не знайдено. Спочатку створіть користувачів.")
    except PermissionError:
        print("Помилка: немає дозволу на читання бази або запис журналу.")
    except IOError as error:
        print(f"Помилка роботи з файлами: {error}")


def main():
    """Створити 10 користувачів і показати різні результати входу."""
    print("\nЗавдання 3. CSV-база та JSON-журнал")
    print(f"Алгоритм: {HASH_ALGORITHM}; сіль: {PERSONAL_SALT}")
    try:
        create_users(USERS_TO_REGISTER)
        read_users()
    except ValidationError as error:
        print(f"Помилка реєстрації: {error}")
        return
    except ValueError as error:
        print(f"Помилка даних бази: {error}")
        return
    except FileNotFoundError:
        print("Помилка: файл або папку бази не знайдено.")
        return
    except PermissionError:
        print("Помилка: немає дозволу на роботу з базою.")
        return
    except IOError as error:
        print(f"Помилка роботи з файлами: {error}")
        return

    print(f"{'Логін':<14} Хеш пароля (повний hex-рядок)")
    for username, hash_value in users_db:
        print(f"{username:<14} {hash_value}")

    print("\nДемонстрація входу:")
    show_login("student01", "Learning@2026!")  # Правильний пароль.
    show_login("student01", "WrongPassword@2026!")  # Неправильний пароль.
    show_login("unknown_user", "Learning@2026!")  # Такого логіна немає.
    show_login("", "Learning@2026!")  # ValueError: порожній логін.
    show_login("student01", "")  # ValueError: порожній пароль.
    show_login("student01", "short")  # ValidationError: короткий пароль.
    print(f"\nCSV-база: {CSV_PATH}")
    print(f"Журнал: {LOG_PATH}")


if __name__ == "__main__":
    main()
