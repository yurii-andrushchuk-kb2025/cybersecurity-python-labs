"""Завдання 1: аналіз паролів і виявлення повторного використання."""

import random
import string
from collections import Counter

from shared.student import STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані завдання 1 для варіанта 1 з методички.
PASSWORDS = [
    "password123",
    "Qwerty!2023",
    "admin",
    "MyP@ssw0rd",
    "123456",
    "SecurePass!",
    "test",
    "P@ssw0rd123",
    "welcome",
    "StrongP@ss1",
]
CRITERIA = {
    "min_length": 8,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
FORBIDDEN_PASSWORDS = {
    "password",
    "123456",
    "admin",
    "test",
    "welcome",
    "qwerty",
}


def add_duplicates(passwords):
    """Повернути копію списку з трьома випадково вибраними дублікатами."""
    # Копія зберігає вихідні дані: повторний запуск не змінить PASSWORDS.
    result = list(passwords)
    if len(passwords) < 3:
        raise ValueError("Для вибору трьох індексів потрібно хоча б 3 паролі.")

    # sample вибирає три РІЗНІ індекси початкового списку.
    indices = random.sample(range(len(passwords)), 3)
    result.extend(passwords[index] for index in indices)
    return result


def evaluate_password(password, occurrences, criteria, forbidden_passwords):
    """Визначити категорію пароля за правилами лабораторної роботи."""
    min_length = criteria["min_length"]
    if password in forbidden_passwords or len(password) < min_length:
        return "Заборонений"

    # any повертає True, щойно знаходить хоча б один потрібний символ.
    checks = {
        "require_digits": any(char.isdigit() for char in password),
        "require_upper": any(char.isupper() for char in password),
        "require_special": any(
            char in string.punctuation for char in password
        ),
    }
    # Перевіряємо тільки групи, увімкнені у словнику criteria.
    required = [passed for key, passed in checks.items() if criteria.get(key)]
    passed_count = sum(required)  # True рахується як 1, False як 0.

    if all(required):
        if len(password) >= min_length + 4 and occurrences == 1:
            return "Дуже сильний"
        # Умова не визначає довгі складні дублікати. Вважаємо їх сильними,
        # але не дуже сильними, бо вони не є унікальними.
        return "Сильний"

    # У PDF «слабкий» та «середній» перетинаються. Прийняте трактування:
    # 0–1 виконана група -> слабкий; 2 з 3 -> середній.
    # Малі літери не додаємо як вимогу: такого ключа немає у criteria.
    if passed_count <= 1:
        return "Слабкий"
    return "Середній"


def analyze_passwords(passwords, criteria, forbidden_passwords):
    """Порахувати повтори й оцінити кожний запис, включно з дублікатами."""
    # Counter один раз підраховує кількість кожного пароля у всьому списку.
    counts = Counter(passwords)
    return [
        (
            password,
            counts[password],
            evaluate_password(
                password, counts[password], criteria, forbidden_passwords
            ),
        )
        for password in passwords
    ]


def main():
    """Показати аналіз вихідних паролів варіанта 1."""
    print(f"\nЗавдання 1. {STUDENT_NAME}, варіант {VARIANT_NUMBER}")
    passwords = add_duplicates(PASSWORDS)
    print(
        f"Було {len(PASSWORDS)} паролів, після дублювання: {len(passwords)}."
    )
    print(f"{'Пароль':<24} {'Довжина':>7} {'Повторів':>8}  Категорія")
    print("-" * 70)
    for password, count, category in analyze_passwords(
        passwords, CRITERIA, FORBIDDEN_PASSWORDS
    ):
        print(f"{password:<24} {len(password):>7} {count:>8}  {category}")


if __name__ == "__main__":
    main()
