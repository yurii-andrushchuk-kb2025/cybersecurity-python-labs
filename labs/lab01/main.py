"""Спільний запуск трьох завдань лабораторної роботи №1."""

from labs.lab01 import task1, task2, task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main():
    """Вивести дані студента та послідовно виконати всі завдання."""
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}; варіант: {VARIANT_NUMBER}")
    # Кожен модуль відповідає за своє завдання й має власну main().
    task1.main()
    task2.main()
    task3.main()


# Цей блок спрацьовує при запуску, але не при імпорті модуля.
if __name__ == "__main__":
    main()
