"""Інтерактивне меню лабораторної роботи №1."""

from labs.lab01 import task1, task2, task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

# Зберігаємо самі функції, без дужок: виклик відбудеться після вибору.
TASKS = {
    "1": ("Аналізатор надійності паролів", task1.main),
    "2": ("Система контролю доступу", task2.main),
    "3": ("Хешування, CSV-база та журнал входів", task3.main),
}


def show_menu():
    """Показати дані студента й доступні команди."""
    print("\n" + "═" * 60)
    print("ЛАБОРАТОРНА РОБОТА №1 · PYTHON".center(60))
    print("═" * 60)
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група: {GROUP_NAME}; варіант: {VARIANT_NUMBER}")
    print("─" * 60)
    print("Оберіть завдання для запуску:\n")
    for number, (title, _) in TASKS.items():
        print(f"  {number}  ·  {title}")
    print("\n  4  ·  Запустити всі завдання")
    print("  0  ·  Вийти")
    print("─" * 60)


def run_task(title, function):
    """Позначити початок і завершення вибраного завдання."""
    print(f"\n▶ {title}")
    function()
    print("\n✓ Завдання завершено.")


def main():
    """Повторювати меню, доки користувач не обере вихід."""
    try:
        # Цикл дозволяє запускати різні завдання без перезапуску програми.
        while True:
            show_menu()
            choice = input("Ваш вибір [0–4]: ").strip()
            if choice == "0":
                print("\nРоботу завершено. До зустрічі!")
                return

            if choice in TASKS:
                title, function = TASKS[choice]
                run_task(title, function)
            elif choice == "4":
                for title, function in TASKS.values():
                    run_task(title, function)
            else:
                print("\nНевідомий вибір. Введіть 1, 2, 3, 4 або 0.")
                continue  # Повертаємося до меню, не запускаючи завдань.

            # Результат залишається на екрані, доки користувач його читає.
            input("\nНатисніть Enter, щоб повернутися до меню… ")
    except (KeyboardInterrupt, EOFError):
        # Ctrl+C або завершення введення закривають меню без traceback.
        print("\n\nРоботу завершено. До зустрічі!")


# Цей блок спрацьовує при запуску, але не при імпорті модуля.
if __name__ == "__main__":
    main()
