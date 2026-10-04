"""Завдання 2: перевірка доступу до ресурсів за рівнями допуску."""

from labs.lab01.variant import BLOCKED_USERS, RESOURCES, SECURITY_LEVELS, USERS


def check_access(username, resource_level, users, blocked_users):
    """Повернути пару: чи дозволено доступ і причина рішення."""
    # Порядок важливий: спершу існування, потім блокування й активність.
    if username not in users:
        return False, "User not found"
    if username in blocked_users:
        return False, "User is blocked"

    user = users[username]  # За логіном одразу дістаємо словник користувача.
    if not user["active"]:
        return False, "Account inactive"
    if user["clearance"] >= resource_level:
        return True, ""
    return False, "Insufficient clearance"


def print_access(username, resource, level, users, blocked_users):
    """Вивести одне рішення у форматі, заданому в методичці."""
    allowed, reason = check_access(username, level, users, blocked_users)
    decision = "ALLOW" if allowed else f"DENY ({reason})"
    print(f"user={username} resource={resource} -> {decision}")


def main():
    """Показати ресурси, всі пари доступу й додаткові випадки відмови."""
    print("\nЗавдання 2. Ресурси системи")
    for resource, level in RESOURCES:
        # Рівні у даних: 1–4; індекси кортежу: 0–3, тому віднімаємо 1.
        print(f"{resource:<24} {SECURITY_LEVELS[level - 1]}")

    print("\nПеревірка кожного користувача для кожного ресурсу:")
    for username in USERS:
        for resource, level in RESOURCES:
            print_access(username, resource, level, USERS, BLOCKED_USERS)

    print("\nДодаткові приклади для двох інших причин відмови:")
    print_access("unknown_user", "public_docs", 1, USERS, BLOCKED_USERS)
    # У варіанті неактивний contractor99 також заблокований. Для окремої
    # демонстрації active=False прибираємо його з КОПІЇ множини блокування.
    print_access(
        "contractor99",
        "public_docs",
        1,
        USERS,
        BLOCKED_USERS - {"contractor99"},
    )


if __name__ == "__main__":
    main()
