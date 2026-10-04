"""Завдання 2: перевірка доступу до ресурсів за рівнями допуску."""

# Вхідні дані завдання 2 для варіанта 1 з методички.
USERS = {
    "admin001": {
        "role": "administrator",
        "clearance": 4,
        "department": "IT",
        "active": True,
    },
    "user123": {
        "role": "analyst",
        "clearance": 2,
        "department": "Security",
        "active": True,
    },
    "guest789": {
        "role": "guest",
        "clearance": 1,
        "department": "External",
        "active": True,
    },
    "manager456": {
        "role": "manager",
        "clearance": 3,
        "department": "Operations",
        "active": True,
    },
    "contractor99": {
        "role": "contractor",
        "clearance": 1,
        "department": "External",
        "active": False,
    },
}
RESOURCES = [
    ("database_backup", 4),
    ("user_logs", 2),
    ("public_docs", 1),
    ("financial_reports", 3),
    ("system_config", 4),
    ("training_materials", 1),
    ("security_policies", 3),
    ("audit_logs", 4),
    ("employee_data", 3),
    ("temp_files", 1),
]
SECURITY_LEVELS = ("Public", "Internal", "Confidential", "Secret")
BLOCKED_USERS = {"contractor99", "temp_user", "suspended_acc"}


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
