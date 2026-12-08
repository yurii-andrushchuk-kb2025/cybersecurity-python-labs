"""Завдання 1: користувачі, сесії та аудит. При імпорті дій немає."""

import hashlib
import hmac
import ipaddress
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional

PASSWORD_ITERATIONS = 200_000
PASSWORD_SALT_BYTES = 16
SESSION_TIMEOUT_SEC = 900

# Це саме навчальний формат із завдання, а не всі можливі адреси email.
DOMAIN_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
EMAIL_PATTERN = re.compile(
    rf"[A-Za-z][A-Za-z0-9_]{{2,63}}@{DOMAIN_LABEL}(?:\.{DOMAIN_LABEL})+"
)


def require_text(value: str, name: str) -> None:
    """Відхилити не рядок або порожній текст до зміни стану об'єкта."""
    if not isinstance(value, str):
        raise TypeError(f"{name}: очікується рядок")
    if not value.strip():
        raise ValueError(f"{name}: значення не може бути порожнім")


class User:
    """Користувач з перевіркою пошти та хешем замість відкритого пароля."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
    ) -> None:
        """Створити користувача; пароль задається окремо через set_password."""
        require_text(username, "Ім'я користувача")
        require_text(role, "Роль")
        if not isinstance(active, bool):
            raise TypeError("active: очікується bool")
        self.username = username
        self.email = email  # Setter перевіряє також початкове значення.
        self.role = role
        self.active = active
        self.__password_hash = b""
        self.__password_salt = b""

    @property
    def email(self) -> str:
        """Повернути перевірену адресу."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Змінити адресу лише після повної успішної перевірки."""
        if not isinstance(value, str):
            raise TypeError("Email: очікується рядок")
        if EMAIL_PATTERN.fullmatch(value) is None:
            raise ValueError("Email не відповідає навчальному формату")
        self._email = value

    def set_password(self, password: str) -> None:
        """Обчислити PBKDF2 з новою сіллю; відкритий пароль не зберігати."""
        require_text(password, "Пароль")
        salt = os.urandom(PASSWORD_SALT_BYTES)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
        )
        # Спершу обчислення, потім присвоєння: помилка не псує старий пароль.
        self.__password_salt = salt
        self.__password_hash = password_hash

    def check_password(self, password: str) -> bool:
        """Повторити обчислення з наявною сіллю та порівняти результати."""
        if not isinstance(password, str):
            raise TypeError("Пароль: очікується рядок")
        if not self.__password_hash:
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PASSWORD_ITERATIONS,
        )
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        """Заборонити користувачеві автентифікацію."""
        self.active = False

    def __str__(self) -> str:
        """Показати публічні дані без пароля, його хешу та солі."""
        return (
            f"User({self.username}, {self.email}, "
            f"role={self.role}, active={self.active})"
        )


class Admin(User):
    """Адміністратор є користувачем і додатково має дозволи."""

    def __init__(self, username: str, email: str) -> None:
        """Використати перевірки User та окрему множину для кожного Admin."""
        super().__init__(username, email, role="admin")
        self.permissions: set[str] = set()

    def grant_permission(self, permission: str) -> None:
        """Додати непорожній дозвіл без дублікатів."""
        require_text(permission, "Дозвіл")
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        """Видалити дозвіл; відсутній дозвіл не є помилкою."""
        require_text(permission, "Дозвіл")
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        """Перевірити наявність дозволу."""
        require_text(permission, "Дозвіл")
        return permission in self.permissions

    def __str__(self) -> str:
        """Доповнити опис користувача відсортованими дозволами."""
        return f"{super().__str__()}; permissions={sorted(self.permissions)}"


@dataclass
class Session:
    """Час входу не змінюється від активності; last_activity змінюється."""

    ip: str
    login_time: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    last_activity: datetime = field(init=False)

    def __post_init__(self) -> None:
        """Перевірити IP і часовий пояс перед створенням чинної сесії."""
        require_text(self.ip, "IP")
        ipaddress.ip_address(self.ip)
        if not isinstance(self.login_time, datetime):
            raise TypeError("login_time: очікується datetime")
        if self.login_time.utcoffset() is None:
            raise ValueError("login_time має містити часовий пояс")
        self.login_time = self.login_time.astimezone(timezone.utc)
        self.last_activity = self.login_time

    def touch(self) -> None:
        """Оновити час останньої активності в UTC."""
        self.last_activity = datetime.now(timezone.utc)

    def is_active(self, timeout_sec: int) -> bool:
        """Рівно на межі таймауту сесія вже неактивна."""
        if type(timeout_sec) is not int:
            raise TypeError("Таймаут має бути цілим числом секунд")
        if timeout_sec <= 0:
            raise ValueError("Таймаут має бути додатним")
        elapsed = datetime.now(timezone.utc) - self.last_activity
        # Час із майбутнього після збою годинника теж не дає авторизації.
        return timedelta(0) <= elapsed < timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class AuditRecord:
    """Один незмінний запис; dataclass створює init, repr та eq."""

    username: str
    action: str
    timestamp: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class AuditLog:
    """Предметні події зберігаються в пам'яті, а не у файлі."""

    def __init__(self) -> None:
        """Створити окремий список для кожного журналу."""
        self.records: list[AuditRecord] = []

    def add_log(self, username: str, action: str) -> None:
        """Додати подію без аргументів входу та пароля."""
        require_text(username, "Ім'я користувача")
        if action not in {"login_success", "login_failure", "logout"}:
            raise ValueError("Невідома дія аудиту")
        self.records.append(AuditRecord(username, action))

    def show_all(self) -> None:
        """Вивести всі події з однозначним часом UTC."""
        for record in self.records:
            print(
                f"{record.timestamp.isoformat()} "
                f"{record.username!r}: {record.action}"
            )


class UserAccount:
    """Обліковий запис містить користувача, необов'язкову сесію й аудит."""

    def __init__(self, user: User, audit: Optional[AuditLog] = None) -> None:
        """Перевірити типи складових до їх збереження."""
        if not isinstance(user, User):
            raise TypeError("user: очікується User")
        if audit is not None and not isinstance(audit, AuditLog):
            raise TypeError("audit: очікується AuditLog")
        self.user = user
        self.audit = audit if audit is not None else AuditLog()
        self.session: Optional[Session] = None

    def login(self, username: str, password: str, ip: str) -> bool:
        """Створити сесію після перевірки імені, активності й пароля."""
        require_text(username, "Ім'я користувача")
        if not isinstance(password, str):
            raise TypeError("Пароль: очікується рядок")
        require_text(ip, "IP")
        ipaddress.ip_address(ip)
        success = (
            username == self.user.username
            and self.user.active
            and self.user.check_password(password)
        )
        if success:
            self.session = Session(ip)
            self.session.touch()
        # Невдача не створює й не подовжує наявну сесію.
        action = "login_success" if success else "login_failure"
        self.audit.add_log(username, action)
        return success

    def is_authenticated(self) -> bool:
        """Перевірити сесію без touch; деактивація одразу забороняє доступ."""
        return (
            self.user.active
            and self.session is not None
            and self.session.is_active(SESSION_TIMEOUT_SEC)
        )

    def logout(self) -> None:
        """Прибрати сесію та записати подію виходу."""
        self.session = None
        self.audit.add_log(self.user.username, "logout")

    def __getitem__(self, key: str):
        """Відкрити лише явно дозволені складові облікового запису."""
        if key == "user":
            return self.user
        if key == "session":
            return self.session
        if key == "audit":
            return self.audit
        raise KeyError(key)

    def __setitem__(self, key: str, value) -> None:
        """Перевірити ключ і тип; заміна користувача скидає стару сесію."""
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("user: очікується User")
            self.user = value
            self.session = None
        elif key == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError("session: очікується Session або None")
            self.session = value
        elif key == "audit":
            if not isinstance(value, AuditLog):
                raise TypeError("audit: очікується AuditLog")
            self.audit = value
        else:
            raise KeyError(key)


def run_demo() -> None:
    """Показати успіхи й відмови без очікування таймауту 15 хвилин."""
    user = User("student", "student@example.com")
    user.set_password("Demo-password-2026!")
    account = UserAccount(user)
    print("1. Користувач:", user)
    print("2. Невдалий вхід:", account.login("student", "wrong", "192.0.2.10"))
    print("   Сесія після невдачі:", account.session)
    print(
        "3. Успішний вхід:",
        account.login("student", "Demo-password-2026!", "192.0.2.10"),
    )
    print("   Автентифікований:", account.is_authenticated())
    user.email = "student_new@example.com"
    print("4. Нова пошта:", user.email)
    try:
        user.email = "bad-email"
    except ValueError as error:
        print("   Очікувана відмова:", error)
    print("   Після помилки пошта збережена:", user.email)
    admin = Admin("admin", "admin@example.com")
    admin.grant_permission("read_logs")
    print("5. Право додано:", admin.has_permission("read_logs"))
    print("  ", admin)
    admin.revoke_permission("read_logs")
    print("   Право відкликано:", admin.has_permission("read_logs"))
    # Тільки демонстрація: штучно робимо останню активність давнішою.
    account.session.last_activity -= timedelta(seconds=SESSION_TIMEOUT_SEC)
    print("6. Після таймауту:", account.is_authenticated())
    account.login("student", "Demo-password-2026!", "192.0.2.10")
    account.logout()
    print("7. Після logout:", account.is_authenticated())
    try:
        account["password_hash"]
    except KeyError:
        print("8. Доступ через ключ password_hash відхилено (KeyError)")
    try:
        account["session"] = "не сесія"
    except TypeError as error:
        print("   Неправильний тип відхилено:", error)
    print("9. Аудит (паролів немає):")
    account.audit.show_all()
