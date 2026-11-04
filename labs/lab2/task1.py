import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import pbkdf2_hmac as hashing
from hmac import compare_digest
from os import urandom as r_salt

# рекомендовані мінімальні значення згідно OWASP
PBKDF2_ITERATIONS = 600000
PASSWORD_SALT_BYTES = 16


class User:
    EMAIL_PATTERN = r"^[a-zA-Z][a-zA-Z0-9._%+-]{2,63}@[a-zA-Z0-9.-]{1,}\.[a-zA-Z]{2,}$"

    def __init__(self, username: str, email: str, role: str, active: bool):
        self.username = username
        self.email = email
        self.role = role
        self.active = active
        self.__password_salt = None
        self.__password_hash = None

    @property
    def email(self):
        return self._email

    @email.setter
    def email(self, new_email: str):
        if not isinstance(new_email, str):
            raise TypeError("email must be str.")

        if not re.match(self.EMAIL_PATTERN, new_email):
            raise ValueError("email does not correspond to set pattern.")
        self._email = new_email

    def set_password(self, password: str):
        if not password:
            raise ValueError("password must not be empty")

        salt = r_salt(PASSWORD_SALT_BYTES)
        password_hash = hashing(
            "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
        )
        self.__password_salt = salt
        self.__password_hash = password_hash

    def check_password(self, password: str) -> bool:
        if not isinstance(password, str):
            return False
        if not self.__password_hash or not self.__password_salt:
            return False

        candidate_hash = hashing(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PBKDF2_ITERATIONS,
        )
        return compare_digest(self.__password_hash, candidate_hash)

    def deactivate(self):
        self.active = False

    def __str__(self):
        return f"User {self.username} ({self.role}) - {'active' if self.active else 'not active'}"


class Admin(User):
    def __init__(
        self,
        username: str,
        email: str,
        role: str,
        active: bool,
        permissions: list | tuple | set | None = None,
    ):
        super().__init__(username, email, role, active)
        self.permissions = set() if not permissions else set(permissions)

    def grant_permission(self, permission: str):
        self.permissions.add(permission)

    def revoke_permission(self, permission: str):
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self):
        return super().__str__() + f";\n\t(Admin with permissions: {self.permissions})"


class Session:
    def __init__(
        self,
        ip: str,
        login_time: datetime | None = None,
        last_activity: datetime | None = None,
    ):
        self.ip = ip
        self.login_time = login_time if login_time else datetime.now(UTC)
        self.last_activity = last_activity if last_activity else self.login_time

    def touch(self):
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be positive")
        return datetime.now(UTC) - self.last_activity < timedelta(seconds=timeout_sec)


@dataclass(frozen=True)
class Record:
    timestamp: datetime
    username: str
    action: str

    def __str__(self):
        return f"at {self.timestamp} - user {self.username}: {self.action}\n"


class AuditLog:
    def __init__(self):
        self.logs = []

    def add_log(self, username, action):
        self.logs.append(
            Record(timestamp=datetime.now(UTC), username=username, action=action)
        )

    def show_all(self):
        all = ""
        for log in self.logs:
            all += str(log)
        print(all, end="\n\n")


class UserAccount:
    SESSION_TIMEOUT_SEC = 900

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        auditlog: AuditLog | None = None,
    ):
        self.user = user
        self.session = session
        self.auditlog = auditlog if auditlog else AuditLog()

    def login(self, username: str, password: str, ip: str):
        if username != self.user.username or not self.user.active:
            self.auditlog.add_log(username, "login_failure")
            return False
        if not self.user.check_password(password):
            self.auditlog.add_log(username, "login_failure")
            return False

        self.session = Session(ip, datetime.now(UTC), datetime.now(UTC))
        self.session.touch()
        self.auditlog.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        if self.session is None or not self.session.is_active(self.SESSION_TIMEOUT_SEC):
            self.session = None
            return False
        return self.user.active

    def logout(self):
        self.session = None
        self.auditlog.add_log(self.user.username, "logout")

    def __getitem__(self, key: str):
        allowed = ("user", "session", "auditlog")
        if key not in allowed:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value) -> None:
        allowed = ("user", "session", "auditlog")
        if key not in allowed:
            raise KeyError(key)
        setattr(self, key, value)
