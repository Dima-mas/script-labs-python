"""Демонстрація класів моделі користувача й облікового запису."""

import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../../")))
from labs.lab2.task1 import Admin, AuditLog, User, UserAccount
from labs.lab2.task2 import *


def demo():
    user = User("olena", "olena_01@example.com", "user", True)
    user.set_password("SafeDemoPassword123!")

    admin = Admin(
        "admin",
        "admin_01@example.com",
        "admin",
        True,
        permissions={"users:read"},
    )
    admin.set_password("AnotherSafePassword123!")
    admin.grant_permission("users:write")
    print(admin)
    print("Has users:write:", admin.has_permission("users:write"))
    admin.revoke_permission("users:read")
    print("After revoke:", admin)

    audit = AuditLog()
    account = UserAccount(user, auditlog=audit)

    print(
        "\\nSuccessful login:",
        account.login("olena", "SafeDemoPassword123!", "127.0.0.1"),
    )
    print("Authenticated:", account.is_authenticated())

    print("Failed login:", account.login("olena", "wrong-password", "127.0.0.1"))
    print("Still authenticated:", account.is_authenticated())

    print("\\nEmail before:", user.email)
    try:
        user.email = "invalid-email"
    except ValueError as e:
        print("Email validation:", e)
    user.email = "olena_new@example.com"
    print("Email after:", user.email)

    # Штучно встановлюємо давню активність, щоб продемонструвати таймаут.
    account.session.last_activity = datetime.now(timezone.utc) - timedelta(seconds=901)
    print("\\nAuthenticated after timeout:", account.is_authenticated())

    print("Login again:", account.login("olena", "SafeDemoPassword123!", "127.0.0.1"))
    account.logout()
    print("Authenticated after logout:", account.is_authenticated())

    print("\\nAudit log:")
    account.auditlog.show_all()


def analysis():
    args = build_parser().parse_args()
    configure_logging(args.log_level)
    try:
        return audit_rules(args.rules_file, args.output, args.check_conflicts)
    except (OSError, ValueError, ) as e:
        logger.error("%s", e)
        return 2
    except json.JSONDecodeError as e:
        logger.error("%s", e)
        return 2
        


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "demo":
        demo()
    elif len(sys.argv) == 2 and sys.argv[1] == "analysis":
        analysis()
    else:
        print("Usage: python -m labs.lab02.main demo")
