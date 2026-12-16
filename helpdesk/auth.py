"""User registration, password hashing, and admin confirmation key authentication."""

from __future__ import annotations

import hmac
import os
import re
import secrets
import sqlite3
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

from helpdesk.constants import (
    MAX_ADMIN_KEY_LENGTH,
    MAX_EMAIL_LENGTH,
    MAX_PASSWORD_LENGTH,
    MAX_USER_NAME_LENGTH,
    MIN_PASSWORD_LENGTH,
    ROLES,
)
from helpdesk.database import DatabaseManager, utc_now_iso
from helpdesk.models import User
from helpdesk.validators import ValidationError

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class AuthenticationError(ValueError):
    """Raised when login credentials or administrator confirmation key are invalid."""


def resolve_admin_key(
    explicit_key: str | None = None,
    key_file_path: str | Path | None = None,
) -> tuple[str, str]:
    """Resolve the administrator confirmation key without hardcoding secrets in code.

    Priority:
    1. Explicitly passed key (e.g., in tests).
    2. HELPDESK_ADMIN_KEY environment variable (recommended for deployment).
    3. Locally generated key persisted in a gitignored file (data/admin_key.txt).
    Returns (key, source_description).
    """
    if explicit_key is not None and explicit_key.strip():
        return explicit_key.strip(), "explicit"

    env_key = os.environ.get("HELPDESK_ADMIN_KEY", "").strip()
    if env_key:
        return env_key, "env"

    if key_file_path is not None:
        path = Path(key_file_path)
        if path.exists():
            stored = path.read_text(encoding="utf-8").strip()
            if stored:
                return stored, f"file:{path}"
        path.parent.mkdir(parents=True, exist_ok=True)
        generated = f"ADM-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
        path.write_text(generated + "\n", encoding="utf-8")
        return generated, f"generated:{path}"

    generated = f"ADM-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
    return generated, "ephemeral"


class AuthManager:
    """Manages student and administrator accounts with password hashes and admin key verification."""

    def __init__(self, db: DatabaseManager, admin_key: str) -> None:
        self.db: DatabaseManager = db
        self._admin_key: str = admin_key.strip()

    @staticmethod
    def _row_to_user(row: sqlite3.Row) -> User:
        """Convert a SQLite row from users to a User model."""
        return User(
            id=int(row["id"]),
            name=str(row["name"]),
            email=str(row["email"]),
            role=str(row["role"]),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _normalize_name(value: str | None) -> str:
        return " ".join((value or "").strip().split())

    @staticmethod
    def _normalize_email(value: str | None) -> str:
        return (value or "").strip().lower()

    def verify_admin_key(self, provided_key: str | None) -> bool:
        """Compare a user-supplied admin key in constant time."""
        cleaned = (provided_key or "").strip()
        if not cleaned or not self._admin_key:
            return False
        return hmac.compare_digest(cleaned, self._admin_key)

    def register_user(
        self,
        name: str | None,
        email: str | None,
        password: str | None,
        password_confirm: str | None,
        role: str | None,
        admin_key: str | None = None,
    ) -> User:
        """Register a student or administrator account with hashed password.

        Administrator registration strictly requires the valid confirmation key.
        """
        errors: list[str] = []
        clean_name = self._normalize_name(name)
        clean_email = self._normalize_email(email)
        clean_role = (role or "").strip()
        raw_password = password or ""
        raw_confirm = password_confirm or ""
        clean_admin_key = (admin_key or "").strip()

        if not clean_name:
            errors.append("Укажите имя пользователя.")
        elif len(clean_name) > MAX_USER_NAME_LENGTH:
            errors.append(
                f"Имя не должно превышать {MAX_USER_NAME_LENGTH} символов."
            )

        if not clean_email:
            errors.append("Укажите электронную почту (email).")
        elif len(clean_email) > MAX_EMAIL_LENGTH:
            errors.append(
                f"Email не должен превышать {MAX_EMAIL_LENGTH} символов."
            )
        elif not EMAIL_PATTERN.match(clean_email):
            errors.append(
                "Укажите корректный адрес электронной почты (например: student@college.example)."
            )

        if not raw_password:
            errors.append("Придумайте пароль для аккаунта.")
        elif len(raw_password) < MIN_PASSWORD_LENGTH:
            errors.append(
                f"Пароль должен содержать минимум {MIN_PASSWORD_LENGTH} символов."
            )
        elif len(raw_password) > MAX_PASSWORD_LENGTH:
            errors.append(
                f"Пароль не должен превышать {MAX_PASSWORD_LENGTH} символов."
            )

        if raw_password and raw_password != raw_confirm:
            errors.append("Пароль и подтверждение пароля не совпадают.")

        if clean_role not in ROLES:
            allowed = ", ".join(ROLES)
            errors.append(f"Выберите корректную роль: {allowed}.")
        elif clean_role == "admin":
            if not clean_admin_key:
                errors.append(
                    "Для регистрации администратора требуется спец-ключ подтверждения."
                )
            elif len(clean_admin_key) > MAX_ADMIN_KEY_LENGTH or not self.verify_admin_key(
                clean_admin_key
            ):
                errors.append(
                    "Неверный спец-ключ подтверждения администратора. Регистрация с правами администратора отклонена."
                )

        if errors:
            raise ValidationError(errors)

        password_hash = generate_password_hash(raw_password)
        now = utc_now_iso()

        with self.db.connection() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE unicode_lower(email) = ?",
                (clean_email,),
            ).fetchone()
            if existing is not None:
                raise ValidationError(
                    [
                        "Аккаунт с такой электронной почтой уже зарегистрирован. Используйте страницу входа."
                    ]
                )

            cursor = conn.execute(
                """
                INSERT INTO users (name, email, role, password_hash, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (clean_name, clean_email, clean_role, password_hash, now),
            )
            user_id = int(cursor.lastrowid)
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()

        assert row is not None
        return self._row_to_user(row)

    def authenticate(
        self,
        email: str | None,
        password: str | None,
        admin_key: str | None = None,
    ) -> User:
        """Authenticate a saved student or administrator account.

        Students authenticate with email + password.
        Administrators additionally require the special confirmation key.
        """
        errors: list[str] = []
        clean_email = self._normalize_email(email)
        raw_password = password or ""

        if not clean_email:
            errors.append("Укажите электронную почту (email).")
        elif len(clean_email) > MAX_EMAIL_LENGTH or not EMAIL_PATTERN.match(clean_email):
            errors.append("Укажите корректный адрес электронной почты.")

        if not raw_password:
            errors.append("Введите пароль.")
        elif len(raw_password) > MAX_PASSWORD_LENGTH:
            errors.append("Некорректная длина пароля.")

        if errors:
            raise ValidationError(errors)

        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE unicode_lower(email) = ?",
                (clean_email,),
            ).fetchone()

        if row is None:
            raise AuthenticationError(
                "Неверная почта или пароль. Если у вас еще нет аккаунта, пройдите регистрацию."
            )

        stored_hash = str(row["password_hash"] or "")
        if not stored_hash or not check_password_hash(stored_hash, raw_password):
            raise AuthenticationError("Неверная почта или пароль.")

        user = self._row_to_user(row)
        if user.is_admin:
            if not (admin_key or "").strip():
                raise AuthenticationError(
                    "Для входа в аккаунт администратора введите спец-ключ подтверждения."
                )
            if not self.verify_admin_key(admin_key):
                raise AuthenticationError(
                    "Неверный спец-ключ подтверждения администратора."
                )

        return user

    def get_user_by_id(self, user_id: int | None) -> User | None:
        """Fetch a user by ID, returning None if not found."""
        if user_id is None:
            return None

        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()

        return self._row_to_user(row) if row is not None else None

    def list_users(self) -> list[User]:
        """List all registered accounts with administrators shown first."""
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM users
                ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, id DESC
                """
            ).fetchall()
        return [self._row_to_user(row) for row in rows]
