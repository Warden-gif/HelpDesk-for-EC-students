"""Domain constants, allowed values, labels, and validation limits."""

from __future__ import annotations

CATEGORIES: tuple[str, ...] = ("IT", "schedule", "documents", "other")
STATUSES: tuple[str, ...] = ("new", "in_progress", "solved")
ROLES: tuple[str, ...] = ("student", "admin")

DEFAULT_STATUS: str = "new"
DEFAULT_ROLE: str = "student"

CATEGORY_LABELS: dict[str, str] = {
    "IT": "IT и техника",
    "schedule": "Расписание",
    "documents": "Документы и справки",
    "other": "Другое",
}

STATUS_LABELS: dict[str, str] = {
    "new": "Новая",
    "in_progress": "В работе",
    "solved": "Решена",
}

ROLE_LABELS: dict[str, str] = {
    "student": "Студент",
    "admin": "Администратор",
}

# Field length limits to prevent abuse and overly large payloads
MAX_USER_NAME_LENGTH: int = 80
MAX_EMAIL_LENGTH: int = 120
MIN_PASSWORD_LENGTH: int = 6
MAX_PASSWORD_LENGTH: int = 128
MAX_ADMIN_KEY_LENGTH: int = 128
MAX_STUDENT_NAME_LENGTH: int = 80
MAX_STAFF_NAME_LENGTH: int = 80
MAX_TITLE_LENGTH: int = 120
MAX_DESCRIPTION_LENGTH: int = 2000
MAX_REPLY_LENGTH: int = 1500
MAX_SEARCH_LENGTH: int = 100
