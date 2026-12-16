"""SQLite database management and schema initialization."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted for storage and display."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


class DatabaseManager:
    """Handles SQLite disk persistence, schema creation, and demo seeding."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path: Path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        """Open a SQLite connection with foreign keys and Unicode-safe lower()."""
        if str(self.db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        # Enforce relational integrity between tickets and ticket_replies
        conn.execute("PRAGMA foreign_keys = ON;")
        # SQLite's built-in LOWER() is ASCII-only; add Unicode-aware lowercase for Cyrillic search
        conn.create_function(
            "unicode_lower",
            1,
            lambda value: value.lower() if isinstance(value, str) else "",
        )
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        """Yield a managed database connection with automatic commit/rollback."""
        conn = self._connect()
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create required related tables and indexes if they do not exist."""
        schema_sql = """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL CHECK (role IN ('student', 'admin')),
            password_hash TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_name TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            category TEXT NOT NULL CHECK (category IN ('IT', 'schedule', 'documents', 'other')),
            status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'in_progress', 'solved')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ticket_replies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            staff_name TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (ticket_id) REFERENCES tickets (id) ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_users_email ON users (email);
        CREATE INDEX IF NOT EXISTS idx_tickets_category ON tickets (category);
        CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets (status);
        CREATE INDEX IF NOT EXISTS idx_replies_ticket_id ON ticket_replies (ticket_id);
        """
        with self.connection() as conn:
            conn.executescript(schema_sql)
            self._ensure_optional_user_columns(conn)

    @staticmethod
    def _ensure_optional_user_columns(conn: sqlite3.Connection) -> None:
        """Safely migrate existing SQLite databases without losing stored records."""
        user_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "password_hash" not in user_cols:
            conn.execute(
                "ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''"
            )

        ticket_cols = {
            row["name"] for row in conn.execute("PRAGMA table_info(tickets)").fetchall()
        }
        if "user_id" not in ticket_cols:
            conn.execute(
                "ALTER TABLE tickets ADD COLUMN user_id INTEGER REFERENCES users (id) ON DELETE SET NULL"
            )

        reply_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(ticket_replies)").fetchall()
        }
        if "user_id" not in reply_cols:
            conn.execute(
                "ALTER TABLE ticket_replies ADD COLUMN user_id INTEGER REFERENCES users (id) ON DELETE SET NULL"
            )

    def seed_demo_data(self, force: bool = False) -> int:
        """Populate the database with fictional demo tickets and replies.

        Contains zero real personal data, passwords, or API keys.
        Returns the number of inserted demo tickets.
        """
        with self.connection() as conn:
            existing_count = conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
            if existing_count > 0 and not force:
                return 0

            demo_tickets: list[dict[str, object]] = [
                {
                    "student_name": "Алексей М. (ST-101)",
                    "title": "Не работает Wi-Fi в аудитории 305",
                    "description": "Ноутбук видит сеть College-WiFi, но после подключения нет доступа к учебному порталу.",
                    "category": "IT",
                    "status": "in_progress",
                    "created_at": "2026-12-14 09:15 UTC",
                    "updated_at": "2026-12-14 10:05 UTC",
                    "replies": [
                        (
                            "ИТ-специалист Д. Орлов",
                            "Заявка принята. Проверяем точку доступа на 3-м этаже, ориентировочное время восстановления — 1 час.",
                            "2026-12-14 10:05 UTC",
                        )
                    ],
                },
                {
                    "student_name": "Мария К. (ST-204)",
                    "title": "Конфликт пар в расписании группы ИС-21",
                    "description": "В среду на третьей паре одновременно указаны «Базы данных» (ауд. 210) и «Английский язык» (ауд. 114).",
                    "category": "schedule",
                    "status": "solved",
                    "created_at": "2026-12-13 11:20 UTC",
                    "updated_at": "2026-12-13 14:40 UTC",
                    "replies": [
                        (
                            "Методист Е. Волкова",
                            "Спасибо за сообщение! «Английский язык» перенесен на четверг, 2-я пара. Обновленное расписание уже на сайте.",
                            "2026-12-13 14:40 UTC",
                        )
                    ],
                },
                {
                    "student_name": "Тимур С. (ST-312)",
                    "title": "Нужна справка об обучении для проездного",
                    "description": "Прошу подготовить стандартную справку с печатью для оформления студенческого проездного билета.",
                    "category": "documents",
                    "status": "new",
                    "created_at": "2026-12-15 08:30 UTC",
                    "updated_at": "2026-12-15 08:30 UTC",
                    "replies": [],
                },
                {
                    "student_name": "Анна Л. (ST-118)",
                    "title": "Как записаться в кружок робототехники?",
                    "description": "Подскажите, в какой аудитории проходят встречи и нужно ли подавать отдельное заявление.",
                    "category": "other",
                    "status": "solved",
                    "created_at": "2026-12-12 13:10 UTC",
                    "updated_at": "2026-12-12 15:00 UTC",
                    "replies": [
                        (
                            "Куратор студсовета И. Соколова",
                            "Встречи проходят по вторникам в 16:00 в лаборатории 108. Отдельное заявление не требуется, достаточно подойти на занятие.",
                            "2026-12-12 15:00 UTC",
                        )
                    ],
                },
                {
                    "student_name": "Данил В. (ST-229)",
                    "title": "Сброс пароля от учебного портала",
                    "description": "После смены браузера не удается войти в личный кабинет студента, форма восстановления не присылает письмо.",
                    "category": "IT",
                    "status": "new",
                    "created_at": "2026-12-16 07:45 UTC",
                    "updated_at": "2026-12-16 07:45 UTC",
                    "replies": [],
                },
            ]

            inserted = 0
            for item in demo_tickets:
                cursor = conn.execute(
                    """
                    INSERT INTO tickets (
                        student_name, title, description, category, status, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item["student_name"],
                        item["title"],
                        item["description"],
                        item["category"],
                        item["status"],
                        item["created_at"],
                        item["updated_at"],
                    ),
                )
                ticket_id = cursor.lastrowid
                replies = item["replies"]
                assert isinstance(replies, list)
                for staff_name, message, reply_time in replies:
                    conn.execute(
                        """
                        INSERT INTO ticket_replies (ticket_id, staff_name, message, created_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (ticket_id, staff_name, message, reply_time),
                    )
                inserted += 1

            return inserted
