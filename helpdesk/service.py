"""Business logic service for managing College Helpdesk tickets and statistics."""

from __future__ import annotations

import sqlite3

from helpdesk.constants import CATEGORIES, DEFAULT_STATUS, STATUSES
from helpdesk.database import DatabaseManager, utc_now_iso
from helpdesk.models import HelpdeskStats, Ticket, TicketReply
from helpdesk.validators import TicketNotFoundError, TicketValidator


class TicketManager:
    """Coordinates ticket lifecycle, staff replies, filtering, and analytics."""

    def __init__(
        self,
        db: DatabaseManager,
        validator: TicketValidator | None = None,
    ) -> None:
        self.db: DatabaseManager = db
        self.validator: TicketValidator = validator or TicketValidator()

    @staticmethod
    def _row_to_reply(row: sqlite3.Row) -> TicketReply:
        """Convert a SQLite row from ticket_replies to a TicketReply model."""
        return TicketReply(
            id=int(row["id"]),
            ticket_id=int(row["ticket_id"]),
            staff_name=str(row["staff_name"]),
            message=str(row["message"]),
            created_at=str(row["created_at"]),
        )

    @staticmethod
    def _row_to_ticket(
        row: sqlite3.Row,
        replies: list[TicketReply] | None = None,
    ) -> Ticket:
        """Convert a SQLite row from tickets to a Ticket model."""
        return Ticket(
            id=int(row["id"]),
            student_name=str(row["student_name"]),
            title=str(row["title"]),
            description=str(row["description"]),
            category=str(row["category"]),
            status=str(row["status"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
            replies=replies if replies is not None else [],
        )

    def create_ticket(
        self,
        student_name: str | None,
        title: str | None,
        description: str | None,
        category: str | None,
        user_id: int | None = None,
    ) -> Ticket:
        """Validate inputs and persist a new ticket with default status 'new'."""
        validated = self.validator.validate_ticket_creation(
            student_name=student_name,
            title=title,
            description=description,
            category=category,
        )
        now = utc_now_iso()

        with self.db.connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO tickets (
                    student_name, title, description, category, status, created_at, updated_at, user_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    validated.student_name,
                    validated.title,
                    validated.description,
                    validated.category,
                    DEFAULT_STATUS,
                    now,
                    now,
                    user_id,
                ),
            )
            new_id = int(cursor.lastrowid)

        return self.get_ticket(new_id)

    def get_ticket(self, raw_ticket_id: int | str) -> Ticket:
        """Fetch a single ticket along with its chronological staff reply history."""
        ticket_id = self.validator.validate_ticket_id(raw_ticket_id)

        with self.db.connection() as conn:
            ticket_row = conn.execute(
                "SELECT * FROM tickets WHERE id = ?",
                (ticket_id,),
            ).fetchone()
            if ticket_row is None:
                raise TicketNotFoundError(ticket_id)

            reply_rows = conn.execute(
                """
                SELECT * FROM ticket_replies
                WHERE ticket_id = ?
                ORDER BY id ASC
                """,
                (ticket_id,),
            ).fetchall()

        replies = [self._row_to_reply(row) for row in reply_rows]
        return self._row_to_ticket(ticket_row, replies=replies)

    def list_tickets(
        self,
        query: str | None = None,
        category: str | None = None,
        status: str | None = None,
        only_unanswered: bool = False,
        user_id: int | None = None,
    ) -> list[Ticket]:
        """Return tickets matching keyword search, category, status, owner, and reply filters."""
        filters = self.validator.validate_filters(
            query=query,
            category=category,
            status=status,
        )

        conditions: list[str] = []
        params: list[object] = []

        if user_id is not None:
            conditions.append("user_id = ?")
            params.append(user_id)

        if filters.category:
            conditions.append("category = ?")
            params.append(filters.category)

        if filters.status:
            conditions.append("status = ?")
            params.append(filters.status)

        if filters.query:
            pattern = f"%{filters.query.lower()}%"
            conditions.append(
                "(unicode_lower(title) LIKE ? OR unicode_lower(description) LIKE ? OR unicode_lower(student_name) LIKE ?)"
            )
            params.extend([pattern, pattern, pattern])

        if only_unanswered:
            conditions.append(
                "NOT EXISTS (SELECT 1 FROM ticket_replies r WHERE r.ticket_id = tickets.id)"
            )

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        with self.db.connection() as conn:
            ticket_rows = conn.execute(
                f"""
                SELECT * FROM tickets
                {where_clause}
                ORDER BY id DESC
                """,
                params,
            ).fetchall()

            if not ticket_rows:
                return []

            ticket_ids = [int(row["id"]) for row in ticket_rows]
            placeholders = ",".join("?" for _ in ticket_ids)
            reply_rows = conn.execute(
                f"""
                SELECT * FROM ticket_replies
                WHERE ticket_id IN ({placeholders})
                ORDER BY id ASC
                """,
                ticket_ids,
            ).fetchall()

        replies_by_ticket: dict[int, list[TicketReply]] = {tid: [] for tid in ticket_ids}
        for row in reply_rows:
            reply = self._row_to_reply(row)
            replies_by_ticket[reply.ticket_id].append(reply)

        return [
            self._row_to_ticket(
                row,
                replies=replies_by_ticket.get(int(row["id"]), []),
            )
            for row in ticket_rows
        ]

    def add_reply(
        self,
        raw_ticket_id: int | str,
        staff_name: str | None,
        message: str | None,
        new_status: str | None = None,
        user_id: int | None = None,
    ) -> TicketReply:
        """Attach a staff response to a ticket and optionally update its status."""
        ticket_id = self.validator.validate_ticket_id(raw_ticket_id)
        validated_reply = self.validator.validate_reply(
            staff_name=staff_name,
            message=message,
        )
        validated_status = (
            self.validator.validate_status(new_status)
            if new_status is not None and new_status.strip() != ""
            else None
        )
        now = utc_now_iso()

        with self.db.connection() as conn:
            exists = conn.execute(
                "SELECT id FROM tickets WHERE id = ?",
                (ticket_id,),
            ).fetchone()
            if exists is None:
                raise TicketNotFoundError(ticket_id)

            cursor = conn.execute(
                """
                INSERT INTO ticket_replies (ticket_id, staff_name, message, created_at, user_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    ticket_id,
                    validated_reply.staff_name,
                    validated_reply.message,
                    now,
                    user_id,
                ),
            )
            reply_id = int(cursor.lastrowid)

            if validated_status is not None:
                conn.execute(
                    "UPDATE tickets SET status = ?, updated_at = ? WHERE id = ?",
                    (validated_status, now, ticket_id),
                )
            else:
                conn.execute(
                    "UPDATE tickets SET updated_at = ? WHERE id = ?",
                    (now, ticket_id),
                )

            row = conn.execute(
                "SELECT * FROM ticket_replies WHERE id = ?",
                (reply_id,),
            ).fetchone()

        assert row is not None
        return self._row_to_reply(row)

    def update_status(
        self,
        raw_ticket_id: int | str,
        status: str | None,
    ) -> Ticket:
        """Change a ticket's workflow status and update its timestamp."""
        ticket_id = self.validator.validate_ticket_id(raw_ticket_id)
        validated_status = self.validator.validate_status(status)
        now = utc_now_iso()

        with self.db.connection() as conn:
            cursor = conn.execute(
                "UPDATE tickets SET status = ?, updated_at = ? WHERE id = ?",
                (validated_status, now, ticket_id),
            )
            if cursor.rowcount == 0:
                raise TicketNotFoundError(ticket_id)

        return self.get_ticket(ticket_id)

    def get_statistics(self, user_id: int | None = None) -> HelpdeskStats:
        """Compute total counts and breakdowns across every category and status.

        When user_id is provided, statistics are scoped to that student's tickets.
        """
        by_category: dict[str, int] = {category: 0 for category in CATEGORIES}
        by_status: dict[str, int] = {status: 0 for status in STATUSES}

        with self.db.connection() as conn:
            if user_id is not None:
                total_tickets = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM tickets WHERE user_id = ?",
                        (user_id,),
                    ).fetchone()[0]
                )
                total_replies = int(
                    conn.execute(
                        """
                        SELECT COUNT(*) FROM ticket_replies r
                        INNER JOIN tickets t ON t.id = r.ticket_id
                        WHERE t.user_id = ?
                        """,
                        (user_id,),
                    ).fetchone()[0]
                )
                cat_rows = conn.execute(
                    "SELECT category, COUNT(*) AS cnt FROM tickets WHERE user_id = ? GROUP BY category",
                    (user_id,),
                ).fetchall()
                status_rows = conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM tickets WHERE user_id = ? GROUP BY status",
                    (user_id,),
                ).fetchall()
            else:
                total_tickets = int(
                    conn.execute("SELECT COUNT(*) FROM tickets").fetchone()[0]
                )
                total_replies = int(
                    conn.execute("SELECT COUNT(*) FROM ticket_replies").fetchone()[0]
                )
                cat_rows = conn.execute(
                    "SELECT category, COUNT(*) AS cnt FROM tickets GROUP BY category"
                ).fetchall()
                status_rows = conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM tickets GROUP BY status"
                ).fetchall()

            for row in cat_rows:
                cat = str(row["category"])
                if cat in by_category:
                    by_category[cat] = int(row["cnt"])

            for row in status_rows:
                st = str(row["status"])
                if st in by_status:
                    by_status[st] = int(row["cnt"])

        solved_percentage = (
            round((by_status["solved"] / total_tickets) * 100, 1)
            if total_tickets > 0
            else 0.0
        )

        return HelpdeskStats(
            total_tickets=total_tickets,
            total_replies=total_replies,
            by_category=by_category,
            by_status=by_status,
            solved_percentage=solved_percentage,
        )

    def seed_demo_data(self, force: bool = False) -> int:
        """Delegate demo seeding to the underlying database manager."""
        return self.db.seed_demo_data(force=force)
