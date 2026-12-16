"""Typed domain models for College Helpdesk."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class User:
    """Represents a registered student or administrator account."""

    id: int
    name: str
    email: str
    role: str
    created_at: str

    @property
    def is_admin(self) -> bool:
        """Return True if this account has administrator privileges."""
        return self.role == "admin"


@dataclass(frozen=True)
class TicketReply:
    """Represents a staff or administrator response linked to a specific ticket."""

    id: int
    ticket_id: int
    staff_name: str
    message: str
    created_at: str


@dataclass(frozen=True)
class Ticket:
    """Represents a student support ticket with its reply history."""

    id: int
    student_name: str
    title: str
    description: str
    category: str
    status: str
    created_at: str
    updated_at: str
    replies: list[TicketReply] = field(default_factory=list)


@dataclass(frozen=True)
class HelpdeskStats:
    """Aggregated statistics across all tickets in the helpdesk."""

    total_tickets: int
    total_replies: int
    by_category: dict[str, int]
    by_status: dict[str, int]
    solved_percentage: float
