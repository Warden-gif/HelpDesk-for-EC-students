"""College Helpdesk core package."""

from helpdesk.auth import AuthenticationError, AuthManager, resolve_admin_key
from helpdesk.constants import (
    CATEGORIES,
    CATEGORY_LABELS,
    ROLES,
    ROLE_LABELS,
    STATUSES,
    STATUS_LABELS,
)
from helpdesk.database import DatabaseManager
from helpdesk.models import HelpdeskStats, Ticket, TicketReply, User
from helpdesk.service import TicketManager
from helpdesk.validators import TicketNotFoundError, TicketValidator, ValidationError

__all__ = [
    "CATEGORIES",
    "CATEGORY_LABELS",
    "ROLES",
    "ROLE_LABELS",
    "STATUSES",
    "STATUS_LABELS",
    "AuthManager",
    "AuthenticationError",
    "resolve_admin_key",
    "DatabaseManager",
    "HelpdeskStats",
    "Ticket",
    "TicketManager",
    "TicketNotFoundError",
    "TicketReply",
    "TicketValidator",
    "User",
    "ValidationError",
]
