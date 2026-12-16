"""Input validation and domain validation errors for College Helpdesk."""

from __future__ import annotations

from dataclasses import dataclass

from helpdesk.constants import (
    CATEGORIES,
    MAX_DESCRIPTION_LENGTH,
    MAX_REPLY_LENGTH,
    MAX_SEARCH_LENGTH,
    MAX_STAFF_NAME_LENGTH,
    MAX_STUDENT_NAME_LENGTH,
    MAX_TITLE_LENGTH,
    STATUSES,
)


class ValidationError(ValueError):
    """Raised when user-supplied data fails validation rules."""

    def __init__(self, errors: list[str]) -> None:
        self.errors: list[str] = errors
        super().__init__("; ".join(errors))


class TicketNotFoundError(LookupError):
    """Raised when a requested ticket ID does not exist."""

    def __init__(self, ticket_id: int) -> None:
        self.ticket_id = ticket_id
        super().__init__(f"Заявка #{ticket_id} не найдена.")


@dataclass(frozen=True)
class TicketInput:
    """Sanitized data required to create a ticket."""

    student_name: str
    title: str
    description: str
    category: str


@dataclass(frozen=True)
class ReplyInput:
    """Sanitized data required to add a staff reply."""

    staff_name: str
    message: str


@dataclass(frozen=True)
class TicketFilter:
    """Sanitized search and filter criteria."""

    query: str = ""
    category: str = ""
    status: str = ""


class TicketValidator:
    """Validates and normalizes ticket, reply, status, and filter inputs."""

    @staticmethod
    def _clean_text(value: str | None) -> str:
        """Trim surrounding whitespace while safely handling None."""
        return (value or "").strip()

    def validate_ticket_creation(
        self,
        student_name: str | None,
        title: str | None,
        description: str | None,
        category: str | None,
    ) -> TicketInput:
        """Validate all required fields for creating a new support ticket."""
        errors: list[str] = []

        clean_student = self._clean_text(student_name)
        clean_title = self._clean_text(title)
        clean_description = self._clean_text(description)
        clean_category = self._clean_text(category)

        if not clean_student:
            errors.append("Укажите имя или вымышленный ID студента.")
        elif len(clean_student) > MAX_STUDENT_NAME_LENGTH:
            errors.append(
                f"Имя студента не должно превышать {MAX_STUDENT_NAME_LENGTH} символов."
            )

        if not clean_title:
            errors.append("Укажите тему заявки.")
        elif len(clean_title) > MAX_TITLE_LENGTH:
            errors.append(
                f"Тема заявки не должна превышать {MAX_TITLE_LENGTH} символов."
            )

        if not clean_description:
            errors.append("Опишите проблему в поле «Описание».")
        elif len(clean_description) > MAX_DESCRIPTION_LENGTH:
            errors.append(
                f"Описание не должно превышать {MAX_DESCRIPTION_LENGTH} символов."
            )

        if clean_category not in CATEGORIES:
            allowed = ", ".join(CATEGORIES)
            errors.append(
                f"Выберите корректную категорию из списка: {allowed}."
            )

        if errors:
            raise ValidationError(errors)

        return TicketInput(
            student_name=clean_student,
            title=clean_title,
            description=clean_description,
            category=clean_category,
        )

    def validate_reply(
        self,
        staff_name: str | None,
        message: str | None,
    ) -> ReplyInput:
        """Validate a staff member's reply to an existing ticket."""
        errors: list[str] = []

        clean_staff = self._clean_text(staff_name)
        clean_message = self._clean_text(message)

        if not clean_staff:
            errors.append("Укажите имя сотрудника.")
        elif len(clean_staff) > MAX_STAFF_NAME_LENGTH:
            errors.append(
                f"Имя сотрудника не должно превышать {MAX_STAFF_NAME_LENGTH} символов."
            )

        if not clean_message:
            errors.append("Текст ответа не может быть пустым.")
        elif len(clean_message) > MAX_REPLY_LENGTH:
            errors.append(
                f"Текст ответа не должен превышать {MAX_REPLY_LENGTH} символов."
            )

        if errors:
            raise ValidationError(errors)

        return ReplyInput(staff_name=clean_staff, message=clean_message)

    def validate_status(self, status: str | None) -> str:
        """Validate a ticket status against the strict allowed list."""
        clean_status = self._clean_text(status)
        if clean_status not in STATUSES:
            allowed = ", ".join(STATUSES)
            raise ValidationError(
                [f"Недопустимый статус заявки. Допустимые значения: {allowed}."]
            )
        return clean_status

    def validate_ticket_id(self, raw_id: int | str) -> int:
        """Parse and validate that a ticket ID is a positive integer."""
        if isinstance(raw_id, bool):
            raise ValidationError(["Некорректный идентификатор заявки."])

        try:
            ticket_id = int(raw_id)
        except (TypeError, ValueError) as exc:
            raise ValidationError(["Идентификатор заявки должен быть целым числом."]) from exc

        if ticket_id <= 0:
            raise ValidationError(["Идентификатор заявки должен быть положительным числом."])

        return ticket_id

    def validate_filters(
        self,
        query: str | None = None,
        category: str | None = None,
        status: str | None = None,
    ) -> TicketFilter:
        """Validate optional search keyword, category, and status filters."""
        errors: list[str] = []

        clean_query = self._clean_text(query)
        clean_category = self._clean_text(category)
        clean_status = self._clean_text(status)

        if len(clean_query) > MAX_SEARCH_LENGTH:
            errors.append(
                f"Поисковый запрос не должен превышать {MAX_SEARCH_LENGTH} символов."
            )

        if clean_category and clean_category not in CATEGORIES:
            allowed = ", ".join(CATEGORIES)
            errors.append(
                f"Недопустимый фильтр категории «{clean_category}». Допустимые значения: {allowed}."
            )

        if clean_status and clean_status not in STATUSES:
            allowed = ", ".join(STATUSES)
            errors.append(
                f"Недопустимый фильтр статуса «{clean_status}». Допустимые значения: {allowed}."
            )

        if errors:
            raise ValidationError(errors)

        return TicketFilter(
            query=clean_query,
            category=clean_category,
            status=clean_status,
        )
