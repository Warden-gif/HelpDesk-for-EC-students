"""Flask web application for College Helpdesk."""

from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from helpdesk import (
    CATEGORIES,
    CATEGORY_LABELS,
    ROLES,
    ROLE_LABELS,
    STATUSES,
    STATUS_LABELS,
    AuthenticationError,
    AuthManager,
    DatabaseManager,
    TicketManager,
    TicketNotFoundError,
    TicketValidator,
    User,
    ValidationError,
    resolve_admin_key,
)
from helpdesk.constants import (
    MAX_ADMIN_KEY_LENGTH,
    MAX_DESCRIPTION_LENGTH,
    MAX_EMAIL_LENGTH,
    MAX_PASSWORD_LENGTH,
    MAX_REPLY_LENGTH,
    MAX_SEARCH_LENGTH,
    MAX_STAFF_NAME_LENGTH,
    MAX_STUDENT_NAME_LENGTH,
    MAX_TITLE_LENGTH,
    MAX_USER_NAME_LENGTH,
    MIN_PASSWORD_LENGTH,
)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "helpdesk.db"


def _safe_next_url(next_url: str | None) -> str | None:
    """Allow only relative in-app redirect paths to prevent open redirects."""
    if not next_url:
        return None
    cleaned = next_url.strip()
    if cleaned.startswith("/") and not cleaned.startswith("//"):
        return cleaned
    return None


def create_app(
    db_path: str | Path | None = None,
    seed_demo: bool | None = None,
    admin_key: str | None = None,
) -> Flask:
    """Create and configure the College Helpdesk Flask application."""
    app = Flask(__name__)
    # Never hardcode secrets: read from environment or generate an ephemeral runtime key
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB request cap

    resolved_db_path = (
        Path(db_path)
        if db_path is not None
        else Path(os.environ.get("HELPDESK_DB_PATH", str(DEFAULT_DB_PATH)))
    )

    db_manager = DatabaseManager(resolved_db_path)
    db_manager.init_db()

    should_seed = (
        seed_demo
        if seed_demo is not None
        else os.environ.get("HELPDESK_SEED_DEMO", "0").strip().lower()
        in {"1", "true", "yes"}
    )
    if should_seed:
        db_manager.seed_demo_data()

    key_file_path = (
        None
        if str(resolved_db_path) == ":memory:"
        else resolved_db_path.parent / "admin_key.txt"
    )
    resolved_key, key_source = resolve_admin_key(
        explicit_key=admin_key,
        key_file_path=key_file_path,
    )

    ticket_manager = TicketManager(db=db_manager, validator=TicketValidator())
    auth_manager = AuthManager(db=db_manager, admin_key=resolved_key)

    app.extensions["ticket_manager"] = ticket_manager
    app.extensions["auth_manager"] = auth_manager
    app.extensions["db_manager"] = db_manager
    app.extensions["admin_key_source"] = key_source
    app.extensions["admin_key_value"] = resolved_key

    @app.before_request
    def load_current_user() -> None:
        """Load the authenticated student or administrator into request context."""
        raw_user_id = session.get("user_id")
        if isinstance(raw_user_id, int):
            user = auth_manager.get_user_by_id(raw_user_id)
            if user is None:
                session.pop("user_id", None)
            g.current_user = user
        else:
            g.current_user = None

    @app.context_processor
    def inject_template_globals() -> dict[str, Any]:
        """Expose domain constants, current user, and input limits to all templates."""
        current_user: User | None = getattr(g, "current_user", None)
        return {
            "current_user": current_user,
            "categories": CATEGORIES,
            "statuses": STATUSES,
            "roles": ROLES,
            "category_labels": CATEGORY_LABELS,
            "status_labels": STATUS_LABELS,
            "role_labels": ROLE_LABELS,
            "limits": {
                "user_name": MAX_USER_NAME_LENGTH,
                "email": MAX_EMAIL_LENGTH,
                "min_password": MIN_PASSWORD_LENGTH,
                "max_password": MAX_PASSWORD_LENGTH,
                "admin_key": MAX_ADMIN_KEY_LENGTH,
                "student_name": MAX_STUDENT_NAME_LENGTH,
                "staff_name": MAX_STAFF_NAME_LENGTH,
                "title": MAX_TITLE_LENGTH,
                "description": MAX_DESCRIPTION_LENGTH,
                "reply": MAX_REPLY_LENGTH,
                "search": MAX_SEARCH_LENGTH,
            },
        }

    def _require_admin() -> tuple[User | None, Response | tuple[str, int] | None]:
        """Verify that the current visitor is signed in as an administrator."""
        user: User | None = getattr(g, "current_user", None)
        if user is None:
            if request.method == "GET":
                flash(
                    "Для входа в панель администратора войдите с почтой, паролем и спец-ключом администратора.",
                    "info",
                )
                return None, redirect(url_for("login", next=request.path))
            return None, (
                render_template(
                    "error.html",
                    code=403,
                    title="Требуется вход администратора",
                    message="Отвечать на заявки и менять их статус может только авторизованный администратор.",
                    show_auth_links=True,
                ),
                403,
            )

        if not user.is_admin:
            return None, (
                render_template(
                    "error.html",
                    code=403,
                    title="Доступ только для администратора",
                    message=(
                        f"Вы вошли как «{user.name}» (Студент). "
                        "Панель ответов и управления заявками доступна только администраторам."
                    ),
                    show_auth_links=False,
                ),
                403,
            )

        return user, None

    def _require_student() -> tuple[User | None, Response | tuple[str, int] | None]:
        """Verify that the current visitor is signed in as a student."""
        user: User | None = getattr(g, "current_user", None)
        if user is None:
            if request.method == "GET":
                flash(
                    "Войдите в аккаунт студента или зарегистрируйтесь, чтобы создавать заявки и отслеживать их статус.",
                    "info",
                )
                return None, redirect(url_for("login", next=request.path))
            return None, (
                render_template(
                    "error.html",
                    code=403,
                    title="Требуется вход студента",
                    message="Создавать заявки может только авторизованный студент.",
                    show_auth_links=True,
                ),
                403,
            )

        if user.is_admin:
            return None, (
                render_template(
                    "error.html",
                    code=403,
                    title="Раздел только для студентов",
                    message=(
                        "Вы вошли как администратор. Администратор просматривает заявки и отвечает на них "
                        "в панели администратора, а создание новых заявок доступно только студентам."
                    ),
                    show_auth_links=False,
                ),
                403,
            )

        return user, None

    @app.route("/register", methods=["GET", "POST"])
    def register() -> Response | tuple[str, int] | str:
        """Register a student or administrator account (admin requires special confirmation key)."""
        default_role = request.args.get("role", "student")
        if default_role not in ROLES:
            default_role = "student"

        form_data = {"name": "", "email": "", "role": default_role}
        errors: list[str] = []

        if request.method == "POST":
            form_data = {
                "name": request.form.get("name", ""),
                "email": request.form.get("email", ""),
                "role": request.form.get("role", ""),
            }
            password = request.form.get("password", "")
            password_confirm = request.form.get("password_confirm", "")
            provided_admin_key = request.form.get("admin_key", "")

            try:
                user = auth_manager.register_user(
                    name=form_data["name"],
                    email=form_data["email"],
                    password=password,
                    password_confirm=password_confirm,
                    role=form_data["role"],
                    admin_key=provided_admin_key,
                )
            except ValidationError as exc:
                errors = exc.errors
                return (
                    render_template(
                        "register.html",
                        active_page="register",
                        form_data=form_data,
                        errors=errors,
                    ),
                    400,
                )

            session["user_id"] = user.id
            role_label = ROLE_LABELS.get(user.role, user.role)
            flash(
                f"Аккаунт сохранен! Вы вошли как «{user.name}» ({role_label}).",
                "success",
            )
            if user.is_admin:
                return redirect(url_for("admin_panel"))
            return redirect(url_for("my_tickets"))

        return render_template(
            "register.html",
            active_page="register",
            form_data=form_data,
            errors=errors,
        )

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Response | tuple[str, int] | str:
        """Sign in with email and password (+ confirmation key for administrators)."""
        next_url = _safe_next_url(
            request.form.get("next") or request.args.get("next")
        )
        form_data = {"email": ""}
        errors: list[str] = []

        if request.method == "POST":
            form_data = {"email": request.form.get("email", "")}
            password = request.form.get("password", "")
            provided_admin_key = request.form.get("admin_key", "")

            try:
                user = auth_manager.authenticate(
                    email=form_data["email"],
                    password=password,
                    admin_key=provided_admin_key,
                )
            except ValidationError as exc:
                errors = exc.errors
                return (
                    render_template(
                        "login.html",
                        active_page="login",
                        form_data=form_data,
                        errors=errors,
                        next_url=next_url or "",
                    ),
                    400,
                )
            except AuthenticationError as exc:
                errors = [str(exc)]
                return (
                    render_template(
                        "login.html",
                        active_page="login",
                        form_data=form_data,
                        errors=errors,
                        next_url=next_url or "",
                    ),
                    401,
                )

            session["user_id"] = user.id
            role_label = ROLE_LABELS.get(user.role, user.role)
            flash(
                f"Добро пожаловать, {user.name}! Роль: {role_label}.",
                "success",
            )
            if user.is_admin:
                if next_url and not next_url.startswith(("/tickets/new", "/my-tickets")):
                    return redirect(next_url)
                return redirect(url_for("admin_panel"))

            if next_url and not next_url.startswith("/admin"):
                return redirect(next_url)
            return redirect(url_for("my_tickets"))

        return render_template(
            "login.html",
            active_page="login",
            form_data=form_data,
            errors=errors,
            next_url=next_url or "",
        )

    @app.post("/logout")
    def logout() -> Response:
        """Sign out the current user."""
        session.pop("user_id", None)
        flash("Вы вышли из аккаунта.", "info")
        return redirect(url_for("index"))

    @app.get("/")
    def index() -> Response | tuple[str, int] | str:
        """Home page: redirects admins to the Admin console; shows tickets to guests/students."""
        current_user: User | None = getattr(g, "current_user", None)
        if current_user is not None and current_user.is_admin:
            return redirect(url_for("admin_panel"))

        raw_query = request.args.get("q", "")
        raw_category = request.args.get("category", "")
        raw_status = request.args.get("status", "")

        filter_errors: list[str] = []
        status_code = 200
        try:
            tickets = ticket_manager.list_tickets(
                query=raw_query,
                category=raw_category,
                status=raw_status,
            )
        except ValidationError as exc:
            filter_errors = exc.errors
            tickets = ticket_manager.list_tickets()
            status_code = 400

        stats = ticket_manager.get_statistics()
        return (
            render_template(
                "tickets.html",
                active_page="tickets",
                tickets=tickets,
                stats=stats,
                filters={
                    "q": raw_query.strip(),
                    "category": raw_category.strip(),
                    "status": raw_status.strip(),
                },
                filter_errors=filter_errors,
            ),
            status_code,
        )

    @app.get("/my-tickets")
    def my_tickets() -> Response | tuple[str, int] | str:
        """Personal dashboard for a signed-in student: submitted and solved tickets."""
        student_user, error_response = _require_student()
        if error_response is not None:
            return error_response
        assert student_user is not None

        raw_query = request.args.get("q", "")
        raw_category = request.args.get("category", "")
        raw_status = request.args.get("status", "")

        filter_errors: list[str] = []
        status_code = 200
        try:
            tickets = ticket_manager.list_tickets(
                query=raw_query,
                category=raw_category,
                status=raw_status,
                user_id=student_user.id,
            )
        except ValidationError as exc:
            filter_errors = exc.errors
            tickets = ticket_manager.list_tickets(user_id=student_user.id)
            status_code = 400

        personal_stats = ticket_manager.get_statistics(user_id=student_user.id)
        return (
            render_template(
                "my_tickets.html",
                active_page="my_tickets",
                student_user=student_user,
                tickets=tickets,
                stats=personal_stats,
                filters={
                    "q": raw_query.strip(),
                    "category": raw_category.strip(),
                    "status": raw_status.strip(),
                },
                filter_errors=filter_errors,
            ),
            status_code,
        )

    @app.get("/admin")
    def admin_panel() -> Response | tuple[str, int] | str:
        """Dedicated single-page Administrator console with all tickets and inline reply forms."""
        admin_user, error_response = _require_admin()
        if error_response is not None:
            return error_response
        assert admin_user is not None

        raw_query = request.args.get("q", "")
        raw_category = request.args.get("category", "")
        raw_status = request.args.get("status", "")
        only_unanswered = request.args.get("unanswered", "") == "1"

        filter_errors: list[str] = []
        status_code = 200
        try:
            tickets = ticket_manager.list_tickets(
                query=raw_query,
                category=raw_category,
                status=raw_status,
                only_unanswered=only_unanswered,
            )
        except ValidationError as exc:
            filter_errors = exc.errors
            tickets = ticket_manager.list_tickets()
            status_code = 400

        stats = ticket_manager.get_statistics()
        users = auth_manager.list_users()

        return (
            render_template(
                "admin.html",
                active_page="admin",
                admin_user=admin_user,
                tickets=tickets,
                stats=stats,
                users=users,
                filters={
                    "q": raw_query.strip(),
                    "category": raw_category.strip(),
                    "status": raw_status.strip(),
                    "unanswered": only_unanswered,
                },
                filter_errors=filter_errors,
                reply_errors=[],
                error_ticket_id=None,
                failed_reply_message="",
            ),
            status_code,
        )

    @app.route("/tickets/new", methods=["GET", "POST"])
    def create_ticket() -> Response | tuple[str, int] | str:
        """Create Ticket page — exclusively for signed-in students."""
        student_user, error_response = _require_student()
        if error_response is not None:
            return error_response
        assert student_user is not None

        form_data = {
            "student_name": student_user.name,
            "title": "",
            "description": "",
            "category": CATEGORIES[0],
        }
        errors: list[str] = []

        if request.method == "POST":
            form_data = {
                "student_name": request.form.get("student_name", "").strip()
                or student_user.name,
                "title": request.form.get("title", ""),
                "description": request.form.get("description", ""),
                "category": request.form.get("category", ""),
            }
            try:
                ticket = ticket_manager.create_ticket(
                    student_name=form_data["student_name"],
                    title=form_data["title"],
                    description=form_data["description"],
                    category=form_data["category"],
                    user_id=student_user.id,
                )
            except ValidationError as exc:
                errors = exc.errors
                return (
                    render_template(
                        "create_ticket.html",
                        active_page="create",
                        form_data=form_data,
                        errors=errors,
                    ),
                    400,
                )

            flash(
                f"Заявка #{ticket.id} «{ticket.title}» создана со статусом «Новая» и сохранена в вашем аккаунте.",
                "success",
            )
            return redirect(url_for("my_tickets") + f"#ticket-{ticket.id}")

        return render_template(
            "create_ticket.html",
            active_page="create",
            form_data=form_data,
            errors=errors,
        )

    @app.get("/tickets/<raw_ticket_id>")
    def ticket_detail(raw_ticket_id: str) -> tuple[str, int] | str:
        """Dedicated ticket page with full description, replies, and admin controls."""
        try:
            ticket = ticket_manager.get_ticket(raw_ticket_id)
        except ValidationError as exc:
            return (
                render_template(
                    "error.html",
                    code=400,
                    title="Некорректный ID заявки",
                    message=exc.errors[0],
                ),
                400,
            )
        except TicketNotFoundError as exc:
            return (
                render_template(
                    "error.html",
                    code=404,
                    title="Заявка не найдена",
                    message=str(exc),
                ),
                404,
            )

        current_user: User | None = getattr(g, "current_user", None)
        default_staff = (
            current_user.name
            if current_user is not None and current_user.is_admin
            else ""
        )

        return render_template(
            "ticket_detail.html",
            active_page="admin" if (current_user and current_user.is_admin) else "tickets",
            ticket=ticket,
            reply_form={
                "staff_name": default_staff,
                "message": "",
                "status": ticket.status,
            },
            errors=[],
        )

    @app.post("/tickets/<raw_ticket_id>/reply")
    def add_reply(raw_ticket_id: str) -> Response | tuple[str, int]:
        """Add an administrator reply to a ticket and optionally update its status."""
        admin_user, error_response = _require_admin()
        if error_response is not None:
            return error_response
        assert admin_user is not None

        staff_name = request.form.get("staff_name", "").strip() or admin_user.name
        message = request.form.get("message", "")
        new_status = request.form.get("status", "")
        source = request.form.get("source", "detail")

        try:
            ticket_manager.add_reply(
                raw_ticket_id=raw_ticket_id,
                staff_name=staff_name,
                message=message,
                new_status=new_status or None,
                user_id=admin_user.id,
            )
        except TicketNotFoundError as exc:
            return (
                render_template(
                    "error.html",
                    code=404,
                    title="Заявка не найдена",
                    message=str(exc),
                ),
                404,
            )
        except ValidationError as exc:
            try:
                ticket = ticket_manager.get_ticket(raw_ticket_id)
            except (ValidationError, TicketNotFoundError):
                return (
                    render_template(
                        "error.html",
                        code=400,
                        title="Ошибка добавления ответа",
                        message=" ".join(exc.errors),
                    ),
                    400,
                )

            if source == "admin":
                tickets = ticket_manager.list_tickets()
                stats = ticket_manager.get_statistics()
                users = auth_manager.list_users()
                return (
                    render_template(
                        "admin.html",
                        active_page="admin",
                        admin_user=admin_user,
                        tickets=tickets,
                        stats=stats,
                        users=users,
                        filters={
                            "q": "",
                            "category": "",
                            "status": "",
                            "unanswered": False,
                        },
                        filter_errors=[],
                        reply_errors=exc.errors,
                        error_ticket_id=ticket.id,
                        failed_reply_message=message,
                    ),
                    400,
                )

            return (
                render_template(
                    "ticket_detail.html",
                    active_page="admin",
                    ticket=ticket,
                    reply_form={
                        "staff_name": staff_name,
                        "message": message,
                        "status": new_status or ticket.status,
                    },
                    errors=exc.errors,
                ),
                400,
            )

        flash(f"Ответ администратора добавлен к заявке #{raw_ticket_id}.", "success")
        if source == "admin":
            return redirect(url_for("admin_panel") + f"#ticket-{raw_ticket_id}")
        return redirect(url_for("ticket_detail", raw_ticket_id=raw_ticket_id))

    @app.post("/tickets/<raw_ticket_id>/status")
    def update_status(raw_ticket_id: str) -> Response | tuple[str, int]:
        """Update a ticket's status to new, in_progress, or solved (admin only)."""
        admin_user, error_response = _require_admin()
        if error_response is not None:
            return error_response
        assert admin_user is not None

        new_status = request.form.get("status", "")
        source = request.form.get("source", "detail")

        try:
            ticket = ticket_manager.update_status(
                raw_ticket_id=raw_ticket_id,
                status=new_status,
            )
        except TicketNotFoundError as exc:
            return (
                render_template(
                    "error.html",
                    code=404,
                    title="Заявка не найдена",
                    message=str(exc),
                ),
                404,
            )
        except ValidationError as exc:
            try:
                ticket = ticket_manager.get_ticket(raw_ticket_id)
            except (ValidationError, TicketNotFoundError):
                return (
                    render_template(
                        "error.html",
                        code=400,
                        title="Ошибка обновления статуса",
                        message=" ".join(exc.errors),
                    ),
                    400,
                )
            return (
                render_template(
                    "ticket_detail.html",
                    active_page="admin",
                    ticket=ticket,
                    reply_form={
                        "staff_name": admin_user.name,
                        "message": "",
                        "status": ticket.status,
                    },
                    errors=exc.errors,
                ),
                400,
            )

        label = STATUS_LABELS.get(ticket.status, ticket.status)
        flash(
            f"Статус заявки #{ticket.id} обновлен: «{label}» ({ticket.status}).",
            "success",
        )
        if source == "admin":
            return redirect(url_for("admin_panel") + f"#ticket-{ticket.id}")
        return redirect(url_for("ticket_detail", raw_ticket_id=ticket.id))

    @app.post("/seed-demo")
    def seed_demo_route() -> Response:
        """Populate fictional demo tickets when requested by the user."""
        inserted = ticket_manager.seed_demo_data(force=False)
        if inserted > 0:
            flash(
                f"Добавлено {inserted} вымышленных демонстрационных заявок.",
                "success",
            )
        else:
            flash(
                "База данных уже содержит заявки — демонстрационные записи не дублировались.",
                "info",
            )
        current_user: User | None = getattr(g, "current_user", None)
        if current_user is not None and current_user.is_admin:
            return redirect(url_for("admin_panel"))
        return redirect(url_for("index"))

    @app.get("/stats")
    def statistics() -> str:
        """Statistics page showing totals by category and status."""
        stats = ticket_manager.get_statistics()
        return render_template(
            "stats.html",
            active_page="stats",
            stats=stats,
        )

    @app.get("/health")
    def health() -> tuple[Response, int]:
        """Lightweight health check endpoint for cloud deployment platforms."""
        stats = ticket_manager.get_statistics()
        return jsonify({"status": "ok", "tickets_count": stats.total_tickets}), 200

    @app.errorhandler(400)
    def handle_bad_request(error: Exception) -> tuple[str, int]:
        return (
            render_template(
                "error.html",
                code=400,
                title="Некорректный запрос",
                message="Проверьте введенные данные и попробуйте снова.",
            ),
            400,
        )

    @app.errorhandler(403)
    def handle_forbidden(error: Exception) -> tuple[str, int]:
        return (
            render_template(
                "error.html",
                code=403,
                title="Доступ ограничен",
                message="У вашего аккаунта нет прав для этого раздела.",
                show_auth_links=True,
            ),
            403,
        )

    @app.errorhandler(404)
    def handle_not_found(error: Exception) -> tuple[str, int]:
        return (
            render_template(
                "error.html",
                code=404,
                title="Страница не найдена",
                message="Запрашиваемая страница или заявка не существует.",
            ),
            404,
        )

    @app.errorhandler(405)
    def handle_method_not_allowed(error: Exception) -> tuple[str, int]:
        return (
            render_template(
                "error.html",
                code=405,
                title="Метод не поддерживается",
                message="Используйте кнопки и формы интерфейса для выполнения этого действия.",
            ),
            405,
        )

    @app.errorhandler(413)
    def handle_payload_too_large(error: Exception) -> tuple[str, int]:
        return (
            render_template(
                "error.html",
                code=413,
                title="Слишком большой запрос",
                message="Размер отправляемых данных превышает допустимый лимит.",
            ),
            413,
        )

    @app.errorhandler(500)
    def handle_internal_error(error: Exception) -> tuple[str, int]:
        return (
            render_template(
                "error.html",
                code=500,
                title="Внутренняя ошибка сервера",
                message="Произошла непредвиденная ошибка. Вернитесь на главную страницу и попробуйте снова.",
            ),
            500,
        )

    return app


app = create_app()

if __name__ == "__main__":
    key_source = app.extensions.get("admin_key_source", "")
    if str(key_source).startswith(("file:", "generated:", "ephemeral")):
        print("=" * 68)
        print("College Helpdesk — Спец-ключ подтверждения администратора (локальный):")
        print(f"  {app.extensions['admin_key_value']}")
        print("Задайте переменную HELPDESK_ADMIN_KEY для собственного ключа.")
        print("=" * 68)

    port = int(os.environ.get("PORT", "5000"))
    debug_mode = os.environ.get("FLASK_DEBUG", "0").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
