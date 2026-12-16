"""Automated tests for College Helpdesk roles, passwords, admin key, DB persistence, and UI."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from app import create_app
from helpdesk import (
    CATEGORIES,
    STATUSES,
    AuthenticationError,
    AuthManager,
    DatabaseManager,
    TicketManager,
    TicketNotFoundError,
    TicketValidator,
    ValidationError,
)

TEST_ADMIN_KEY = "TEST-ADMIN-CONFIRM-KEY-2026"


class HelpdeskCoreTests(unittest.TestCase):
    """Tests for DatabaseManager, AuthManager (passwords + admin key), and TicketManager."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_helpdesk.db"
        self.db = DatabaseManager(self.db_path)
        self.db.init_db()
        self.manager = TicketManager(db=self.db, validator=TicketValidator())
        self.auth = AuthManager(db=self.db, admin_key=TEST_ADMIN_KEY)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_persistence_across_restarts_and_hashed_passwords(self) -> None:
        admin = self.auth.register_user(
            name="Админ А. Петров",
            email="admin.petrov@college.example",
            password="StrongPassword123",
            password_confirm="StrongPassword123",
            role="admin",
            admin_key=TEST_ADMIN_KEY,
        )
        student = self.auth.register_user(
            name="Студент Тест (ST-900)",
            email="student900@college.example",
            password="StudentPass456",
            password_confirm="StudentPass456",
            role="student",
        )

        # Verify password is stored hashed, never in plaintext
        with self.db.connection() as conn:
            stored_hash = conn.execute(
                "SELECT password_hash FROM users WHERE id = ?",
                (student.id,),
            ).fetchone()["password_hash"]
        self.assertNotEqual(stored_hash, "StudentPass456")
        self.assertTrue(len(stored_hash) > 20)

        created = self.manager.create_ticket(
            student_name=student.name,
            title="Проблема с проектором",
            description="В аудитории 201 не включается проектор.",
            category="IT",
            user_id=student.id,
        )
        self.assertEqual(created.status, "new")
        self.manager.add_reply(
            raw_ticket_id=created.id,
            staff_name=admin.name,
            message="Проверяем кабель HDMI.",
            new_status="in_progress",
            user_id=admin.id,
        )

        # Simulate app restart with fresh managers on the same disk database
        reloaded_db = DatabaseManager(self.db_path)
        reloaded_db.init_db()
        reloaded_manager = TicketManager(db=reloaded_db)
        reloaded_auth = AuthManager(db=reloaded_db, admin_key=TEST_ADMIN_KEY)

        fetched = reloaded_manager.get_ticket(created.id)
        self.assertEqual(fetched.title, "Проблема с проектором")
        self.assertEqual(fetched.status, "in_progress")
        self.assertEqual(len(fetched.replies), 1)
        self.assertEqual(fetched.replies[0].staff_name, "Админ А. Петров")

        reloaded_admin = reloaded_auth.authenticate(
            email="ADMIN.PETROV@college.example",
            password="StrongPassword123",
            admin_key=TEST_ADMIN_KEY,
        )
        self.assertTrue(reloaded_admin.is_admin)

        reloaded_student = reloaded_auth.authenticate(
            email="student900@college.example",
            password="StudentPass456",
        )
        self.assertFalse(reloaded_student.is_admin)

    def test_admin_key_and_password_security_rules(self) -> None:
        # Cannot register admin without valid confirmation key
        with self.assertRaises(ValidationError):
            self.auth.register_user(
                name="Самозванец",
                email="fake.admin@college.example",
                password="Password123",
                password_confirm="Password123",
                role="admin",
                admin_key="WRONG-KEY",
            )

        with self.assertRaises(ValidationError):
            self.auth.register_user(
                name="Без Ключа",
                email="nokey.admin@college.example",
                password="Password123",
                password_confirm="Password123",
                role="admin",
                admin_key="",
            )

        # Short password & mismatched confirm rejected
        with self.assertRaises(ValidationError):
            self.auth.register_user(
                name="Короткий",
                email="short@college.example",
                password="123",
                password_confirm="123",
                role="student",
            )
        with self.assertRaises(ValidationError):
            self.auth.register_user(
                name="Несовпадение",
                email="mismatch@college.example",
                password="Password123",
                password_confirm="Password999",
                role="student",
            )

        # Register valid admin and verify login requires BOTH password AND confirmation key
        self.auth.register_user(
            name="Настоящий Админ",
            email="real.admin@college.example",
            password="AdminPass123",
            password_confirm="AdminPass123",
            role="admin",
            admin_key=TEST_ADMIN_KEY,
        )

        # Wrong password -> fail
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate(
                email="real.admin@college.example",
                password="WrongPassword",
                admin_key=TEST_ADMIN_KEY,
            )

        # Missing admin key -> fail
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate(
                email="real.admin@college.example",
                password="AdminPass123",
                admin_key="",
            )

        # Wrong admin key -> fail
        with self.assertRaises(AuthenticationError):
            self.auth.authenticate(
                email="real.admin@college.example",
                password="AdminPass123",
                admin_key="WRONG-KEY",
            )

    def test_validation_rejects_invalid_ticket_inputs(self) -> None:
        with self.assertRaises(ValidationError):
            self.manager.create_ticket("", "   ", "", "invalid_cat")

        with self.assertRaises(ValidationError):
            self.manager.create_ticket(
                student_name="А" * 100,
                title="Тема",
                description="Описание",
                category="IT",
            )

        with self.assertRaises(ValidationError):
            self.manager.update_status(1, "closed_invalid")

        with self.assertRaises(TicketNotFoundError):
            self.manager.get_ticket(9999)

        with self.assertRaises(ValidationError):
            self.manager.get_ticket("not-an-id")

    def test_search_filter_and_statistics(self) -> None:
        self.db.seed_demo_data()

        wifi_tickets = self.manager.list_tickets(query="wi-fi")
        self.assertEqual(len(wifi_tickets), 1)

        cyrillic_search = self.manager.list_tickets(query="РАСПИСАНИИ")
        self.assertEqual(len(cyrillic_search), 1)
        self.assertEqual(cyrillic_search[0].category, "schedule")

        new_it = self.manager.list_tickets(category="IT", status="new")
        self.assertEqual(len(new_it), 1)

        unanswered = self.manager.list_tickets(only_unanswered=True)
        self.assertEqual(len(unanswered), 2)

        stats = self.manager.get_statistics()
        self.assertEqual(stats.total_tickets, 5)
        self.assertEqual(set(stats.by_category.keys()), set(CATEGORIES))
        self.assertEqual(set(stats.by_status.keys()), set(STATUSES))
        self.assertEqual(sum(stats.by_category.values()), stats.total_tickets)
        self.assertEqual(sum(stats.by_status.values()), stats.total_tickets)


class HelpdeskWebRoleSeparationTests(unittest.TestCase):
    """End-to-end HTTP tests verifying strict role separation, passwords, admin key, and persistence."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "web_helpdesk.db"
        self.app = create_app(
            db_path=self.db_path,
            seed_demo=True,
            admin_key=TEST_ADMIN_KEY,
        )
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _register_admin(self, name: str = "Главный Админ", email: str = "admin@college.example") -> None:
        resp = self.client.post(
            "/register",
            data={
                "name": name,
                "email": email,
                "password": "AdminPassword123",
                "password_confirm": "AdminPassword123",
                "role": "admin",
                "admin_key": TEST_ADMIN_KEY,
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

    def _register_student(self, name: str = "Студент Иван", email: str = "ivan@college.example") -> None:
        resp = self.client.post(
            "/register",
            data={
                "name": name,
                "email": email,
                "password": "StudentPassword123",
                "password_confirm": "StudentPassword123",
                "role": "student",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

    def test_public_and_protected_redirects(self) -> None:
        for path in ("/", "/stats", "/login", "/register", "/health"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, f"Failed on {path}")

        # Anonymous user trying to open /admin, /my-tickets, or /tickets/new is redirected to /login
        for protected in ("/admin", "/my-tickets", "/tickets/new"):
            resp = self.client.get(protected)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/login", resp.headers["Location"])

    def test_admin_sees_only_tickets_and_replies_and_cannot_create_ticket(self) -> None:
        # Registration without valid admin key must fail with 400
        bad_admin_reg = self.client.post(
            "/register",
            data={
                "name": "Случайный Гость",
                "email": "guest.admin@college.example",
                "password": "Password123",
                "password_confirm": "Password123",
                "role": "admin",
                "admin_key": "INVALID-KEY",
            },
        )
        self.assertEqual(bad_admin_reg.status_code, 400)
        self.assertIn("Неверный спец-ключ", bad_admin_reg.get_data(as_text=True))

        # Valid admin registration
        self._register_admin()

        # Visiting / redirects admin straight to /admin
        home_resp = self.client.get("/")
        self.assertEqual(home_resp.status_code, 302)
        self.assertTrue(home_resp.headers["Location"].endswith("/admin"))

        # Admin page lists all tickets and has NO "+ Создать заявку" link
        admin_page = self.client.get("/admin")
        self.assertEqual(admin_page.status_code, 200)
        admin_html = admin_page.get_data(as_text=True)
        self.assertIn("Все вопросы студентов на одной странице", admin_html)
        self.assertNotIn("/tickets/new", admin_html)

        # Admin trying to access /tickets/new or /my-tickets directly gets 403
        self.assertEqual(self.client.get("/tickets/new").status_code, 403)
        self.assertEqual(
            self.client.post(
                "/tickets/new",
                data={
                    "student_name": "Админ",
                    "title": "Тест",
                    "description": "Описание",
                    "category": "IT",
                },
            ).status_code,
            403,
        )
        self.assertEqual(self.client.get("/my-tickets").status_code, 403)

    def test_student_saves_account_creates_tickets_and_sees_solved_after_relogin(self) -> None:
        # 1. Student registers and submits 2 tickets
        self._register_student("Мария И. (ST-77)", "maria.st77@college.example")

        # Student cannot access /admin or reply/update statuses
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.assertEqual(
            self.client.post("/tickets/1/reply", data={"message": "Нельзя"}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/tickets/1/status", data={"status": "solved"}).status_code,
            403,
        )

        # Student creates ticket #6 and ticket #7
        r1 = self.client.post(
            "/tickets/new",
            data={
                "student_name": "Мария И. (ST-77)",
                "title": "Нужна справка в военкомат/деканат",
                "description": "Прошу подготовить справку о зачислении.",
                "category": "documents",
            },
            follow_redirects=True,
        )
        self.assertEqual(r1.status_code, 200)
        self.assertIn("Нужна справка в военкомат/деканат", r1.get_data(as_text=True))

        r2 = self.client.post(
            "/tickets/new",
            data={
                "student_name": "Мария И. (ST-77)",
                "title": "Не открывается личный кабинет",
                "description": "Ошибка входа на учебный портал.",
                "category": "IT",
            },
            follow_redirects=True,
        )
        self.assertEqual(r2.status_code, 200)

        # Student logs out
        self.client.post("/logout", follow_redirects=True)

        # 2. Admin registers with key, logs out, logs back in with email + password + key, solves ticket #6
        self._register_admin("Админ Е. Волкова", "volkova.admin@college.example")
        self.client.post("/logout", follow_redirects=True)

        # Login without admin key must fail with 401
        no_key_login = self.client.post(
            "/login",
            data={
                "email": "volkova.admin@college.example",
                "password": "AdminPassword123",
                "admin_key": "",
            },
        )
        self.assertEqual(no_key_login.status_code, 401)

        # Login with correct email + password + admin key succeeds
        good_admin_login = self.client.post(
            "/login",
            data={
                "email": "volkova.admin@college.example",
                "password": "AdminPassword123",
                "admin_key": TEST_ADMIN_KEY,
            },
            follow_redirects=True,
        )
        self.assertEqual(good_admin_login.status_code, 200)

        # Admin answers ticket #6 and marks it solved right from /admin
        reply_resp = self.client.post(
            "/tickets/6/reply",
            data={
                "message": "Справка готова, заберите в каб. 102.",
                "status": "solved",
                "source": "admin",
            },
            follow_redirects=True,
        )
        self.assertEqual(reply_resp.status_code, 200)
        self.client.post("/logout", follow_redirects=True)

        # 3. Simulate server restart, student logs back into saved account and checks submitted & solved tickets
        restarted_app = create_app(
            db_path=self.db_path,
            seed_demo=False,
            admin_key=TEST_ADMIN_KEY,
        )
        restarted_app.config["TESTING"] = True
        student_client = restarted_app.test_client()

        login_resp = student_client.post(
            "/login",
            data={
                "email": "maria.st77@college.example",
                "password": "StudentPassword123",
            },
            follow_redirects=True,
        )
        self.assertEqual(login_resp.status_code, 200)
        my_html = login_resp.get_data(as_text=True)
        self.assertIn("Мои заявки", my_html)
        self.assertIn("Нужна справка в военкомат/деканат", my_html)
        self.assertIn("Не открывается личный кабинет", my_html)
        self.assertIn("Справка готова, заберите в каб. 102.", my_html)

        # Filter student's solved tickets
        solved_only = student_client.get("/my-tickets?status=solved")
        self.assertEqual(solved_only.status_code, 200)
        solved_html = solved_only.get_data(as_text=True)
        self.assertIn("Нужна справка в военкомат/деканат", solved_html)
        self.assertNotIn("Не открывается личный кабинет", solved_html)

    def test_error_handling_never_returns_500(self) -> None:
        self.assertEqual(self.client.get("/?category=bad&status=wrong").status_code, 400)
        self.assertEqual(self.client.get("/tickets/999999").status_code, 404)
        self.assertEqual(self.client.get("/tickets/abc").status_code, 400)

        # Bad student form -> 400
        self._register_student()
        bad_create = self.client.post(
            "/tickets/new",
            data={"student_name": "", "title": "", "description": "", "category": "bad"},
        )
        self.assertEqual(bad_create.status_code, 400)
        self.client.post("/logout", follow_redirects=True)

        # Bad admin status & empty reply -> 400
        self._register_admin()
        self.assertEqual(
            self.client.post("/tickets/1/status", data={"status": "unknown"}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/tickets/1/reply",
                data={"message": "   ", "source": "admin"},
            ).status_code,
            400,
        )


if __name__ == "__main__":
    unittest.main()
