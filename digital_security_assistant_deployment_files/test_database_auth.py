import tempfile
import unittest
from pathlib import Path

import database


class AuthenticationDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_path = database.DATABASE_PATH
        database.DATABASE_PATH = Path(self.temp_dir.name) / "test_scans.db"
        database.initialise()

    def tearDown(self):
        database.DATABASE_PATH = self.original_path
        self.temp_dir.cleanup()

    def test_authentication_and_role_scoped_history(self):
        admin = database.create_user("admin_user", "strong-password", role="admin")
        user = database.create_user("student_user", "another-password")
        self.assertEqual(database.authenticate("ADMIN_USER", "strong-password")["role"], "admin")
        self.assertIsNone(database.authenticate("student_user", "incorrect-password"))

        database.save_scan("URL", "https://example.org", "No obvious warning signs found", 0, user["id"])
        database.save_scan("SMS", "Urgent account message", "Potential threat detected", 20, admin["id"])

        user_history = database.recent_scans(10, user["id"])
        self.assertEqual(len(user_history), 1)
        self.assertEqual(user_history[0]["username"], "student_user")
        self.assertEqual(database.statistics(user["id"])["total"], 1)

        admin_history = database.recent_scans(10)
        self.assertEqual(len(admin_history), 2)
        self.assertEqual(database.statistics()["total"], 2)

    def test_bootstrap_admin_runs_only_once(self):
        created = database.bootstrap_admin("cloud_admin", "strong-password")
        self.assertEqual(created["role"], "admin")
        self.assertIsNone(database.bootstrap_admin("other_admin", "another-password"))

    def test_failed_logins_temporarily_lock_an_account(self):
        database.create_user("locked_user", "correct-password")
        now = 1_000_000
        for offset in range(database.MAX_FAILED_LOGIN_ATTEMPTS - 1):
            user, message = database.authenticate_with_status("locked_user", "wrong-password", now + offset)
            self.assertIsNone(user)
            self.assertEqual(message, "Incorrect username or password.")

        user, message = database.authenticate_with_status("locked_user", "wrong-password", now + 5)
        self.assertIsNone(user)
        self.assertEqual(message, "Too many failed attempts. Try again in a few minutes.")

        user, message = database.authenticate_with_status("locked_user", "correct-password", now + 6)
        self.assertIsNone(user)
        self.assertEqual(message, "Too many failed attempts. Try again in a few minutes.")

        user, message = database.authenticate_with_status("locked_user", "correct-password", now + database.LOCKOUT_SECONDS + 6)
        self.assertIsNotNone(user)
        self.assertIsNone(message)


if __name__ == "__main__":
    unittest.main()
