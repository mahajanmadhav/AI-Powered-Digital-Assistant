"""SQLite persistence, user accounts, and role-scoped scan history."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import sqlite3
import time
from pathlib import Path

DATABASE_PATH = Path(__file__).parent / "security_scans.db"
PBKDF2_ITERATIONS = 260_000
MAX_FAILED_LOGIN_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 600
LOCKOUT_SECONDS = 600


def _connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"{salt.hex()}${digest.hex()}"


def _password_matches(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        candidate = _password_hash(password, bytes.fromhex(salt_hex)).split("$", 1)[1]
        return hmac.compare_digest(candidate, digest_hex)
    except (ValueError, TypeError):
        return False


def initialise() -> None:
    with _connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              username TEXT NOT NULL UNIQUE COLLATE NOCASE,
              password_hash TEXT NOT NULL,
              role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
              username_key TEXT PRIMARY KEY,
              failed_count INTEGER NOT NULL,
              first_failed_at INTEGER NOT NULL,
              locked_until INTEGER
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              input_type TEXT NOT NULL,
              content_preview TEXT NOT NULL,
              classification TEXT NOT NULL,
              risk_score INTEGER NOT NULL,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        if "user_id" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN user_id INTEGER REFERENCES users(id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, id DESC)")


def _validate_credentials(username: str, password: str) -> tuple[str, str]:
    username = username.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        raise ValueError("Use 3–32 letters, numbers, dots, underscores, or hyphens for the username.")
    if len(password) < 8:
        raise ValueError("Use a password with at least 8 characters.")
    return username, password


def admin_exists() -> bool:
    with _connection() as conn:
        return conn.execute("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1").fetchone() is not None


def bootstrap_admin(username: str, password: str) -> dict | None:
    """Create the first administrator from deployment secrets, if needed."""
    if admin_exists():
        return None
    return create_user(username, password, role="admin")


def create_user(username: str, password: str, role: str = "user") -> dict:
    username, password = _validate_credentials(username, password)
    if role not in {"admin", "user"}:
        raise ValueError("Invalid account role.")
    with _connection() as conn:
        try:
            cursor = conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, _password_hash(password), role),
            )
        except sqlite3.IntegrityError as error:
            raise ValueError("That username is already in use.") from error
        row = conn.execute("SELECT id, username, role, created_at FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone()
    return dict(row)


def _attempt_key(username: str) -> str:
    return username.strip().casefold()[:64]


def authenticate_with_status(username: str, password: str, now: int | None = None) -> tuple[dict | None, str | None]:
    """Authenticate while applying a per-username temporary lockout."""
    now = int(time.time()) if now is None else now
    attempt_key = _attempt_key(username)
    with _connection() as conn:
        attempt = conn.execute("SELECT failed_count, first_failed_at, locked_until FROM login_attempts WHERE username_key = ?", (attempt_key,)).fetchone()
        if attempt and attempt["locked_until"] and attempt["locked_until"] > now:
            return None, "Too many failed attempts. Try again in a few minutes."

        row = conn.execute("SELECT id, username, password_hash, role, created_at FROM users WHERE username = ? COLLATE NOCASE", (username.strip(),)).fetchone()
        if row and _password_matches(password, row["password_hash"]):
            conn.execute("DELETE FROM login_attempts WHERE username_key = ?", (attempt_key,))
            return {key: row[key] for key in ("id", "username", "role", "created_at")}, None

        if not attempt or now - attempt["first_failed_at"] >= LOGIN_WINDOW_SECONDS:
            failed_count = 1
            first_failed_at = now
        else:
            failed_count = attempt["failed_count"] + 1
            first_failed_at = attempt["first_failed_at"]
        locked_until = now + LOCKOUT_SECONDS if failed_count >= MAX_FAILED_LOGIN_ATTEMPTS else None
        conn.execute(
            "INSERT OR REPLACE INTO login_attempts (username_key, failed_count, first_failed_at, locked_until) VALUES (?, ?, ?, ?)",
            (attempt_key, failed_count, first_failed_at, locked_until),
        )
    if locked_until:
        return None, "Too many failed attempts. Try again in a few minutes."
    return None, "Incorrect username or password."


def authenticate(username: str, password: str) -> dict | None:
    user, _ = authenticate_with_status(username, password)
    return user


def get_user(user_id: int) -> dict | None:
    with _connection() as conn:
        row = conn.execute("SELECT id, username, role, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(row) if row else None


def list_users() -> list[dict]:
    with _connection() as conn:
        rows = conn.execute("SELECT id, username, role, created_at FROM users ORDER BY username COLLATE NOCASE").fetchall()
    return [dict(row) for row in rows]


def safe_preview(content: str, limit: int = 100) -> str:
    redacted = content.replace("\n", " ").strip()
    redacted = re.sub(r"(?i)(password|otp|pin|cvv)\s*[:=-]?\s*\S+", r"\1: [redacted]", redacted)
    return redacted[:limit] + ("…" if len(redacted) > limit else "")


def save_scan(input_type: str, content: str, classification: str, score: int, user_id: int) -> None:
    with _connection() as conn:
        conn.execute(
            "INSERT INTO scans (input_type, content_preview, classification, risk_score, user_id) VALUES (?, ?, ?, ?, ?)",
            (input_type, safe_preview(content), classification, score, user_id),
        )


def recent_scans(limit: int = 10, user_id: int | None = None) -> list[dict]:
    query = """
        SELECT scans.input_type, scans.content_preview, scans.classification, scans.risk_score,
               scans.created_at, scans.user_id, users.username
        FROM scans LEFT JOIN users ON users.id = scans.user_id
    """
    parameters: tuple = ()
    if user_id is not None:
        query += " WHERE scans.user_id = ?"
        parameters = (user_id,)
    query += " ORDER BY scans.id DESC LIMIT ?"
    with _connection() as conn:
        rows = conn.execute(query, parameters + (limit,)).fetchall()
    legacy_labels = {
        "Safe-looking": "No obvious warning signs found",
        "Suspicious": "Potential threat detected",
        "High-Risk": "Potential threat detected",
    }
    records = [dict(row) for row in rows]
    for record in records:
        record["classification"] = legacy_labels.get(record["classification"], record["classification"])
        record["username"] = record["username"] or "Legacy / unassigned"
    return records


def statistics(user_id: int | None = None) -> dict[str, int]:
    where = ""
    parameters: tuple = ()
    if user_id is not None:
        where = " WHERE user_id = ?"
        parameters = (user_id,)
    with _connection() as conn:
        row = conn.execute(f"""SELECT COUNT(*) AS total,
            SUM(classification IN ('Potential threat detected', 'Suspicious', 'High-Risk')) AS potential_threats,
            SUM(classification IN ('No obvious warning signs found', 'Safe-looking')) AS no_obvious
            FROM scans{where}""", parameters).fetchone()
    return {"total": row["total"] or 0, "potential_threats": row["potential_threats"] or 0, "no_obvious": row["no_obvious"] or 0}
