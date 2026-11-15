"""Small SQLite persistence layer for completed, non-sensitive scans."""
from __future__ import annotations

import sqlite3
from pathlib import Path

DATABASE_PATH = Path(__file__).parent / "security_scans.db"


def _connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialise() -> None:
    with _connection() as conn:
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


def safe_preview(content: str, limit: int = 100) -> str:
    # Avoid retaining obvious credentials and keep only a compact record for a demo history.
    redacted = content.replace("\n", " ").strip()
    redacted = __import__("re").sub(r"(?i)(password|otp|pin|cvv)\s*[:=-]?\s*\S+", r"\1: [redacted]", redacted)
    return redacted[:limit] + ("…" if len(redacted) > limit else "")


def save_scan(input_type: str, content: str, classification: str, score: int) -> None:
    with _connection() as conn:
        conn.execute("INSERT INTO scans (input_type, content_preview, classification, risk_score) VALUES (?, ?, ?, ?)",
                     (input_type, safe_preview(content), classification, score))


def recent_scans(limit: int = 10) -> list[dict]:
    with _connection() as conn:
        rows = conn.execute("SELECT input_type, content_preview, classification, risk_score, created_at FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    legacy_labels = {
        "Safe-looking": "No obvious warning signs found",
        "Suspicious": "Potential threat detected",
        "High-Risk": "Potential threat detected",
    }
    records = [dict(row) for row in rows]
    for record in records:
        record["classification"] = legacy_labels.get(record["classification"], record["classification"])
    return records


def statistics() -> dict[str, int]:
    with _connection() as conn:
        row = conn.execute("""SELECT COUNT(*) AS total,
            SUM(classification IN ('Potential threat detected', 'Suspicious', 'High-Risk')) AS potential_threats
            , SUM(classification IN ('No obvious warning signs found', 'Safe-looking')) AS no_obvious
            FROM scans""").fetchone()
    return {"total": row["total"] or 0, "potential_threats": row["potential_threats"] or 0, "no_obvious": row["no_obvious"] or 0}
