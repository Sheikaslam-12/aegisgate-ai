"""SQLite persistence layer for AegisGate AI compliance receipts and step-up queue."""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path
from typing import Iterator

GENESIS_HASH = "0" * 64
_DEFAULT_DB_PATH = Path(__file__).resolve().parents[1] / "data" / "aegisgate.db"


class DatabaseManager:
    """Thread-safe SQLite database manager for audit ledger and step-up workflow."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        resolved = db_path or os.getenv("AEGIS_DB_PATH") or _DEFAULT_DB_PATH
        self.db_path = Path(resolved)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.initialize()

    @property
    def lock(self) -> threading.RLock:
        """Expose re-entrant lock for atomic hash-chain transactions."""
        return self._lock

    def connect(self) -> sqlite3.Connection:
        """Open a configured SQLite connection with row dictionary access."""
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def initialize(self) -> None:
        """Create required tables and indexes if they do not exist."""
        with self._lock:
            conn = self.connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS audit_receipts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        receipt_id TEXT UNIQUE NOT NULL,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        user_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        department TEXT NOT NULL,
                        policy TEXT NOT NULL,
                        action TEXT NOT NULL,
                        action_reason TEXT NOT NULL,
                        masked_prompt TEXT NOT NULL,
                        detections_json TEXT NOT NULL,
                        latency_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        receipt_hash TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_audit_timestamp
                        ON audit_receipts(id DESC);

                    CREATE TABLE IF NOT EXISTS step_up_requests (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        request_id TEXT UNIQUE NOT NULL,
                        receipt_id TEXT NOT NULL,
                        timestamp TEXT NOT NULL,
                        user_id TEXT NOT NULL,
                        department TEXT NOT NULL,
                        policy TEXT NOT NULL,
                        masked_prompt TEXT NOT NULL,
                        redacted_prompt TEXT NOT NULL,
                        risk_reasons_json TEXT NOT NULL,
                        detections_json TEXT NOT NULL,
                        status TEXT NOT NULL,
                        reviewed_by TEXT,
                        reviewed_at TEXT,
                        admin_comment TEXT,
                        approved_ai_response TEXT
                    );

                    CREATE INDEX IF NOT EXISTS idx_stepup_status
                        ON step_up_requests(status, id DESC);
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def clear_all(self) -> None:
        """Clear all audit receipts and step-up requests (used for demo reset/tests)."""
        with self._lock:
            conn = self.connect()
            try:
                conn.execute("DELETE FROM step_up_requests;")
                conn.execute("DELETE FROM audit_receipts;")
                conn.execute("DELETE FROM sqlite_sequence WHERE name IN ('audit_receipts', 'step_up_requests');")
                conn.commit()
            finally:
                conn.close()

    def count_receipts(self) -> int:
        """Return total number of stored cryptographic audit receipts."""
        with self._lock:
            conn = self.connect()
            try:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_receipts;").fetchone()
                return int(row["cnt"]) if row else 0
            finally:
                conn.close()

    def count_pending_step_ups(self) -> int:
        """Return count of pending Compliance Admin step-up approvals."""
        with self._lock:
            conn = self.connect()
            try:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM step_up_requests WHERE status = 'PENDING';"
                ).fetchone()
                return int(row["cnt"]) if row else 0
            finally:
                conn.close()


def iter_rows(conn: sqlite3.Connection, query: str, params: tuple = ()) -> Iterator[sqlite3.Row]:
    """Stream rows lazily for CSV exports and full-chain verification."""
    cursor = conn.execute(query, params)
    for row in cursor:
        yield row
