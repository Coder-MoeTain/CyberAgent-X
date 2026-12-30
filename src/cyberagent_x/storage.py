"""Small SQLite persistence layer."""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class Store:
    def __init__(self, database_path: str):
        self.database_path = database_path
        if database_path != ":memory:":
            Path(database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        return sqlite3.connect(self.database_path)

    def _initialize(self):
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS assessments (
                assessment_id TEXT PRIMARY KEY,
                project_name TEXT NOT NULL,
                created_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assessment_id TEXT NOT NULL,
                event TEXT NOT NULL,
                created_at TEXT NOT NULL,
                details_json TEXT NOT NULL
            )""")

    def save_report(self, assessment_id: str, project_name: str, report: dict[str, Any]):
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO assessments VALUES (?, ?, ?, ?)",
                (assessment_id, project_name, now, json.dumps(report)),
            )

    def get_report(self, assessment_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM assessments WHERE assessment_id = ?",
                (assessment_id,),
            ).fetchone()
        return json.loads(row[0]) if row else None

    def add_audit(self, assessment_id: str, event: str, details: dict[str, Any]):
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (assessment_id,event,created_at,details_json) VALUES (?,?,?,?)",
                (assessment_id, event, now, json.dumps(details)),
            )
