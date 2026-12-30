"""Thread-safe SQLite persistence layer."""
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class Store:
    def __init__(self, database_path: str):
        self.database_path = database_path
        if database_path != ":memory:":
            Path(database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(
            database_path, check_same_thread=False, timeout=10
        )
        self._connection.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self):
        with self._lock, self._connection:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA busy_timeout = 10000")
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS assessments (
                    assessment_id TEXT PRIMARY KEY,
                    project_name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS simulations (
                    simulation_id TEXT PRIMARY KEY,
                    project_name TEXT NOT NULL,
                    scenario_name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    report_json TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    assessment_id TEXT NOT NULL REFERENCES assessments(assessment_id),
                    event TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    details_json TEXT NOT NULL
                )"""
            )

    def save_report(self, assessment_id: str, project_name: str, report: dict[str, Any]):
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connection:
            self._connection.execute(
                "INSERT INTO assessments VALUES (?, ?, ?, ?)",
                (assessment_id, project_name, now, json.dumps(report)),
            )

    def get_report(self, assessment_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT report_json FROM assessments WHERE assessment_id = ?",
                (assessment_id,),
            ).fetchone()
        return json.loads(row["report_json"]) if row else None

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT report_json FROM assessments ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(row["report_json"]) for row in rows]

    def add_audit(self, assessment_id: str, event: str, details: dict[str, Any]):
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connection:
            self._connection.execute(
                """INSERT INTO audit_events
                   (assessment_id, event, created_at, details_json)
                   VALUES (?, ?, ?, ?)""",
                (assessment_id, event, now, json.dumps(details)),
            )

    def save_simulation(self, simulation_id: str, project_name: str, scenario_name: str, report: dict[str, Any]):
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connection:
            self._connection.execute(
                "INSERT INTO simulations VALUES (?, ?, ?, ?, ?)",
                (simulation_id, project_name, scenario_name, now, json.dumps(report)),
            )

    def get_simulation(self, simulation_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT report_json FROM simulations WHERE simulation_id = ?",
                (simulation_id,),
            ).fetchone()
        return json.loads(row["report_json"]) if row else None

    def list_simulations(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT report_json FROM simulations ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(row["report_json"]) for row in rows]

    def close(self):
        with self._lock:
            self._connection.close()
