"""Thread-safe SQLite persistence, online backup, restore, and retention."""
import json
import os
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


class Store:
    def __init__(self, database_path: str):
        self.database_path = database_path
        if database_path != ":memory:":
            Path(database_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(database_path, check_same_thread=False, timeout=30)
        self._connection.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self):
        with self._lock, self._connection:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA busy_timeout = 30000")
            self._connection.execute("PRAGMA synchronous = FULL")
            if self.database_path != ":memory:":
                self._connection.execute("PRAGMA journal_mode = WAL")
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )"""
            )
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
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS system_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    details_json TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id TEXT PRIMARY KEY,
                    received_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    host TEXT NOT NULL,
                    actor TEXT,
                    event_json TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_telemetry_host_received ON telemetry_events(host, received_at)"
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_telemetry_actor_received ON telemetry_events(actor, received_at)"
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS telemetry_alerts (
                    alert_id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    host TEXT NOT NULL,
                    actor TEXT,
                    event_count INTEGER NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    recommendations_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(1, ?)",
                (datetime.now(UTC).isoformat(),),
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(2, ?)",
                (datetime.now(UTC).isoformat(),),
            )
            columns = {
                row[1] for row in self._connection.execute("PRAGMA table_info(telemetry_alerts)")
            }
            if "fingerprint" not in columns:
                self._connection.execute("ALTER TABLE telemetry_alerts ADD COLUMN fingerprint TEXT")
            self._connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_telemetry_alert_fingerprint ON telemetry_alerts(fingerprint)"
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(3, ?)",
                (datetime.now(UTC).isoformat(),),
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(4, ?)",
                (datetime.now(UTC).isoformat(),),
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    alert_id TEXT NOT NULL UNIQUE,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT NOT NULL,
                    status TEXT NOT NULL,
                    assignee TEXT,
                    resolution TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS incident_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    evidence_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    content TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS incident_activity (
                    activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_incidents_status_updated ON incidents(status, updated_at)"
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(5, ?)",
                (datetime.now(UTC).isoformat(),),
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS threat_indicators (
                    indicator_id TEXT PRIMARY KEY,
                    stix_id TEXT NOT NULL UNIQUE,
                    indicator_type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    attack_ids_json TEXT NOT NULL,
                    source TEXT NOT NULL,
                    valid_until TEXT,
                    created_at TEXT NOT NULL
                )"""
            )
            self._connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_threat_indicator_value ON threat_indicators(indicator_type, value)"
            )
            self._connection.execute(
                """CREATE TABLE IF NOT EXISTS threat_matches (
                    match_id TEXT PRIMARY KEY,
                    indicator_id TEXT NOT NULL REFERENCES threat_indicators(indicator_id),
                    event_id TEXT NOT NULL,
                    host TEXT NOT NULL,
                    matched_at TEXT NOT NULL,
                    UNIQUE(indicator_id, event_id)
                )"""
            )
            self._connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(6, ?)",
                (datetime.now(UTC).isoformat(),),
            )

    def record_system_event(self, event: str, details: dict[str, Any] | None = None):
        with self._lock, self._connection:
            self._connection.execute(
                "INSERT INTO system_audit_events(event, created_at, details_json) VALUES (?, ?, ?)",
                (event, datetime.now(UTC).isoformat(), json.dumps(details or {})),
            )

    def save_report(self, assessment_id: str, project_name: str, report: dict[str, Any]):
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connection:
            self._connection.execute(
                "INSERT INTO assessments VALUES (?, ?, ?, ?)",
                (assessment_id, project_name, now, json.dumps(report)),
            )
            self._connection.execute(
                "INSERT INTO system_audit_events(event, created_at, details_json) VALUES (?, ?, ?)",
                ("assessment.persisted", now, json.dumps({"assessment_id": assessment_id})),
            )

    def get_report(self, assessment_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT report_json FROM assessments WHERE assessment_id = ?", (assessment_id,)
            ).fetchone()
        return json.loads(row["report_json"]) if row else None

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT report_json FROM assessments ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(row["report_json"]) for row in rows]

    def add_audit(self, assessment_id: str, event: str, details: dict[str, Any]):
        with self._lock, self._connection:
            self._connection.execute(
                """INSERT INTO audit_events(assessment_id, event, created_at, details_json)
                   VALUES (?, ?, ?, ?)""",
                (assessment_id, event, datetime.now(UTC).isoformat(), json.dumps(details)),
            )

    def save_simulation(self, simulation_id: str, project_name: str, scenario_name: str, report: dict[str, Any]):
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connection:
            self._connection.execute(
                "INSERT INTO simulations VALUES (?, ?, ?, ?, ?)",
                (simulation_id, project_name, scenario_name, now, json.dumps(report)),
            )
            self._connection.execute(
                "INSERT INTO system_audit_events(event, created_at, details_json) VALUES (?, ?, ?)",
                ("simulation.persisted", now, json.dumps({"simulation_id": simulation_id})),
            )

    def get_simulation(self, simulation_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT report_json FROM simulations WHERE simulation_id = ?", (simulation_id,)
            ).fetchone()
        return json.loads(row["report_json"]) if row else None

    def list_simulations(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT report_json FROM simulations ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(row["report_json"]) for row in rows]

    @staticmethod
    def verify_database(path: str) -> dict[str, Any]:
        source = Path(path).expanduser().resolve()
        if not source.is_file():
            raise FileNotFoundError(f"Database file not found: {source}")
        connection = sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True, timeout=10)
        try:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            required = {"assessments", "simulations", "audit_events"}
            missing = sorted(required - tables)
            if integrity != "ok" or missing:
                raise ValueError(f"Database verification failed: integrity={integrity}; missing={missing}")
            return {"integrity": integrity, "tables": sorted(tables), "size_bytes": source.stat().st_size}
        finally:
            connection.close()

    def backup(self, destination: str) -> dict[str, Any]:
        target = Path(destination).expanduser().resolve()
        if self.database_path != ":memory:" and target == Path(self.database_path).expanduser().resolve():
            raise ValueError("Backup destination must differ from the live database.")
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".partial")
        if temporary.exists():
            temporary.unlink()
        try:
            with self._lock:
                output = sqlite3.connect(str(temporary))
                try:
                    self._connection.backup(output)
                    output.execute("PRAGMA integrity_check")
                    output.commit()
                finally:
                    output.close()
            verification = self.verify_database(str(temporary))
            os.replace(temporary, target)
            self.record_system_event("database.backup.completed", {"destination": str(target)})
            return {"path": str(target), **verification}
        finally:
            if temporary.exists():
                temporary.unlink()

    def restore(self, source_path: str) -> dict[str, Any]:
        source = Path(source_path).expanduser().resolve()
        if self.database_path != ":memory:" and source == Path(self.database_path).expanduser().resolve():
            raise ValueError("Restore source must differ from the live database.")
        verification = self.verify_database(str(source))
        with self._lock:
            incoming = sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True, timeout=10)
            try:
                incoming.backup(self._connection)
            finally:
                incoming.close()
            self._initialize()
        self.record_system_event("database.restore.completed", {"source": str(source)})
        return verification

    def prune_older_than(self, retention_days: int, keep_latest: int = 10) -> dict[str, int]:
        if retention_days < 1 or keep_latest < 0:
            raise ValueError("retention_days must be positive and keep_latest cannot be negative.")
        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).isoformat()
        with self._lock, self._connection:
            old_ids = [
                row[0] for row in self._connection.execute(
                    """SELECT assessment_id FROM assessments
                       WHERE created_at < ?
                       AND assessment_id NOT IN (
                           SELECT assessment_id FROM assessments ORDER BY created_at DESC LIMIT ?
                       )""",
                    (cutoff, keep_latest),
                ).fetchall()
            ]
            if old_ids:
                self._connection.executemany(
                    "DELETE FROM audit_events WHERE assessment_id = ?", [(item,) for item in old_ids]
                )
                self._connection.executemany(
                    "DELETE FROM assessments WHERE assessment_id = ?", [(item,) for item in old_ids]
                )
            sim_ids = [
                row[0] for row in self._connection.execute(
                    """SELECT simulation_id FROM simulations
                       WHERE created_at < ?
                       AND simulation_id NOT IN (
                           SELECT simulation_id FROM simulations ORDER BY created_at DESC LIMIT ?
                       )""",
                    (cutoff, keep_latest),
                ).fetchall()
            ]
            if sim_ids:
                self._connection.executemany(
                    "DELETE FROM simulations WHERE simulation_id = ?", [(item,) for item in sim_ids]
                )
            old_event_ids = [
                row[0] for row in self._connection.execute(
                    """SELECT event_id FROM telemetry_events
                       WHERE received_at < ?
                       AND event_id NOT IN (
                           SELECT event_id FROM telemetry_events ORDER BY received_at DESC LIMIT ?
                       )""",
                    (cutoff, keep_latest),
                ).fetchall()
            ]
            if old_event_ids:
                self._connection.executemany(
                    "DELETE FROM telemetry_events WHERE event_id = ?", [(item,) for item in old_event_ids]
                )
            old_alert_ids = [
                row[0] for row in self._connection.execute(
                    """SELECT alert_id FROM telemetry_alerts
                       WHERE created_at < ?
                       AND alert_id NOT IN (
                           SELECT alert_id FROM telemetry_alerts ORDER BY created_at DESC LIMIT ?
                       )""",
                    (cutoff, keep_latest),
                ).fetchall()
            ]
            if old_alert_ids:
                self._connection.executemany(
                    "DELETE FROM telemetry_alerts WHERE alert_id = ?", [(item,) for item in old_alert_ids]
                )
            counts = {
                "assessments_deleted": len(old_ids),
                "simulations_deleted": len(sim_ids),
                "telemetry_events_deleted": len(old_event_ids),
                "telemetry_alerts_deleted": len(old_alert_ids),
            }
            self._connection.execute(
                "INSERT INTO system_audit_events(event, created_at, details_json) VALUES (?, ?, ?)",
                ("database.retention.pruned", datetime.now(UTC).isoformat(), json.dumps(counts)),
            )
        return counts

    def ingest_telemetry(self, events: list[dict[str, Any]]) -> tuple[int, int, list[str]]:
        now = datetime.now(UTC).isoformat()
        inserted = 0
        accepted_ids = []
        with self._lock, self._connection:
            for event in events:
                cursor = self._connection.execute(
                    """INSERT OR IGNORE INTO telemetry_events
                       (event_id, received_at, source, event_type, severity, host, actor, event_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event["event_id"], now, event["source"], event["event_type"],
                        event["severity"], event["host"], event.get("actor"),
                        json.dumps(event),
                    ),
                )
                inserted += cursor.rowcount
                if cursor.rowcount == 1:
                    accepted_ids.append(event["event_id"])
            self._connection.execute(
                "INSERT INTO system_audit_events(event, created_at, details_json) VALUES (?, ?, ?)",
                ("telemetry.ingested", now, json.dumps({"received": len(events), "accepted": inserted})),
            )
        return inserted, len(events) - inserted, accepted_ids

    def save_telemetry_alerts(self, alerts: list[dict[str, Any]]):
        now = datetime.now(UTC).isoformat()
        with self._lock, self._connection:
            for alert in alerts:
                self._connection.execute(
                    """INSERT OR IGNORE INTO telemetry_alerts
                       (alert_id, rule_id, title, severity, host, actor, event_count,
                        first_seen, last_seen, evidence_json, recommendations_json, status, created_at, fingerprint)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)""",
                    (
                        alert["alert_id"], alert["rule_id"], alert["title"], alert["severity"],
                        alert["host"], alert.get("actor"), alert["event_count"],
                        alert["first_seen"], alert["last_seen"],
                        json.dumps(alert["evidence_event_ids"]),
                        json.dumps(alert["recommendations"]), now, alert.get("fingerprint"),
                    ),
                )

    def recent_telemetry_events(self, minutes: int = 15, limit: int = 5000) -> list[dict[str, Any]]:
        if minutes < 1 or minutes > 1440 or limit < 1 or limit > 20000:
            raise ValueError("invalid telemetry correlation window or limit")
        cutoff = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        with self._lock:
            rows = self._connection.execute(
                """SELECT event_json FROM telemetry_events
                   WHERE received_at >= ? ORDER BY received_at DESC LIMIT ?""",
                (cutoff, limit),
            ).fetchall()
        return [json.loads(row["event_json"]) for row in rows]

    def list_telemetry_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT event_json FROM telemetry_events ORDER BY received_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(row["event_json"]) for row in rows]

    def list_telemetry_alerts(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                """SELECT alert_id, rule_id, title, severity, host, actor, event_count,
                          first_seen, last_seen, evidence_json, recommendations_json, status
                   FROM telemetry_alerts ORDER BY created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["evidence_event_ids"] = json.loads(item.pop("evidence_json"))
            item["recommendations"] = json.loads(item.pop("recommendations_json"))
            result.append(item)
        return result

    def alert_exists(self, alert_id: str) -> bool:
        with self._lock:
            row = self._connection.execute(
                "SELECT 1 FROM telemetry_alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
        return row is not None

    def create_incident(self, incident: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock, self._connection:
            self._connection.execute(
                """INSERT INTO incidents
                   (incident_id, alert_id, title, severity, description, status, assignee,
                    resolution, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, 'open', ?, NULL, ?, ?)""",
                (incident["incident_id"], incident["alert_id"], incident["title"],
                 incident["severity"], incident["description"], incident.get("assignee"),
                 incident["created_at"], incident["created_at"]),
            )
            self._connection.execute(
                """INSERT INTO incident_activity(incident_id, actor, action, details_json, created_at)
                   VALUES (?, ?, 'incident.created', ?, ?)""",
                (incident["incident_id"], actor, json.dumps({"alert_id": incident["alert_id"]}),
                 incident["created_at"]),
            )
        return self.get_incident(incident["incident_id"])

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_incidents(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._connection.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._connection.execute(
                    "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(row) for row in rows]

    def update_incident(self, incident_id: str, changes: dict[str, Any], actor: str) -> dict[str, Any] | None:
        allowed = {"status", "assignee", "resolution"}
        if not changes or set(changes) - allowed:
            raise ValueError("invalid incident update fields")
        now = datetime.now(UTC).isoformat()
        assignments = ", ".join(f"{key} = ?" for key in changes)
        values = list(changes.values())
        with self._lock, self._connection:
            cursor = self._connection.execute(
                f"UPDATE incidents SET {assignments}, updated_at = ? WHERE incident_id = ?",
                (*values, now, incident_id),
            )
            if cursor.rowcount == 0:
                return None
            self._connection.execute(
                """INSERT INTO incident_activity(incident_id, actor, action, details_json, created_at)
                   VALUES (?, ?, 'incident.updated', ?, ?)""",
                (incident_id, actor, json.dumps(changes), now),
            )
        return self.get_incident(incident_id)

    def add_incident_evidence(self, evidence: dict[str, Any], actor: str) -> dict[str, Any]:
        with self._lock, self._connection:
            self._connection.execute(
                """INSERT INTO incident_evidence
                   (evidence_id, incident_id, evidence_type, source, content_sha256,
                    content, collected_at, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (evidence["evidence_id"], evidence["incident_id"], evidence["evidence_type"],
                 evidence["source"], evidence["content_sha256"], evidence["content"],
                 evidence["collected_at"], evidence["created_at"]),
            )
            self._connection.execute(
                """INSERT INTO incident_activity(incident_id, actor, action, details_json, created_at)
                   VALUES (?, ?, 'evidence.added', ?, ?)""",
                (evidence["incident_id"], actor,
                 json.dumps({"evidence_id": evidence["evidence_id"],
                             "content_sha256": evidence["content_sha256"]}),
                 evidence["created_at"]),
            )
        return evidence

    def list_incident_evidence(self, incident_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM incident_evidence WHERE incident_id = ? ORDER BY created_at",
                (incident_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_incident_activity(self, incident_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM incident_activity WHERE incident_id = ? ORDER BY activity_id",
                (incident_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_threat_indicators(self, indicators: list[dict[str, Any]]) -> int:
        now = datetime.now(UTC).isoformat()
        inserted = 0
        with self._lock, self._connection:
            for item in indicators:
                cursor = self._connection.execute(
                    """INSERT INTO threat_indicators
                       (indicator_id, stix_id, indicator_type, value, name, severity,
                        attack_ids_json, source, valid_until, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(stix_id) DO UPDATE SET
                        indicator_type=excluded.indicator_type, value=excluded.value,
                        name=excluded.name, severity=excluded.severity,
                        attack_ids_json=excluded.attack_ids_json, valid_until=excluded.valid_until""",
                    (item["indicator_id"], item["stix_id"], item["indicator_type"], item["value"],
                     item["name"], item["severity"], json.dumps(item["attack_ids"]),
                     item["source"], item.get("valid_until"), now),
                )
                inserted += max(cursor.rowcount, 0)
            self._connection.execute(
                "INSERT INTO system_audit_events(event, created_at, details_json) VALUES (?, ?, ?)",
                ("threat_intel.imported", now, json.dumps({"indicators": len(indicators)})),
            )
        return inserted

    def list_threat_indicators(self, limit: int = 2000) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM threat_indicators ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["attack_ids"] = json.loads(item.pop("attack_ids_json"))
            result.append(item)
        return result

    def save_threat_matches(self, matches: list[dict[str, Any]]) -> int:
        inserted = 0
        with self._lock, self._connection:
            for item in matches:
                cursor = self._connection.execute(
                    """INSERT OR IGNORE INTO threat_matches
                       (match_id, indicator_id, event_id, host, matched_at)
                       VALUES (?, ?, ?, ?, ?)""",
                    (item["match_id"], item["indicator_id"], item["event_id"],
                     item["host"], item["matched_at"]),
                )
                inserted += cursor.rowcount
        return inserted

    def list_threat_matches(self, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute(
                """SELECT m.match_id, m.indicator_id, i.indicator_type, i.value AS indicator_value,
                          m.event_id, m.host, i.severity, i.attack_ids_json, m.matched_at
                   FROM threat_matches m JOIN threat_indicators i ON i.indicator_id=m.indicator_id
                   ORDER BY m.matched_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["attack_ids"] = json.loads(item.pop("attack_ids_json"))
            result.append(item)
        return result

    def health_check(self) -> dict[str, Any]:
        with self._lock:
            integrity = self._connection.execute("PRAGMA quick_check").fetchone()[0]
            version_row = self._connection.execute(
                "SELECT MAX(version) AS version FROM schema_migrations"
            ).fetchone()
            counts = {
                "assessments": self._connection.execute("SELECT COUNT(*) FROM assessments").fetchone()[0],
                "telemetry_events": self._connection.execute("SELECT COUNT(*) FROM telemetry_events").fetchone()[0],
                "open_incidents": self._connection.execute(
                    "SELECT COUNT(*) FROM incidents WHERE status NOT IN ('resolved', 'closed')"
                ).fetchone()[0],
            }
        return {
            "database_integrity": integrity,
            "schema_version": version_row["version"] if version_row else None,
            "counts": counts,
            "ready": integrity == "ok",
        }

    def close(self):
        with self._lock:
            self._connection.close()
