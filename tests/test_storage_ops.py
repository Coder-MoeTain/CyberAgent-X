from datetime import UTC, datetime, timedelta

import pytest

from cyberagent_x.storage import Store


def test_online_backup_verifies_and_restore_recovers_data(tmp_path):
    database = tmp_path / "live.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    store = Store(str(database))
    store.save_report("assessment-1", "project-a", {"assessment_id": "assessment-1"})
    result = store.backup(str(backup))
    assert result["integrity"] == "ok"
    assert Store.verify_database(str(backup))["integrity"] == "ok"

    store.save_report("assessment-2", "project-b", {"assessment_id": "assessment-2"})
    assert store.get_report("assessment-2") is not None
    restored = store.restore(str(backup))
    assert restored["integrity"] == "ok"
    assert store.get_report("assessment-1") is not None
    assert store.get_report("assessment-2") is None
    store.close()


def test_backup_refuses_overwriting_live_database(tmp_path):
    database = tmp_path / "live.sqlite3"
    store = Store(str(database))
    with pytest.raises(ValueError):
        store.backup(str(database))
    store.close()


def test_retention_prunes_old_records_and_keeps_latest(tmp_path):
    database = tmp_path / "retention.sqlite3"
    store = Store(str(database))
    old = (datetime.now(UTC) - timedelta(days=30)).isoformat()
    with store._connection:
        for index in range(3):
            store._connection.execute(
                "INSERT INTO assessments VALUES (?, ?, ?, ?)",
                (f"a-{index}", "project", old, '{"finding_count":0}'),
            )
            store._connection.execute(
                "INSERT INTO audit_events(assessment_id,event,created_at,details_json) VALUES (?,?,?,?)",
                (f"a-{index}", "test", old, "{}"),
            )
            store._connection.execute(
                "INSERT INTO simulations VALUES (?, ?, ?, ?, ?)",
                (f"s-{index}", "project", "scenario", old, '{"alert_count":0}'),
            )
    counts = store.prune_older_than(retention_days=7, keep_latest=1)
    assert counts == {
        "assessments_deleted": 2,
        "simulations_deleted": 2,
        "telemetry_events_deleted": 0,
        "telemetry_alerts_deleted": 0,
    }
    assert len(store.list_reports(10)) == 1
    assert len(store.list_simulations(10)) == 1
    remaining_audits = store._connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
    assert remaining_audits == 1
    store.close()


def test_database_check_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        Store.verify_database(str(tmp_path / "missing.sqlite3"))
