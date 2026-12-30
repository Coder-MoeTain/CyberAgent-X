from cyberagent_x.cli import main
from cyberagent_x.storage import Store


def test_cli_backup_check_restore_and_prune_require_confirmation(tmp_path):
    database = tmp_path / "ops.sqlite3"
    backup = tmp_path / "backup.sqlite3"
    store = Store(str(database))
    store.save_report("keep-me", "fixture", {"assessment_id": "keep-me"})
    store.close()

    assert main(["db-backup", "--database", str(database), "--output", str(backup)]) == 0
    assert main(["db-check", "--database", str(backup)]) == 0
    assert main([
        "db-restore", "--database", str(database), "--input", str(backup),
        "--pre-restore-backup", str(tmp_path / "before-restore.sqlite3"),
    ]) == 2
    assert main([
        "db-prune", "--database", str(database), "--retention-days", "1",
        "--backup", str(tmp_path / "before-prune.sqlite3"),
    ]) == 2


def test_cli_refuses_to_backup_missing_database(tmp_path):
    assert main([
        "db-backup", "--database", str(tmp_path / "missing.sqlite3"),
        "--output", str(tmp_path / "backup.sqlite3"),
    ]) == 1
