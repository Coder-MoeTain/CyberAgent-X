from cyberagent_x.storage import Store


def test_in_memory_store_persists_between_operations():
    store = Store(":memory:")
    store.save_report("id-1", "demo", {"assessment_id": "id-1"})
    assert store.get_report("id-1") == {"assessment_id": "id-1"}
    store.add_audit("id-1", "done", {"ok": True})
    assert store.list_reports()[0]["assessment_id"] == "id-1"
    store.close()
