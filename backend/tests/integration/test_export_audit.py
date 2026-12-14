from app.db.models import AuditEvent


async def test_export_audit_preserves_legacy_entries_and_records_plaintext_by_format(api_app, api_client, login_as):
    admin = await login_as("admin")
    analyst = await login_as("analyst")

    # Existing entries keep the action and metadata recorded at export time.
    legacy_diff = {"format": "csv", "row_count": 4, "includes_plaintext": True}
    async with api_app.state.session_factory() as session:
        legacy = AuditEvent(actor="historical-analyst", action="export_csv", target_type="export", diff=legacy_diff)
        session.add(legacy)
        await session.commit()

    expected_privacy = {"csv": True, "xlsx": True, "xlsx-redacted": False}
    for export_format in expected_privacy:
        response = await api_client.get(f"/api/v1/exports/{export_format}", headers=analyst)
        assert response.status_code == 200

    response = await api_client.get("/api/v1/audit", headers=admin)
    assert response.status_code == 200
    exports = [row for row in response.json()["items"] if row["target_type"] == "export"]
    (historical,) = [row for row in exports if row["id"] == str(legacy.id)]
    assert historical["action"] == "export_csv"
    assert historical["diff"] == legacy_diff

    current = [row for row in exports if row["actor"] == "analyst"]
    assert len(current) == len(expected_privacy)
    assert {row["action"] for row in current} == {"findings.export"}
    assert {row["diff"]["format"]: row["diff"]["includes_plaintext"] for row in current} == expected_privacy


async def test_exports_set_cache_control_no_store(api_client, login_as):
    analyst = await login_as("analyst")
    for export_format in ("csv", "xlsx", "xlsx-redacted"):
        response = await api_client.get(f"/api/v1/exports/{export_format}", headers=analyst)
        assert response.status_code == 200
        assert response.headers.get("cache-control") == "no-store"

