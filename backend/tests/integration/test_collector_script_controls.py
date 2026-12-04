import pytest

SCRIPTS = "/api/v1/collector-scripts"
DRAFT = {
    "name": "Synthetic review fixture",
    "code": "# synthetic script for review only\n",
    "policy": {"pages": {"fixture.example.invalid": ["/public"]}, "downloads": {}},
}


@pytest.fixture(autouse=True)
def use_test_scratch(api_app, tmp_path):
    api_app.state.settings.scratch_dir = str(tmp_path)


@pytest.mark.parametrize("principal", ["viewer", "analyst", "admin-api-key"])
async def test_script_review_requires_an_admin_browser_session(api_client, login_as, principal):
    admin = await login_as("admin")
    draft = await api_client.post(SCRIPTS, headers=admin, json=DRAFT)
    assert draft.status_code == 201
    detail = f"{SCRIPTS}/{draft.json()['id']}"

    if principal == "admin-api-key":
        key = await api_client.post(
            "/api/v1/auth/api-keys", headers=admin, json={"name": "synthetic-script-review", "scopes": ["admin"]}
        )
        assert key.status_code == 201
        headers = {"Authorization": f"Bearer {key.json()['api_key']}"}
    else:
        headers = await login_as(principal)

    # A valid account or scoped key still cannot use the script review endpoints.
    assert (await api_client.get("/api/v1/auth/me", headers=headers)).status_code == 200
    assert (await api_client.get(SCRIPTS, headers=headers)).status_code == 403
    assert (await api_client.get(detail, headers=headers)).status_code == 403
    assert (await api_client.post(SCRIPTS, headers=headers, json=DRAFT)).status_code == 403


async def test_script_source_text_is_returned_only_in_review_detail(api_client, login_as):
    admin = await login_as("admin")
    draft = await api_client.post(SCRIPTS, headers=admin, json=DRAFT)
    assert draft.status_code == 201
    version = draft.json()
    assert "code" not in version

    listed = await api_client.get(SCRIPTS, headers=admin)
    reviewed = await api_client.get(f"{SCRIPTS}/{version['id']}", headers=admin)
    audit = await api_client.get("/api/v1/audit", headers=admin)
    assert listed.status_code == reviewed.status_code == audit.status_code == 200
    (summary,) = listed.json()
    assert summary["id"] == version["id"]
    assert summary["sha256"] == version["sha256"]
    assert "code" not in summary
    assert reviewed.json()["code"] == DRAFT["code"]

    # The audit record identifies the reviewed artifact without copying its body or policy.
    (event,) = [item for item in audit.json()["items"] if item["target_id"] == version["id"]]
    assert event["action"] == "collector_script_uploaded"
    assert event["diff"] == {"sha256": version["sha256"]}


async def test_invalid_script_upload_does_not_echo_submitted_code(api_client, login_as):
    admin = await login_as("admin")
    code_marker = "synthetic-invalid-review-marker"
    invalid = await api_client.post(SCRIPTS, headers=admin, json={**DRAFT, "code": f"# {code_marker}\0"})

    assert invalid.status_code == 422
    assert code_marker not in invalid.text
    listed = await api_client.get(SCRIPTS, headers=admin)
    assert listed.status_code == 200
    assert listed.json() == []
