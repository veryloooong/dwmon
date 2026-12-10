import pytest

from app.db.models import Source


@pytest.mark.parametrize(
    ("kind", "config", "key"),
    [
        ("telegram_channel", {"scratch_dir": "/var/lib/dwmon/scratch"}, "scratch_dir"),
        ("telegram_channel", {"session_path": "/var/lib/dwmon/sessions/tg"}, "session_path"),
        ("secretline", {"scratch_dir": "/var/lib/dwmon/scratch"}, "scratch_dir"),
        ("web_bs4", {"page_delay_sec": 1}, "page_delay_sec"),
        ("web_bs4", {"fields": {"user": ".user"}}, "user"),
        ("web_bs4", {"pagination": {"max_page": 4}}, "max_page"),
        (
            "rest_api",
            {
                "url": "https://fixture.invalid",
                "records_path": "records",
                "fields": {"domain": "host", "username": "user"},
                "extra": True,
            },
            "extra",
        ),
        ("manual_upload", {"max_bytes": 20}, "max_bytes"),
    ],
)
async def test_source_writes_reject_unsupported_config_keys(api_app, api_client, login_as, kind, config, key):
    headers = await login_as("admin")
    async with api_app.state.session_factory() as session:
        source = Source(name="existing", kind=kind)
        session.add(source)
        await session.commit()

    created = await api_client.post(
        "/api/v1/sources", headers=headers, json={"name": "new", "kind": kind, "config": config},
    )
    edited = await api_client.patch(f"/api/v1/sources/{source.id}", headers=headers, json={"config": config})
    for response in (created, edited):
        assert response.status_code == 422
        assert key in response.json()["detail"]


async def test_source_writes_reject_unknown_request_keys(api_app, api_client, login_as):
    headers = await login_as("admin")
    async with api_app.state.session_factory() as session:
        source = Source(name="existing", kind="telegram_channel")
        session.add(source)
        await session.commit()

    created = await api_client.post(
        "/api/v1/sources", headers=headers, json={"name": "new", "kind": "telegram_channel", "typo": True},
    )
    edited = await api_client.patch(f"/api/v1/sources/{source.id}", headers=headers, json={"typo": True})
    assert created.status_code == edited.status_code == 422


async def test_legacy_source_can_round_trip_supported_config(api_app, api_client, login_as):
    headers = await login_as("admin")
    supported = {"channel": "@synthetic", "max_run_minutes": 30}
    async with api_app.state.session_factory() as session:
        source = Source(name="existing", kind="telegram_channel", config={
            **supported, "scratch_dir": "/var/lib/dwmon/scratch",
            "session_path": "/var/lib/dwmon/sessions/tg", "skip_links": True,
        })
        session.add(source)
        await session.commit()

    listed = await api_client.get("/api/v1/sources", headers=headers)
    (editable,) = listed.json()
    assert editable["config"] == supported
    edited = await api_client.patch(
        f"/api/v1/sources/{source.id}", headers=headers, json={"config": editable["config"]},
    )
    assert edited.status_code == 200
    async with api_app.state.session_factory() as session:
        saved = await session.get(Source, source.id)
        assert saved.config == supported
