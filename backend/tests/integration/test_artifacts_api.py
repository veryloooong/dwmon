import subprocess
from pathlib import Path
from uuid import uuid4

from app.repositories.sqlalchemy import SqlAlchemyArtifactRepository
from app.services.retention_service import ArtifactRetentionService


async def test_artifacts_api_rbac_preview_archive_password_and_admin_only_download(
    api_client, api_app, login_as, tmp_path: Path
):
    art_dir = tmp_path / "artifacts"
    scratch_dir = tmp_path / "scratch"
    api_app.state.settings = api_app.state.settings.model_copy(
        update={"artifact_dir": str(art_dir), "scratch_dir": str(scratch_dir)}
    )

    # Seed one plain HTML artifact and one password-protected 7z archive
    work = tmp_path / "src"
    work.mkdir()
    (work / "creds.txt").write_text("host: example.invalid\nuser: alice\n", encoding="utf-8")
    locked_7z = tmp_path / "locked.7z"
    subprocess.run(
        ["7z", "a", "-y", "-pSecretArchive99!", "-mhe=on", str(locked_7z), "creds.txt"],
        cwd=work,
        check=True,
        capture_output=True,
    )

    async with api_app.state.session_factory() as session:
        retention = ArtifactRetentionService(
            session, SqlAlchemyArtifactRepository(session), art_dir, cipher=api_app.state.cipher
        )
        html_art = await retention.retain_if_small(
            None, "capture.html", b"<html><body><h1>Capture</h1></body></html>", max_mb=5, ttl_days=7
        )
        with locked_7z.open("rb") as fh:
            await retention.retain_failed_archive(
                uuid4(), 55, ".7z", fh, max_mb=5, ttl_days=7, original_filename="locked.7z"
            )
        await session.commit()

    admin_h = await login_as("admin")
    analyst_h = await login_as("analyst")
    viewer_h = await login_as("viewer")

    # Viewer is blocked from artifacts entirely
    assert (await api_client.get("/api/v1/artifacts", headers=viewer_h)).status_code == 403
    assert (await api_client.post(f"/api/v1/artifacts/{html_art.id}/preview", headers=viewer_h)).status_code == 403
    assert (await api_client.get(f"/api/v1/artifacts/{html_art.id}/download", headers=viewer_h)).status_code == 403

    # Analyst can list and preview plain HTML artifact
    listed = await api_client.get("/api/v1/artifacts", headers=analyst_h)
    assert listed.status_code == 200
    items = listed.json()["items"]
    assert listed.json()["total"] == 2
    archive_item = next(i for i in items if i["is_archive"])
    assert archive_item["filename"] == "failed-telegram-55_locked.7z"

    preview = await api_client.post(f"/api/v1/artifacts/{html_art.id}/preview", headers=analyst_h)
    assert preview.status_code == 200
    assert preview.json()["status"] == "ok"
    assert "<h1>Capture</h1>" in preview.json()["text"]

    # Analyst can unlock & browse password-protected archive
    no_pw = await api_client.post(
        f"/api/v1/artifacts/{archive_item['id']}/archive/list",
        headers=analyst_h,
        json={"password": ""},
    )
    assert no_pw.status_code == 200
    assert no_pw.json()["status"] == "password_required"

    unlocked = await api_client.post(
        f"/api/v1/artifacts/{archive_item['id']}/archive/list",
        headers=analyst_h,
        json={"password": "SecretArchive99!"},
    )
    assert unlocked.status_code == 200
    assert unlocked.json()["status"] == "ok"
    assert [e["path"] for e in unlocked.json()["entries"] if not e["is_dir"]] == ["creds.txt"]

    entry = await api_client.post(
        f"/api/v1/artifacts/{archive_item['id']}/archive/entry",
        headers=analyst_h,
        json={"member_path": "creds.txt", "password": "SecretArchive99!"},
    )
    assert entry.status_code == 200
    assert "user: alice" in entry.json()["text"]

    # Downloads are restricted to ADMIN only
    assert (await api_client.get(f"/api/v1/artifacts/{html_art.id}/download", headers=analyst_h)).status_code == 403
    assert (
        await api_client.post(
            f"/api/v1/artifacts/{archive_item['id']}/archive/download-entry",
            headers=analyst_h,
            json={"member_path": "creds.txt", "password": "SecretArchive99!"},
        )
    ).status_code == 403

    # Admin can download both raw artifact and single archive entry
    dl = await api_client.get(f"/api/v1/artifacts/{html_art.id}/download", headers=admin_h)
    assert dl.status_code == 200
    assert dl.headers.get("x-content-type-options") == "nosniff"
    assert "attachment" in dl.headers.get("content-disposition", "")
    assert b"<h1>Capture</h1>" in dl.content

    dl_entry = await api_client.post(
        f"/api/v1/artifacts/{archive_item['id']}/archive/download-entry",
        headers=admin_h,
        json={"member_path": "creds.txt", "password": "SecretArchive99!"},
    )
    assert dl_entry.status_code == 200
    assert b"user: alice" in dl_entry.content

    # Audit events logged, archive password never leaked
    audit = await api_client.get("/api/v1/audit", headers=admin_h)
    assert "SecretArchive99!" not in audit.text
    actions = {e["action"] for e in audit.json()["items"] if e["target_type"] == "artifact"}
    assert {"artifact.preview", "artifact.browse", "artifact.download"}.issubset(actions)
