import subprocess
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet

from app.db.models import Base
from app.db.session import create_engine_and_sessionmaker
from app.repositories.sqlalchemy import SqlAlchemyArtifactRepository
from app.security.crypto import FernetPasswordCipher
from app.services.artifact_browser_service import ArtifactBrowserService, is_archive_filename
from app.services.retention_service import ArtifactRetentionService


@pytest.fixture
async def db_session():
    engine, factory = create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with factory() as session:
        yield session
    await engine.dispose()


def _make_services(session, tmp_path: Path):
    cipher = FernetPasswordCipher(Fernet.generate_key().decode())
    art_dir = tmp_path / "artifacts"
    scratch_dir = tmp_path / "scratch"
    repo = SqlAlchemyArtifactRepository(session)
    retention = ArtifactRetentionService(session, repo, art_dir, cipher=cipher)
    browser = ArtifactBrowserService(retention, scratch_dir=scratch_dir)
    return repo, retention, browser


async def test_streaming_decrypt_single_and_chunked_and_tamper_detection(db_session, tmp_path: Path) -> None:
    repo, retention, _browser = _make_services(db_session, tmp_path)

    small = await retention.retain_if_small(None, "note.txt", b"hello world\nline2", max_mb=5, ttl_days=7)
    out_small = tmp_path / "out_small.txt"
    retention.decrypt_to_path(small, out_small)
    assert out_small.read_bytes() == b"hello world\nline2"
    assert b"".join(retention.iter_decrypted_chunks(small)) == b"hello world\nline2"

    # Chunked failed archive (>1 chunk worth of bytes)
    payload = b"A" * (1024 * 1024 + 123)
    src = tmp_path / "big.zip"
    src.write_bytes(payload)
    with src.open("rb") as fh:
        saved = await retention.retain_failed_archive(
            uuid4(), 77, ".zip", fh, max_mb=5, ttl_days=7, original_filename="stealer dump (1).zip"
        )
    assert saved is True
    rows, total = await repo.list_paginated(limit=10, offset=0)
    assert total == 2
    chunked = next(r for r, _, _ in rows if r.filename.startswith("failed-telegram-77"))
    assert chunked.filename == "failed-telegram-77_stealer_dump__1_.zip"

    out_big = tmp_path / "out_big.zip"
    retention.decrypt_to_path(chunked, out_big)
    assert out_big.read_bytes() == payload

    # Fallback when original_filename is omitted
    with src.open("rb") as fh:
        await retention.retain_failed_archive(uuid4(), 78, ".rar", fh, max_mb=5, ttl_days=7)
    rows2, _ = await repo.list_paginated(limit=10, offset=0)
    fallback = next(r for r, _, _ in rows2 if r.filename.startswith("failed-telegram-78"))
    assert fallback.filename == "failed-telegram-78.rar"


async def test_preview_file_truncates_and_detects_binary(db_session, tmp_path: Path) -> None:
    _repo, retention, browser = _make_services(db_session, tmp_path)

    long_text = ("line of text\n" * 100).encode("utf-8")
    text_art = await retention.retain_if_small(None, "dump.txt", long_text, max_mb=5, ttl_days=7)
    preview = browser.preview_file(text_art, max_bytes=128)
    assert preview.status == "ok"
    assert preview.truncated is True
    assert preview.is_binary is False
    assert preview.byte_length == 128
    assert preview.total_size_bytes == len(long_text)

    bin_art = await retention.retain_if_small(None, "blob.bin", b"\x89PNG\r\n\x1a\n\x00\x00\x00", max_mb=5, ttl_days=7)
    bin_preview = browser.preview_file(bin_art, max_bytes=128)
    assert bin_preview.is_binary is True
    assert bin_preview.text == ""


async def test_archive_list_and_read_entry_plain_zip(db_session, tmp_path: Path) -> None:
    assert is_archive_filename("failed-telegram-1.zip") is True
    assert is_archive_filename("capture.html") is False

    repo, retention, browser = _make_services(db_session, tmp_path)
    work = tmp_path / "zip_src"
    (work / "folder").mkdir(parents=True)
    (work / "folder" / "passwords.txt").write_text("url: https://example.invalid\nuser: alice\n", encoding="utf-8")
    archive_path = tmp_path / "sample.zip"
    subprocess.run(["7z", "a", "-y", str(archive_path), "folder/passwords.txt"], cwd=work, check=True, capture_output=True)

    with archive_path.open("rb") as fh:
        await retention.retain_failed_archive(uuid4(), 101, ".zip", fh, max_mb=5, ttl_days=7, original_filename="sample.zip")
    rows, _ = await repo.list_paginated(limit=10, offset=0)
    art = rows[0][0]

    listed = browser.list_archive(art)
    assert listed.status == "ok"
    paths = [e.path for e in listed.entries if not e.is_dir]
    assert "folder/passwords.txt" in paths

    entry = browser.read_archive_entry(art, member_path="folder/passwords.txt")
    assert entry.status == "ok"
    assert "user: alice" in entry.text

    with pytest.raises(ValueError, match="Invalid archive member path"):
        browser.read_archive_entry(art, member_path="../etc/passwd")


async def test_archive_password_protected_7z_encrypted_headers(db_session, tmp_path: Path) -> None:
    repo, retention, browser = _make_services(db_session, tmp_path)
    work = tmp_path / "enc_src"
    work.mkdir()
    (work / "secret.txt").write_text("inside encrypted archive\n", encoding="utf-8")
    archive_path = tmp_path / "locked.7z"
    subprocess.run(
        ["7z", "a", "-y", "-pArchivePass42!", "-mhe=on", str(archive_path), "secret.txt"],
        cwd=work,
        check=True,
        capture_output=True,
    )

    with archive_path.open("rb") as fh:
        await retention.retain_failed_archive(uuid4(), 202, ".7z", fh, max_mb=5, ttl_days=7, original_filename="locked.7z")
    rows, _ = await repo.list_paginated(limit=10, offset=0)
    art = rows[0][0]

    no_pw = browser.list_archive(art)
    assert no_pw.status == "password_required"
    assert no_pw.entries == []

    wrong_pw = browser.list_archive(art, password="WrongPassword")
    assert wrong_pw.status == "wrong_password"
    assert wrong_pw.entries == []

    ok = browser.list_archive(art, password="ArchivePass42!")
    assert ok.status == "ok"
    assert [e.path for e in ok.entries if not e.is_dir] == ["secret.txt"]

    entry = browser.read_archive_entry(art, member_path="secret.txt", password="ArchivePass42!")
    assert entry.status == "ok"
    assert entry.text == "inside encrypted archive\n"
