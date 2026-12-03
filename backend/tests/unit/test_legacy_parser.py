from datetime import UTC, date, datetime

from app.domain.legacy_parser import LegacyNoteParser


def test_parse_oathnet_note() -> None:
    note = (
        "OathNet manual HTML extract: monitored.net.example; file oathnet_monitored_net.html; "
        "URL ftp://upload2.monitored.net.example/; stolen 2024-02-10; discovered 2026-10-09; "
        "victim hash 4f530c210f15; host upload2.monitored.net.example; email domain monitored.net.example; "
        "Monitored company-domain account; plaintext in stealer log; "
        "HIBP Pwned Passwords: seen 13,516 times; not validated; no login test performed"
    )
    parsed = LegacyNoteParser().parse("OathNet: stealer log", note)
    assert parsed.source_url == "ftp://upload2.monitored.net.example/"
    assert parsed.raw_source_file == "oathnet_monitored_net.html"
    assert parsed.login_host == "upload2.monitored.net.example"
    assert parsed.victim_hash == "4f530c210f15"
    assert parsed.hibp_pwned_count == 13516
    assert parsed.discovered_at == datetime(2026, 10, 9, tzinfo=UTC)
    assert parsed.occurred_date_hint == date(2024, 2, 10)
    # The fixture contains scraper provenance only. Analyst notes should stay empty.
    assert parsed.admin_notes is None


def test_parse_intelx_note() -> None:
    note = (
        "IntelX leaks.public.general; Exploit.in/68.txt; systemid 8bbbbd9d; "
        "plaintext in dump; HIBP Pwned Passwords: seen 294,877 times; "
        "not validated; no login test performed"
    )
    parsed = LegacyNoteParser().parse("IntelX: Exploit.in combo list", note)
    assert parsed.raw_source_file == "Exploit.in/68.txt"
    assert parsed.external_record_id == "8bbbbd9d"
    assert parsed.hibp_pwned_count == 294877
    assert parsed.legacy_metadata.get("intelx_bucket") == "leaks.public.general"


def test_parse_insecureweb_note() -> None:
    note = (
        "InsecureWeb dark web api export; leak Apollo; victim domain monitored.example; "
        "breachId _BXU-X4BrUxqdHyeLjVD; employee flag true; retrieved 2026-11-05; "
        "censored password (asterisks); HIBP not applicable to masked value; "
        "not validated; no login test performed"
    )
    parsed = LegacyNoteParser().parse("InsecureWeb: dark web api", note)
    assert parsed.breach_name == "Apollo"
    assert parsed.external_record_id == "_BXU-X4BrUxqdHyeLjVD"
    assert parsed.retrieved_at == datetime(2026, 11, 5, tzinfo=UTC)
    assert parsed.legacy_metadata.get("employee_flag") is True


def test_parse_secretline_and_telegram_notes() -> None:
    sl_note = (
        "Secretline ULP dump _10.000.054___Free___Url_Login_Pass_.txt; host viecoi.vn; "
        "email domain monitored.example; Monitored company-domain account; plaintext in combo dump; "
        "retrieved 2026-11-25; not validated; no login test performed"
    )
    parsed_sl = LegacyNoteParser().parse("Secretline: ulp dump", sl_note)
    assert parsed_sl.raw_source_file == "_10.000.054___Free___Url_Login_Pass_.txt"
    assert parsed_sl.login_host == "viecoi.vn"
    assert parsed_sl.retrieved_at == datetime(2026, 11, 25, tzinfo=UTC)

    # The Telegram export stores its source filename as a bare token in the note.
    tg_note = (
        "Telegram channel drop 1000000003 1000000003_2026-11-26_4207; "
        "host www.monitored-services.example; email domain none; "
        "local username on Monitored service host; email not captured; "
        "plaintext in channel drop; retrieved 2026-11-27; not validated; no login test performed"
    )
    parsed_tg = LegacyNoteParser().parse("Telegram: channel drop", tg_note)
    assert parsed_tg.raw_source_file == "1000000003_2026-11-26_4207"
    assert parsed_tg.login_host == "www.monitored-services.example"
    assert parsed_tg.retrieved_at == datetime(2026, 11, 27, tzinfo=UTC)


def test_parse_breachdirectory_note() -> None:
    note = (
        "BreachDirectory RapidAPI func=auto; source LinkedIn.com; "
        "censored password (asterisks); API retrieval 2026-11-03; "
        "not validated; no login test performed; HIBP not applicable to masked value"
    )
    parsed = LegacyNoteParser().parse("BreachDirectory (RapidAPI)", note)
    assert parsed.breach_name == "LinkedIn.com"
    assert parsed.retrieved_at == datetime(2026, 11, 3, tzinfo=UTC)
    assert parsed.admin_notes is None
