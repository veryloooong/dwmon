from datetime import date

import pytest

from app.domain import classifiers
from app.domain.classifiers import (
    DEFAULT_COMPANY_DOMAINS,
    DEFAULT_EXCLUSION_PATTERNS,
    build_dedupe_key,
    classify_identity,
    classify_severity,
    email_domain,
    is_excluded_match,
    is_hash_or_cipher,
    is_third_party,
    mask_password,
    matches_scope_target,
    normalize_domain_and_url,
    password_sha256_prefix,
    password_status,
)
from app.domain.enums import IdentityClass, PasswordStatus, Severity


def test_email_domain_and_third_party() -> None:
    assert email_domain("Alice@Monitored.example") == "monitored.example"
    assert email_domain("localadmin") == ""
    assert not is_third_party("alice@monitored.example", DEFAULT_COMPANY_DOMAINS)
    assert not is_third_party("localadmin", DEFAULT_COMPANY_DOMAINS)
    assert is_third_party("partner@gmail.com", DEFAULT_COMPANY_DOMAINS)
    assert not is_third_party("u@portal-a.test", DEFAULT_COMPANY_DOMAINS)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("0x1234abcd", True),
        ("5f4dcc3b5aa765d61d8327deb882cf99", True),
        ("a" * 40, True),
        ("b" * 64, True),
        ("QWxhZGRpbjpvcGVuIHNlc2FtZQ==", True),
        ("plainpass123", False),
        ("abcde", False),
    ],
)
def test_is_hash_or_cipher(value: str, expected: bool) -> None:
    assert is_hash_or_cipher(value) is expected


def test_password_status_rules() -> None:
    assert password_status("") == PasswordStatus.NONE
    assert password_status("?") == PasswordStatus.NONE
    # Five and six characters straddle the minimum length for a plaintext candidate.
    assert password_status("12345") == PasswordStatus.NONE
    assert password_status("123456") == PasswordStatus.LEAKED
    assert password_status("pa**word") == PasswordStatus.PARTIAL
    assert password_status("5f4dcc3b5aa765d61d8327deb882cf99") == PasswordStatus.PARTIAL
    assert password_status("abc=") == PasswordStatus.PARTIAL


def test_mask_password_exact_censor_parity() -> None:
    assert mask_password("") == ""
    assert mask_password("?") == "?"
    assert mask_password("a") == "*"
    assert mask_password("abc") == "***"
    assert mask_password("abcd") == "abc*"
    assert mask_password("Secret123") == "Sec******"


def test_password_sha256_prefix() -> None:
    assert password_sha256_prefix("") is None
    pref = password_sha256_prefix("Secret123")
    assert pref is not None and len(pref) == 16


def test_normalize_domain_and_url() -> None:
    dom, url = normalize_domain_and_url("VieCoi.vn/dang-ky-nha-tuyen-dung.html", None)
    assert dom == "viecoi.vn"
    assert url == "https://VieCoi.vn/dang-ky-nha-tuyen-dung.html"

    # An explicitly supplied source URL takes precedence over one inferred from the domain field.
    dom2, url2 = normalize_domain_and_url(
        "https://identity.monitored.example:443/adfs/ls",
        "https://identity.monitored.example/adfs/ls",
    )
    assert dom2 == "identity.monitored.example"
    assert url2 == "https://identity.monitored.example/adfs/ls"


def test_classify_identity_and_exclusions() -> None:
    assert is_excluded_match("falsematch1.example.br", "bob", DEFAULT_EXCLUSION_PATTERNS)
    assert not is_excluded_match("identity.monitored.example", "alice@monitored.example", DEFAULT_EXCLUSION_PATTERNS)

    assert (
        classify_identity("login.microsoftonline.com", "alice@monitored.example", DEFAULT_COMPANY_DOMAINS)
        == IdentityClass.COMPANY_EMAIL
    )
    assert (
        classify_identity("payroll.monitored.example", "admin", DEFAULT_COMPANY_DOMAINS)
        == IdentityClass.COMPANY_LOCAL
    )
    assert (
        classify_identity("license.monitored.example", "cust@vendor.example", DEFAULT_COMPANY_DOMAINS)
        == IdentityClass.THIRD_PARTY
    )
    assert (
        classify_identity("mt.dev.portal-a.test", "admin@monitoreduk.onmicrosoft.com", DEFAULT_COMPANY_DOMAINS)
        == IdentityClass.TENANT_VARIANT
    )
    assert (
        classify_identity("github.com", "user@gmail.com", DEFAULT_COMPANY_DOMAINS)
        == IdentityClass.EXTERNAL_SITE
    )


def test_exclusion_match_with_exhausted_budget_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(classifiers, "_EXCLUSION_MATCH_TIMEOUT_SECONDS", 0.0, raising=False)

    assert is_excluded_match("identity.monitored.example", "alice", ("alice",)) is True
    assert not matches_scope_target("identity.monitored.example", "alice", DEFAULT_COMPANY_DOMAINS, ("alice",))


def test_exclusion_searches_share_the_observation_budget_and_fail_closed_on_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 0.0
    real_compile = classifiers.regex.compile

    class SearchWithSimulatedDelay:
        def search(self, value: str, *, timeout: float) -> None:
            nonlocal now
            now += min(timeout, 0.003)
            if timeout < 0.003:
                raise TimeoutError

    def compile_pattern(pattern: str, flags: int):
        return SearchWithSimulatedDelay() if pattern == "internal" else real_compile(pattern, flags)

    monkeypatch.setattr(classifiers, "monotonic", lambda: now, raising=False)
    monkeypatch.setattr(classifiers.regex, "compile", compile_pattern)

    assert is_excluded_match("example.com", "alice", ("internal", "alice")) is True
    assert now == pytest.approx(0.005)


def test_exclusion_match_skips_legacy_duplicate_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    compiled_patterns: list[str] = []
    real_compile = classifiers.regex.compile

    def record_compile(pattern: str, flags: int):
        compiled_patterns.append(pattern)
        return real_compile(pattern, flags)

    monkeypatch.setattr(classifiers.regex, "compile", record_compile)

    assert is_excluded_match("example.com", "alice", ("internal", "internal", "alice"))
    assert compiled_patterns == ["internal", "alice"]
    assert "internal" not in classifiers._REGEX_CACHE


def test_classify_severity() -> None:
    assert (
        classify_severity(IdentityClass.COMPANY_EMAIL, PasswordStatus.LEAKED, "identity.monitored.example", DEFAULT_COMPANY_DOMAINS)
        == Severity.P1_CANDIDATE
    )
    assert (
        classify_severity(IdentityClass.COMPANY_EMAIL, PasswordStatus.LEAKED, "example.com", DEFAULT_COMPANY_DOMAINS)
        == Severity.P2
    )
    assert (
        classify_severity(IdentityClass.THIRD_PARTY, PasswordStatus.LEAKED, "license.monitored.example", DEFAULT_COMPANY_DOMAINS)
        == Severity.P3
    )
    assert (
        classify_severity(IdentityClass.COMPANY_EMAIL, PasswordStatus.NONE, "monitored.example", DEFAULT_COMPANY_DOMAINS)
        == Severity.INFO
    )


def test_build_dedupe_key() -> None:
    # Username casing is normalized. Password casing distinguishes findings.
    k1 = build_dedupe_key("Alice@Monitored.example", "Secret123", "monitored.example", date(2026, 1, 1), "Secretline: ulp dump")
    k2 = build_dedupe_key("alice@monitored.example", "Secret123", "monitored.example", date(2026, 1, 1), "Secretline: ulp dump")
    k3 = build_dedupe_key("alice@monitored.example", "secret123", "monitored.example", date(2026, 1, 1), "Secretline: ulp dump")
    assert k1 == k2
    assert k1 != k3
    assert len(k1) == 64


def test_matches_scope_target() -> None:
    rules = DEFAULT_COMPANY_DOMAINS, DEFAULT_EXCLUSION_PATTERNS
    assert matches_scope_target("identity.monitored.example", "bob@gmail.com", *rules)
    assert matches_scope_target("github.com", "alice@monitored.example", *rules)
    assert not matches_scope_target("monitored-internal.example.net", "bob@gmail.com", *rules)
    assert not matches_scope_target("portal.example.com", "admin@monitoreduk.onmicrosoft.com", *rules)
    assert not matches_scope_target("example.com", "monitored_svc", *rules)

    # Password-only rg hit (unrelated host + unrelated username) must be rejected
    assert not matches_scope_target("example.com", "bob@gmail.com", *rules)

    # False-positive substrings must be rejected even if domain/user looks similar
    assert not matches_scope_target("falsematch1.example", "monitored@falsematch1.example", *rules)
    assert not matches_scope_target("falsematch2.example", "monitored_admin", *rules)


def test_removed_domain_is_outside_collection_scope() -> None:
    assert not matches_scope_target("identity.monitored.example", "fixture@monitored.example", ("subsidiary.test",), ())
