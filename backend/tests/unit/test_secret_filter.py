import pytest

from app.domain.classifiers import password_sha256_prefix
from app.security.auth import ApiKeyService
from app.security.secret_filter import contains_secret, extract_secret_hash_candidates


@pytest.mark.parametrize(
    "sample",
    [
        "password=UltraSecret99!",
        "api_key: some-token-value",
        "Authorization: Bearer eyJfake.payload.sig",
        "https://admin:SuperPass99@portal.example.com/login",
        "https://admin:SecretPass99!@portal.monitored.example/login",
        "admin:SuperPass99@portal.example.com",
        "https://portal.monitored.example:alice@monitored.example:MyPass123!",
        "Check this leak portal.monitored.example:alice:MyPass123!",
        "jdoe:Summer2024!",
        "example.com,jdoe,Summer2024!,",
        "site.com,user@site.com,Passw0rd!,2024",
        "Check row example.com,jdoe,Summer2024!,2026-01-01 in paste",
        "alice@monitored.example:UltraSecret99!",
        "Check alice@monitored.example:Summer2026 in logs",
        "bob@vendor.test:abc123",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "sk-proj-abc1234567890abcdefghijklmnopqrstuvwxyz123456",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "Unlabelled token Xk9mP2vQ7nR4wL8zJ3cB6yF1tH5dN0",
        "dwmon_ab-12_CD34ef56GH78ij90KL",
    ],
)
def test_contains_secret_rejects_credentials_and_tokens(sample):
    assert contains_secret(sample) is True


def test_contains_secret_rejects_real_generated_dwmon_api_keys():
    # Exercise many generated token_urlsafe(32) keys including keys with '-' and '_'
    for _ in range(25):
        raw_key, _ = ApiKeyService.generate_key()
        assert contains_secret(f"Here is our key: {raw_key}") is True


def test_contains_secret_rejects_configured_provider_key():
    assert contains_secret("echo synthetic-provider-key-fixture", provider_key="synthetic-provider-key-fixture") is True


@pytest.mark.parametrize(
    "safe_prompt",
    [
        "Summarize P1 findings for alice@monitored.example on portal.monitored.example",
        "Check run 550e8400-e29b-41d4-a716-446655440000 and masked value Ult***********",
        "alice@monitored.example:Ult***********",
        "alice@monitored.example: show recent P1 findings",
        "Show findings from https://portal.monitored.example:8443/login since 2026-12-14T10:30:00Z",
        "List enabled telegram_channel sources and quota status",
        "Why did source secretline-3 fail at 05:00:00 UTC?",
        "Show top accounts by exposure for monitored.example",
        "Draft a web_bs4 source for https://paste.example.invalid/recent",
        "What does 192.0.2.10 show in recent findings?",
        "Filter findings by status:open source:secretline-3 domain:monitored.example",
        "CSV columns are domain,username,password,date,source,validity,notes",
        "Redacted row example.com,jdoe,Ult***********,",
        "example.com, jdoe, summarize open findings",
        "10.0.0.1,8.8.8.8,1.2.3.4",
        "filter:P1_critical",
        "Note:Check2",
    ],
)
def test_contains_secret_allows_normal_analyst_prompts(safe_prompt):
    assert contains_secret(safe_prompt, provider_key="synthetic-provider-key-fixture") is False


def test_extract_secret_hash_candidates_hashes_password_like_tokens_only():
    candidates = extract_secret_hash_candidates("Summarize findings for UltraSecret99! and msg 123456")
    assert password_sha256_prefix("UltraSecret99!") in candidates
    assert password_sha256_prefix("Summarize") not in candidates
    assert password_sha256_prefix("findings") not in candidates
    assert password_sha256_prefix("123456") not in candidates

