"""Unit tests for secret and canary redaction."""

from iacsentinel.redaction import redact, redact_payload


def test_redact_canary_tokens():
    text = "description = \"IAC_SENTINEL_CANARY_998877\""
    out = redact(text)
    assert "IAC_SENTINEL_CANARY_998877" not in out
    assert "[REDACTED:CANARY]" in out


def test_redact_aws_access_key_and_secret_kv():
    text = (
        'aws_access_key = "AKIAIOSFODNN7EXAMPLE"\n'
        'aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n'
        'db_password = "SuperSecretPassword123!"\n'
    )
    out = redact(text)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in out
    assert "SuperSecretPassword123!" not in out
    assert "[REDACTED:AWS_ACCESS_KEY]" in out
    assert "[REDACTED:SECRET]" in out


def test_redact_preserves_terraform_var_references():
    text = 'password = var.db_password'
    assert redact(text) == text


def test_redact_private_key_and_github_token():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    gh = "token: ghp_1234567890abcdefghij1234567890"
    assert "[REDACTED:PRIVATE_KEY]" in redact(pem)
    assert "[REDACTED:GITHUB_TOKEN]" in redact(gh)


def test_redact_payload_recursive():
    payload = {
        "snippet": "password = 'mySecretValue99'",
        "nested": ["IAC_SENTINEL_CANARY_ABC", 42],
    }
    sanitized = redact_payload(payload)
    assert "mySecretValue99" not in sanitized["snippet"]
    assert "IAC_SENTINEL_CANARY_ABC" not in sanitized["nested"][0]
    assert sanitized["nested"][1] == 42
