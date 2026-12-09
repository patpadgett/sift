from __future__ import annotations

from sift.redact import redact


def test_redacts_password_assignments():
    text = 'login user=alice password="hunter2" failed'
    redacted = redact(text)
    assert "hunter2" not in redacted
    assert "password" in redacted
    assert "[REDACTED]" in redacted


def test_redacts_single_quoted_and_unquoted_passwords():
    assert "s3cr3t" not in redact("password='s3cr3t'")
    assert "s3cr3t" not in redact("password=s3cr3t")
    assert "***" not in redact("api_key=***")


def test_redacts_bearer_and_basic_auth():
    text = (
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123 "
        "Authorization: Basic dXNlcjpwYXNz"
    )
    redacted = redact(text)
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "dXNlcjpwYXNz" not in redacted
    assert "Bearer [REDACTED]" in redacted
    assert "Basic [REDACTED]" in redacted


def test_redacts_api_keys_and_cloud_tokens():
    text = "\n".join(
        [
            "api_key=sk-live-abcdefghijklmnopqrstuvwxyz",
            "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "github_token=ghp_" + "a" * 30,
            "slack=xoxb-" + "1234567890" + "-abcdef",
            "google=AIza" + "B" * 35,
        ]
    )
    redacted = redact(text)
    for secret in (
        "sk-live-abcdefghijklmnopqrstuvwxyz",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "ghp_" + "a" * 30,
        "xoxb-" + "1234567890" + "-abcdef",
        "AIza" + "B" * 35,
    ):
        assert secret not in redacted
    assert "[REDACTED]" in redacted


def test_redacts_private_key_blocks():
    text = (
        "before\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA7secretmaterial\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
        "after"
    )
    redacted = redact(text)
    assert "MIIEowIBAAKCAQEA7secretmaterial" not in redacted
    assert "BEGIN OPENSSH" not in redacted
    assert "[REDACTED]" in redacted


def test_redaction_is_idempotent():
    text = "password=hunter2 token=***\nAuthorization: Bearer abcdef1234567890\n"
    once = redact(text)
    assert redact(once) == once


def test_redaction_leaves_non_secret_lines_alone():
    text = "host app[1]: INFO request completed status=200 latency=12ms\n"
    assert redact(text) == text

def test_redacts_jwt_tokens():
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "dozjgNryP4J3jVmNHl0w5N_XgL0n3AAA"
    )
    redacted = redact(f"auth header value {token} seen")
    assert token not in redacted
    assert "[REDACTED]" in redacted


def test_redacts_url_embedded_credentials():
    text = "connecting to postgres://admin:p4ssw0rd@db.internal:5432/app"
    redacted = redact(text)
    assert "p4ssw0rd" not in redacted
    assert "postgres://admin:[REDACTED]@db.internal" in redacted


def test_redacts_gitlab_personal_access_tokens():
    redacted = redact("token glpat-abcdefghijklmnopqrst used")
    assert "glpat-abcdefghijklmnopqrst" not in redacted
    assert "[REDACTED]" in redacted
