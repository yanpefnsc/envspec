"""Tests for envspec.secret_check using clearly synthetic test fixtures."""

from __future__ import annotations

from pathlib import Path

from envspec.parser import parse_env_content
from envspec.secret_check import (
    is_placeholder_value,
    is_sensitive_key,
    scan_env_for_secrets,
    scan_paths_for_secrets,
)


def _synthetic_github_token() -> str:
    return "ghp_" + "9xKmPqRsTuVwXyZ0123456789AbCdEfGhIj"


def _synthetic_aws_key() -> str:
    return "AKIA" + "9876543210ABCDEF"


def _synthetic_stripe_key() -> str:
    return "sk_" + "live_" + "9876543210SynthKeyValue"


def _synthetic_high_entropy_secret() -> str:
    return "".join(chr(65 + (i * 7) % 26) + str(i % 10) for i in range(14))


def test_placeholder_values_recognized() -> None:
    assert is_placeholder_value("changeme") is True
    assert is_placeholder_value("your-api-key-here") is True
    assert is_placeholder_value("<your-secret>") is True
    assert is_placeholder_value("${MY_TOKEN}") is True
    assert is_placeholder_value("{{SECRET}}") is True
    assert is_placeholder_value("xxxxx") is True
    assert is_placeholder_value("postgresql://user:password@localhost:5432/app") is True

    assert is_placeholder_value("production") is False
    assert is_placeholder_value("https://api.service.internal:8443") is False


def test_sensitive_key_classification() -> None:
    assert is_sensitive_key("API_KEY") is True
    assert is_sensitive_key("JWT_SECRET") is True
    assert is_sensitive_key("DB_PASSWORD") is True
    assert is_sensitive_key("WEBHOOK_SIGNING_KEY") is True
    assert is_sensitive_key("STRIPE_PUBLIC_KEY") is False
    assert is_sensitive_key("RECAPTCHA_SITE_KEY") is False
    assert is_sensitive_key("APP_PORT") is False


def test_scan_env_for_secrets_catches_synthetic_leaks_and_redacts() -> None:
    gh_tok = _synthetic_github_token()
    aws_key = _synthetic_aws_key()
    stripe_key = _synthetic_stripe_key()
    entropy_val = _synthetic_high_entropy_secret()
    db_pass = "Xk9#" + "mP2vQ8rL4nW7"

    content = (
        f"GITHUB_TOKEN={gh_tok}\n"
        f"AWS_ACCESS_KEY_ID={aws_key}\n"
        f"STRIPE_KEY={stripe_key}\n"
        f"APP_SECRET={entropy_val}\n"
        f"DATABASE_URL=postgresql://produser:{db_pass}@db.prod.internal:5432/app\n"
    )
    parsed = parse_env_content(content, path=Path(".env.example"))
    issues = scan_env_for_secrets(parsed, file_label=".env.example")

    assert len(issues) == 5
    assert all(issue.code == "POTENTIAL_SECRET" for issue in issues)
    joined = "\n".join(issue.message + (issue.hint or "") for issue in issues)
    for raw_secret in (gh_tok, aws_key, stripe_key, entropy_val, db_pass):
        assert raw_secret not in joined


def test_scan_env_for_secrets_zero_false_positives_on_templates() -> None:
    content = (
        "GITHUB_TOKEN=your-github-token-here\n"
        "OPENAI_API_KEY=sk-your-openai-key-here-example\n"
        "APP_SECRET=<generate-a-random-secret>\n"
        "JWT_SECRET=${JWT_SECRET}\n"
        "DEV_SECRET=my-local-dev-secret-key\n"
        "DATABASE_URL=postgresql://user:password@localhost:5432/app\n"
        "STRIPE_PUBLIC_KEY=pk_test_1234567890abcdefghijklmnop\n"
        f"ALLOWED_SAMPLE={_synthetic_aws_key()} # envspec:ignore\n"
        "EMPTY_SECRET=\n"
    )
    parsed = parse_env_content(content, path=Path(".env.example"))
    issues = scan_env_for_secrets(parsed, file_label=".env.example")
    assert issues == []


def test_scan_paths_for_secrets_detects_private_key_and_skips_binary(tmp_path: Path) -> None:
    pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    py_file = tmp_path / "leaked.py"
    py_file.write_text(f'KEY = "{pem_header}"\n', encoding="utf-8")

    ignored_file = tmp_path / "docs.md"
    ignored_file.write_text(f"Token example: {_synthetic_github_token()} # envspec:ignore\n", encoding="utf-8")

    bin_file = tmp_path / "blob.env"
    bin_file.write_bytes(b"\x00\x01\x02" + _synthetic_github_token().encode("ascii"))

    issues = scan_paths_for_secrets([tmp_path], base_dir=tmp_path)
    assert len(issues) == 1
    assert issues[0].file == "leaked.py"
    assert issues[0].line == 1
    assert issues[0].code == "POTENTIAL_SECRET"
    assert pem_header not in issues[0].message
