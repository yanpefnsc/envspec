"""Tests for envspec.reporter and strict secret value redaction."""

from __future__ import annotations

import json
from pathlib import Path

from envspec.models import AuditReport, EnvRef, Issue, Severity
from envspec.reporter import (
    format_error_output,
    format_report,
    redact_value,
)
from envspec.validator import load_config, run_check


def test_redact_value_never_reveals_characters() -> None:
    assert redact_value(None) == ""
    assert redact_value("a") == "[REDACTED]"
    assert redact_value("abcd") == "[REDACTED]"
    assert redact_value("super_secret_token_value") == "[REDACTED]"


def test_format_report_text_json_and_github() -> None:
    issues = [
        Issue(
            code="INVALID_INT",
            severity=Severity.ERROR,
            message="Value for key 'PORT' must be an integer",
            file=".env",
            line=3,
            key="PORT",
            hint="Use digits only",
        ),
        Issue(
            code="UNREFERENCED_VAR",
            severity=Severity.WARNING,
            message="Variable 'UNUSED' is unused",
            file=".env",
            line=5,
            key="UNUSED",
        ),
    ]
    report = AuditReport(
        command="check",
        issues=issues,
        metadata={"env_keys": 2, "example_keys": 2, "files_scanned": 1},
    )

    text_out = format_report(report, fmt="text")
    assert "[ERROR] .env:3 (PORT) [INVALID_INT]" in text_out
    assert "hint: Use digits only" in text_out
    assert "1 error(s), 1 warning(s)" in text_out

    json_out = format_report(report, fmt="json")
    parsed = json.loads(json_out)
    assert parsed["status"] == "failed"
    assert parsed["exit_code"] == 1
    assert parsed["summary"] == {"errors": 1, "warnings": 1, "total_issues": 2}
    assert parsed["issues"][0]["code"] == "INVALID_INT"

    gh_out = format_report(report, fmt="github")
    assert "::error file=.env,line=3,title=INVALID_INT::[PORT]" in gh_out
    assert "::warning file=.env,line=5,title=UNREFERENCED_VAR::[UNUSED]" in gh_out


def test_format_github_escapes_special_chars_and_clean_notice() -> None:
    clean = AuditReport(command="check")
    assert format_report(clean, fmt="github") == "::notice title=envspec::envspec check passed with 0 issues"

    special = AuditReport(
        command="check",
        issues=[
            Issue(
                code="ERR:1,2",
                severity=Severity.ERROR,
                message="Line1\nLine2 100%",
                file="dir,1:2/file.env",
                line=1,
            )
        ],
    )
    gh = format_report(special, fmt="github")
    assert "file=dir%2C1%3A2/file.env" in gh
    assert "title=ERR%3A1%2C2" in gh
    assert "Line1%0ALine2 100%25" in gh


def test_format_scan_json_includes_references() -> None:
    report = AuditReport(
        command="scan",
        metadata={"files_scanned": 1, "literal_keys": ["PORT"], "dynamic_references": 0},
        references=[
            EnvRef(
                key="PORT",
                file="app.py",
                line=2,
                col=4,
                access_kind="os.environ[]",
                has_default=False,
            )
        ],
    )
    parsed = json.loads(format_report(report, fmt="json"))
    assert parsed["status"] == "passed"
    assert len(parsed["references"]) == 1
    assert parsed["references"][0]["key"] == "PORT"


def test_format_error_output() -> None:
    err_json = json.loads(format_error_output("Missing file", fmt="json"))
    assert err_json == {"status": "error", "exit_code": 2, "error": "Missing file"}
    assert format_error_output("Bad\nInput", fmt="github") == "::error title=ENVSPEC_ERROR::Bad%0AInput"
    assert format_error_output("Bad", fmt="text") == "Error: Bad"


def test_all_report_formats_redact_secret_values(tmp_path: Path) -> None:
    sentinel_secret = "SYNTHETIC_SENTINEL_SECRET_99887766"
    (tmp_path / ".env").write_text(
        f"PORT=not_an_int\nEXTRA_SECRET={sentinel_secret}\nAPI_TOKEN=changeme\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "PORT=8000\nAPI_TOKEN=<your-token>\n",
        encoding="utf-8",
    )
    (tmp_path / "envspec.toml").write_text(
        '[rules.PORT]\ntype = "int"\n[rules.EXTRA_SECRET]\nmin_length = 100\n',
        encoding="utf-8",
    )

    config = load_config(base_dir=tmp_path)
    report = run_check(config=config, base_dir=tmp_path, run_ast_scan=False)
    assert report.passed is False

    for fmt in ("text", "json", "github"):
        output = format_report(report, fmt=fmt)
        assert sentinel_secret not in output
        assert "not_an_int" not in output
