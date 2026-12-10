"""Tests for envspec.reporter and strict secret value redaction."""

from __future__ import annotations

import json
from pathlib import Path

from envspec import __version__
from envspec.models import AuditReport, EnvRef, Issue, Severity
from envspec.reporter import (
    ENVSPEC_INFO_URI,
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    SUPPORTED_FORMATS,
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

    for fmt in ("text", "json", "github", "sarif"):
        output = format_report(report, fmt=fmt)
        assert sentinel_secret not in output
        assert "not_an_int" not in output


def test_format_report_sarif_schema_rules_and_results(tmp_path: Path) -> None:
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
            code="INVALID_INT",
            severity=Severity.ERROR,
            message="Value for key 'WORKERS' must be an integer",
            file=".env",
            line=4,
            key="WORKERS",
        ),
        Issue(
            code="UNREFERENCED_VAR",
            severity=Severity.WARNING,
            message="Variable 'UNUSED' is unused",
            file=".env",
            line=5,
            key="UNUSED",
        ),
        Issue(
            code="MISSING_IN_ENV",
            severity=Severity.ERROR,
            message="Key 'DB_URL' is missing from .env",
            file=".env",
            line=None,
            key="DB_URL",
        ),
        Issue(
            code="UNDECLARED_IN_EXAMPLE",
            severity=Severity.ERROR,
            message="Code reads 'API_URL'",
            file=r".\src\app.py",
            line=12,
            key="API_URL",
        ),
        Issue(
            code="CUSTOM_CHECK_NOTE",
            severity=Severity.WARNING,
            message="Custom rule finding",
            file=str((tmp_path / "custom.env").resolve()),
            line=2,
        ),
    ]
    report = AuditReport(command="check", issues=issues)

    sarif_str = format_report(report, fmt="sarif")
    sarif = json.loads(sarif_str)

    assert sarif["$schema"] == SARIF_SCHEMA_URI
    assert sarif["version"] == SARIF_VERSION == "2.1.0"
    assert isinstance(sarif["runs"], list) and len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "envspec"
    assert driver["version"] == __version__
    assert driver["semanticVersion"] == __version__
    assert driver["informationUri"] == ENVSPEC_INFO_URI

    # Rules must be deduplicated while preserving first-seen order
    rules = driver["rules"]
    rule_ids = [r["id"] for r in rules]
    assert rule_ids == [
        "INVALID_INT",
        "UNREFERENCED_VAR",
        "MISSING_IN_ENV",
        "UNDECLARED_IN_EXAMPLE",
        "CUSTOM_CHECK_NOTE",
    ]
    assert len(rule_ids) == len(set(rule_ids))
    assert rules[0]["defaultConfiguration"]["level"] == "error"
    assert rules[1]["defaultConfiguration"]["level"] == "warning"

    results = run["results"]
    assert len(results) == len(issues)

    for res in results:
        assert res["ruleId"] == rules[res["ruleIndex"]]["id"]
        assert res["level"] in {"error", "warning", "note"}
        assert isinstance(res["message"]["text"], str) and res["message"]["text"]
        phys = res["locations"][0]["physicalLocation"]
        assert phys["region"]["startLine"] >= 1
        assert "\\" not in phys["artifactLocation"]["uri"]

    assert results[0]["level"] == "error"
    assert "Use digits only" in results[0]["message"]["text"]
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"] == {
        "uri": ".env",
        "uriBaseId": "%SRCROOT%",
    }
    assert results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 3

    assert results[2]["level"] == "warning"
    # When issue.line is None, startLine defaults to 1
    assert results[3]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    # Relative Windows-style ./src\app.py normalizes cleanly to src/app.py
    assert results[4]["locations"][0]["physicalLocation"]["artifactLocation"] == {
        "uri": "src/app.py",
        "uriBaseId": "%SRCROOT%",
    }
    assert results[5]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("file://")


def test_format_report_sarif_clean_global_and_secret_redaction(tmp_path: Path) -> None:
    assert "sarif" in SUPPORTED_FORMATS
    assert format_error_output("Missing file", fmt="sarif") == "Error: Missing file"

    clean_sarif = json.loads(format_report(AuditReport(command="scan"), fmt="sarif"))
    assert clean_sarif["version"] == "2.1.0"
    assert clean_sarif["runs"][0]["tool"]["driver"]["rules"] == []
    assert clean_sarif["runs"][0]["results"] == []

    # Global issue without a file omits locations cleanly
    global_report = AuditReport(
        command="check",
        issues=[Issue(code="GLOBAL_NOTE", severity=Severity.WARNING, message="Global notice")],
    )
    global_sarif = json.loads(format_report(global_report, fmt="sarif"))
    assert "locations" not in global_sarif["runs"][0]["results"][0]

    # Secret signature in .env.example is flagged without exposing raw value in SARIF
    synthetic_tok = "ghp_" + "9xKmPqRsTuVwXyZ0123456789AbCdEfGhIj"
    (tmp_path / ".env.example").write_text(f"GH_TOKEN={synthetic_tok}\n", encoding="utf-8")
    config = load_config(base_dir=tmp_path)
    secret_report = run_check(config=config, base_dir=tmp_path, use_env=False, run_ast_scan=False)
    sarif_text = format_report(secret_report, fmt="sarif")
    assert synthetic_tok not in sarif_text
    parsed = json.loads(sarif_text)
    assert parsed["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "POTENTIAL_SECRET"
    assert parsed["runs"][0]["results"][0]["level"] == "error"
    assert parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == ".env.example"
    assert parsed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
