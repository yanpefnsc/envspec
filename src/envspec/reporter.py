"""Output formatting and secret-safe redaction for envspec."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from envspec.models import AuditReport, Issue, Severity

if TYPE_CHECKING:
    from envspec.validator import InitResult, SyncResult

SUPPORTED_FORMATS: tuple[str, ...] = ("text", "json", "github", "sarif")
SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
ENVSPEC_INFO_URI = "https://github.com/yanpefnsc/envspec"


@dataclass(frozen=True, slots=True)
class _SarifRuleMeta:
    name: str
    short_description: str
    default_level: str = "error"
    tags: tuple[str, ...] = ("configuration",)


_SARIF_RULE_METADATA: dict[str, _SarifRuleMeta] = {
    "POTENTIAL_SECRET": _SarifRuleMeta(
        name="PotentialSecret",
        short_description="Potential secret or credential detected in repository or template file.",
        default_level="error",
        tags=("security", "secrets"),
    ),
    "PLACEHOLDER_IN_ENV": _SarifRuleMeta(
        name="PlaceholderInEnv",
        short_description="Template placeholder value found in runtime .env file.",
        default_level="error",
        tags=("configuration", "dotenv"),
    ),
    "REQUIRED_MISSING": _SarifRuleMeta(
        name="RequiredMissing",
        short_description="Required environment variable is missing from .env.",
        default_level="error",
        tags=("configuration", "dotenv"),
    ),
    "REQUIRED_EMPTY": _SarifRuleMeta(
        name="RequiredEmpty",
        short_description="Required environment variable has an empty value.",
        default_level="error",
        tags=("configuration", "dotenv"),
    ),
    "MISSING_IN_ENV": _SarifRuleMeta(
        name="MissingInEnv",
        short_description="Variable declared in .env.example is missing from .env.",
        default_level="error",
        tags=("configuration", "drift"),
    ),
    "EXTRA_IN_ENV": _SarifRuleMeta(
        name="ExtraInEnv",
        short_description="Variable present in .env is not documented in .env.example.",
        default_level="error",
        tags=("configuration", "drift"),
    ),
    "UNDECLARED_IN_EXAMPLE": _SarifRuleMeta(
        name="UndeclaredInExample",
        short_description="Environment variable referenced in source code is missing from .env.example.",
        default_level="error",
        tags=("configuration", "drift"),
    ),
    "UNDECLARED_IN_ENV": _SarifRuleMeta(
        name="UndeclaredInEnv",
        short_description="Required environment variable referenced in source code is missing from .env.",
        default_level="error",
        tags=("configuration", "drift"),
    ),
    "UNREFERENCED_VAR": _SarifRuleMeta(
        name="UnreferencedVar",
        short_description="Declared environment variable is not referenced in scanned source code.",
        default_level="warning",
        tags=("configuration", "maintainability"),
    ),
    "DYNAMIC_ENV_ACCESS": _SarifRuleMeta(
        name="DynamicEnvAccess",
        short_description="Dynamic environment variable lookup cannot be verified statically.",
        default_level="error",
        tags=("configuration", "static-analysis"),
    ),
    "INVALID_INT": _SarifRuleMeta(
        name="InvalidInt",
        short_description="Environment variable value is not a valid integer.",
        default_level="error",
        tags=("configuration", "schema"),
    ),
    "INVALID_FLOAT": _SarifRuleMeta(
        name="InvalidFloat",
        short_description="Environment variable value is not a valid finite float.",
        default_level="error",
        tags=("configuration", "schema"),
    ),
    "INVALID_BOOL": _SarifRuleMeta(
        name="InvalidBool",
        short_description="Environment variable value is not a valid boolean.",
        default_level="error",
        tags=("configuration", "schema"),
    ),
    "INVALID_URL": _SarifRuleMeta(
        name="InvalidUrl",
        short_description="Environment variable value is not a valid URL.",
        default_level="error",
        tags=("configuration", "schema"),
    ),
    "INVALID_ENUM": _SarifRuleMeta(
        name="InvalidEnum",
        short_description="Environment variable value is not in the allowed enum set.",
        default_level="error",
        tags=("configuration", "schema"),
    ),
    "MIN_LENGTH_VIOLATION": _SarifRuleMeta(
        name="MinLengthViolation",
        short_description="Environment variable value does not meet minimum length.",
        default_level="error",
        tags=("configuration", "schema"),
    ),
    "PATTERN_MISMATCH": _SarifRuleMeta(
        name="PatternMismatch",
        short_description="Environment variable value does not match required regex pattern.",
        default_level="error",
        tags=("configuration", "schema"),
    ),
    "MALFORMED_LINE": _SarifRuleMeta(
        name="MalformedLine",
        short_description="Malformed line in environment file.",
        default_level="error",
        tags=("configuration", "syntax"),
    ),
    "UNTERMINATED_QUOTE": _SarifRuleMeta(
        name="UnterminatedQuote",
        short_description="Unterminated quoted value in environment file.",
        default_level="error",
        tags=("configuration", "syntax"),
    ),
    "INVALID_KEY_NAME": _SarifRuleMeta(
        name="InvalidKeyName",
        short_description="Invalid environment variable identifier.",
        default_level="error",
        tags=("configuration", "syntax"),
    ),
    "DUPLICATE_KEY": _SarifRuleMeta(
        name="DuplicateKey",
        short_description="Duplicate environment variable key in the same file.",
        default_level="error",
        tags=("configuration", "syntax"),
    ),
    "PYTHON_SYNTAX_ERROR": _SarifRuleMeta(
        name="PythonSyntaxError",
        short_description="Python source file could not be parsed for environment lookups.",
        default_level="error",
        tags=("static-analysis", "syntax"),
    ),
    "FILE_READ_ERROR": _SarifRuleMeta(
        name="FileReadError",
        short_description="Target source file could not be read or decoded as UTF-8.",
        default_level="error",
        tags=("static-analysis",),
    ),
    "SYNC_OUT_OF_SYNC": _SarifRuleMeta(
        name="SyncOutOfSync",
        short_description="Environment template or file is out of sync.",
        default_level="error",
        tags=("configuration", "drift"),
    ),
}


def redact_value(value: str | None) -> str:
    """Return a non-reversible redacted placeholder for any secret or env value."""
    if value is None:
        return ""
    return "[REDACTED]"


def _escape_gh_property(value: str) -> str:
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _escape_gh_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_github_issue(issue: Issue) -> str:
    """Format a single Issue as a GitHub Actions workflow command annotation."""
    level = "error" if issue.severity == Severity.ERROR else "warning"
    props: list[str] = []
    if issue.file:
        props.append(f"file={_escape_gh_property(issue.file)}")
    if issue.line is not None:
        props.append(f"line={issue.line}")
    props.append(f"title={_escape_gh_property(issue.code)}")

    msg = f"[{issue.key}] {issue.message}" if issue.key else issue.message
    if issue.hint:
        msg = f"{msg} ({issue.hint})"
    prop_str = ",".join(props)
    return f"::{level} {prop_str}::{_escape_gh_data(msg)}"


def _format_location(issue: Issue) -> str:
    if issue.file and issue.line is not None:
        return f"{issue.file}:{issue.line}"
    if issue.file:
        return issue.file
    return "<global>"


def format_text_issue(issue: Issue) -> str:
    """Format a single Issue for human-readable terminal output."""
    sev = issue.severity.value.upper()
    loc = _format_location(issue)
    key_part = f" ({issue.key})" if issue.key else ""
    lines = [f"[{sev}] {loc}{key_part} [{issue.code}]: {issue.message}"]
    if issue.hint:
        lines.append(f"  hint: {issue.hint}")
    return "\n".join(lines)


def _format_text_report(
    report: AuditReport,
    *,
    sync_result: SyncResult | None = None,
    init_result: InitResult | None = None,
) -> str:
    lines: list[str] = []

    if report.command == "scan":
        if report.references:
            lines.append("Discovered environment variable references:")
            for ref in report.references:
                if ref.is_dynamic:
                    lines.append(
                        f"  - <dynamic> ({ref.access_kind}) at {ref.file}:{ref.line}: {ref.expression}"
                    )
                else:
                    if ref.required or ref.access_kind == "os.environ[]":
                        default_tag = " [required]"
                    elif ref.has_default:
                        default_tag = " [default]"
                    else:
                        default_tag = " [no-default]"
                    lines.append(
                        f"  - {ref.key} ({ref.access_kind}{default_tag}) at {ref.file}:{ref.line}"
                    )
        else:
            lines.append("No environment variable references found in scanned source files.")

    if report.command == "sync" and sync_result is not None:
        lines.append(f"Sync target: {sync_result.target_path} (mode: to-{sync_result.target})")
        if sync_result.added_keys:
            lines.append(f"  Added ({len(sync_result.added_keys)}): {', '.join(sync_result.added_keys)}")
        if sync_result.removed_keys:
            lines.append(
                f"  Removed ({len(sync_result.removed_keys)}): {', '.join(sync_result.removed_keys)}"
            )
        if not sync_result.changed:
            lines.append("  Already in sync.")
        elif sync_result.wrote_file:
            lines.append(f"  Updated {sync_result.target_path}.")
        elif report.metadata.get("dry_run"):
            lines.append("  Dry run: no files were modified.")

    if report.command == "init" and init_result is not None:
        lines.append(f"Init target: {init_result.output_path}")
        if init_result.discovered_keys:
            lines.append(
                f"  Discovered ({len(init_result.discovered_keys)}): {', '.join(init_result.discovered_keys)}"
            )
        else:
            lines.append("  Discovered (0): none")
        lines.append(f"  Inferred rules: {init_result.rules_inferred}")
        if init_result.dry_run:
            lines.append("  Dry run: no files were modified.")
            lines.append("")
            lines.append(f"--- {init_result.output_path} ---")
            lines.append(init_result.toml_preview.rstrip("\n"))
            if init_result.example_path is not None:
                lines.append("")
                lines.append(f"--- {init_result.example_path} ---")
                lines.append(init_result.example_preview.rstrip("\n"))
        else:
            if init_result.wrote_toml:
                lines.append(f"  Wrote {init_result.output_path}.")
            if init_result.wrote_example and init_result.example_path is not None:
                lines.append(f"  Wrote {init_result.example_path}.")

    if report.issues:
        if lines:
            lines.append("")
        for issue in report.issues:
            lines.append(format_text_issue(issue))

    if report.command == "check":
        if report.passed:
            env_keys = report.metadata.get("env_keys", 0)
            example_keys = report.metadata.get("example_keys", 0)
            files_scanned = report.metadata.get("files_scanned", 0)
            lines.append(
                "OK: All checks passed "
                f"(env keys: {env_keys}, example keys: {example_keys}, "
                f"source files scanned: {files_scanned})."
            )
        else:
            lines.append(
                f"\nSummary: {report.error_count} error(s), {report.warning_count} warning(s)."
            )
    elif report.command == "scan":
        files_scanned = report.metadata.get("files_scanned", 0)
        literal_keys = report.metadata.get("literal_keys", [])
        unique_count = len(literal_keys) if isinstance(literal_keys, list) else 0
        dynamic_count = report.metadata.get("dynamic_references", 0)
        lines.append(
            f"\nSummary: scanned {files_scanned} source file(s), "
            f"{unique_count} unique key(s), {dynamic_count} dynamic lookup(s), "
            f"{report.error_count} error(s), {report.warning_count} warning(s)."
        )
    elif report.command in {"sync", "init"} and report.issues:
        lines.append(
            f"\nSummary: {report.error_count} error(s), {report.warning_count} warning(s)."
        )

    return "\n".join(lines)


def _format_json_report(report: AuditReport) -> str:
    payload: dict[str, object] = {
        "command": report.command,
        "status": "passed" if report.passed else "failed",
        "exit_code": report.exit_code(),
        "summary": {
            "errors": report.error_count,
            "warnings": report.warning_count,
            "total_issues": len(report.issues),
        },
        "metadata": report.metadata,
        "issues": [issue.to_dict() for issue in report.issues],
    }
    if report.command == "scan":
        payload["references"] = [ref.to_dict() for ref in report.references]
    return json.dumps(payload, indent=2)


def _format_github_report(report: AuditReport) -> str:
    if not report.issues:
        return f"::notice title=envspec::envspec {report.command} passed with 0 issues"
    return "\n".join(format_github_issue(issue) for issue in report.issues)


def _sarif_level(severity: Severity) -> str:
    if severity == Severity.ERROR:
        return "error"
    if severity == Severity.WARNING:
        return "warning"
    return "note"


def _code_to_pascal_name(code: str) -> str:
    parts = [part for part in code.replace("-", "_").split("_") if part]
    return "".join(part.capitalize() for part in parts) or code


def _sarif_rule_descriptor(code: str, fallback_level: str) -> dict[str, object]:
    meta = _SARIF_RULE_METADATA.get(code)
    if meta is not None:
        return {
            "id": code,
            "name": meta.name,
            "shortDescription": {"text": meta.short_description},
            "defaultConfiguration": {"level": meta.default_level},
            "helpUri": ENVSPEC_INFO_URI,
            "properties": {"tags": list(meta.tags)},
        }
    return {
        "id": code,
        "name": _code_to_pascal_name(code),
        "shortDescription": {"text": f"envspec audit rule {code}."},
        "defaultConfiguration": {"level": fallback_level},
        "helpUri": ENVSPEC_INFO_URI,
    }


def _sarif_artifact_location(file_path: str) -> dict[str, str]:
    normalized = file_path.replace("\\", "/")
    if normalized.startswith("./"):
        normalized = normalized[2:]
    path_obj = Path(file_path)
    is_drive_abs = len(normalized) >= 2 and normalized[1] == ":" and normalized[0].isalpha()
    if path_obj.is_absolute() or normalized.startswith("/") or is_drive_abs:
        try:
            return {"uri": path_obj.resolve().as_uri()}
        except ValueError:
            return {"uri": normalized}
    return {"uri": normalized, "uriBaseId": "%SRCROOT%"}


def _format_sarif_report(report: AuditReport) -> str:
    from envspec import __version__

    rules: list[dict[str, object]] = []
    rule_index_by_id: dict[str, int] = {}
    results: list[dict[str, object]] = []

    for issue in report.issues:
        level = _sarif_level(issue.severity)
        if issue.code not in rule_index_by_id:
            rule_index_by_id[issue.code] = len(rules)
            rules.append(_sarif_rule_descriptor(issue.code, level))

        msg = f"[{issue.key}] {issue.message}" if issue.key else issue.message
        if issue.hint:
            msg = f"{msg} ({issue.hint})"

        result_entry: dict[str, object] = {
            "ruleId": issue.code,
            "ruleIndex": rule_index_by_id[issue.code],
            "level": level,
            "message": {"text": msg},
        }
        if issue.file:
            start_line = issue.line if (issue.line is not None and issue.line >= 1) else 1
            result_entry["locations"] = [
                {
                    "physicalLocation": {
                        "artifactLocation": _sarif_artifact_location(issue.file),
                        "region": {"startLine": start_line},
                    }
                }
            ]
        results.append(result_entry)

    sarif_payload: dict[str, object] = {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envspec",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": ENVSPEC_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_payload, indent=2)


def format_report(
    report: AuditReport,
    fmt: str = "text",
    *,
    sync_result: SyncResult | None = None,
    init_result: InitResult | None = None,
) -> str:
    """Format an AuditReport in text, json, github, or sarif format."""
    if fmt == "text":
        return _format_text_report(
            report,
            sync_result=sync_result,
            init_result=init_result,
        )
    if fmt == "json":
        return _format_json_report(report)
    if fmt == "github":
        return _format_github_report(report)
    if fmt == "sarif":
        return _format_sarif_report(report)
    raise ValueError(f"Unsupported output format: {fmt}")


def format_error_output(message: str, fmt: str = "text", *, exit_code: int = 2) -> str:
    """Format a usage/configuration error message for stderr/stdout."""
    if fmt == "json":
        return json.dumps(
            {
                "status": "error",
                "exit_code": exit_code,
                "error": message,
            },
            indent=2,
        )
    if fmt == "github":
        return f"::error title=ENVSPEC_ERROR::{_escape_gh_data(message)}"
    return f"Error: {message}"
