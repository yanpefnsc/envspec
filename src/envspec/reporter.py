"""Output formatting and secret-safe redaction for envspec."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from envspec.models import AuditReport, Issue, Severity

if TYPE_CHECKING:
    from envspec.validator import InitResult, SyncResult

SUPPORTED_FORMATS: tuple[str, ...] = ("text", "json", "github")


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


def format_report(
    report: AuditReport,
    fmt: str = "text",
    *,
    sync_result: SyncResult | None = None,
    init_result: InitResult | None = None,
) -> str:
    """Format an AuditReport in text, json, or github annotation format."""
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
