"""Zero-dependency auditor for .env files, .env.example templates, and Python/JS/TS code."""

from __future__ import annotations

__version__ = "0.2.0"

from envspec.ast_scanner import scan_paths, scan_python_file, scan_python_source
from envspec.js_scanner import scan_js_file, scan_js_source, strip_js_comments
from envspec.models import (
    AuditReport,
    ConfigError,
    EnvEntry,
    EnvFileNotFoundError,
    EnvFileReadError,
    EnvRef,
    EnvSpecConfig,
    EnvSpecError,
    ExitCode,
    Issue,
    ParsedEnv,
    RuleSpec,
    ScanResult,
    Severity,
)
from envspec.parser import parse_env_content, parse_env_file
from envspec.reporter import format_report, redact_value
from envspec.secret_check import (
    is_placeholder_value,
    is_sensitive_key,
    scan_env_for_secrets,
    scan_file_for_secrets,
    scan_paths_for_secrets,
)
from envspec.validator import InitResult, SyncResult, load_config, run_check, run_init, run_scan, run_sync

__all__ = [
    "__version__",
    "AuditReport",
    "ConfigError",
    "EnvEntry",
    "EnvFileNotFoundError",
    "EnvFileReadError",
    "EnvRef",
    "EnvSpecConfig",
    "EnvSpecError",
    "ExitCode",
    "InitResult",
    "Issue",
    "ParsedEnv",
    "RuleSpec",
    "ScanResult",
    "Severity",
    "SyncResult",
    "format_report",
    "is_placeholder_value",
    "is_sensitive_key",
    "load_config",
    "parse_env_content",
    "parse_env_file",
    "redact_value",
    "run_check",
    "run_init",
    "run_scan",
    "run_sync",
    "scan_env_for_secrets",
    "scan_file_for_secrets",
    "scan_js_file",
    "scan_js_source",
    "scan_paths",
    "scan_paths_for_secrets",
    "scan_python_file",
    "scan_python_source",
    "strip_js_comments",
]
