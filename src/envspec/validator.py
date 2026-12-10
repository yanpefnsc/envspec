"""Configuration loader, schema validator, audit engine, and .env sync logic."""

from __future__ import annotations

import json
import math
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from envspec.ast_scanner import scan_paths
from envspec.models import (
    DEFAULT_EXCLUDE_DIRS,
    AuditReport,
    ConfigError,
    EnvEntry,
    EnvFileNotFoundError,
    EnvSpecConfig,
    EnvSpecError,
    Issue,
    ParsedEnv,
    RuleSpec,
    ScanResult,
    Severity,
)
from envspec.parser import parse_env_file, read_text_utf8
from envspec.secret_check import (
    is_placeholder_value,
    is_sensitive_key,
    scan_env_for_secrets,
    scan_paths_for_secrets,
)

INT_PATTERN = re.compile(r"^[+-]?\d+$")
BOOL_VALUES: frozenset[str] = frozenset({"true", "false", "1", "0", "yes", "no", "on", "off"})
DEFAULT_URL_SCHEMES: frozenset[str] = frozenset(
    {
        "http",
        "https",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "rediss",
        "amqp",
        "amqps",
        "mongodb",
        "mongodb+srv",
        "sqlite",
        "ws",
        "wss",
    }
)
ALLOWED_RULE_TYPES: frozenset[str] = frozenset({"str", "int", "float", "bool", "url", "enum"})
ALLOWED_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "env_file",
        "example_file",
        "scan_paths",
        "exclude_dirs",
        "ignore_keys",
        "allow_extra",
        "allow_missing_in_env",
        "allow_unreferenced",
        "check_placeholders",
        "check_secrets",
        "rules",
    }
)
ALLOWED_RULE_KEYS: frozenset[str] = frozenset(
    {
        "required",
        "type",
        "enum",
        "non_placeholder",
        "url_schemes",
        "min_length",
        "pattern",
        "allow_empty",
        "description",
    }
)


def _ensure_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"Configuration field '{field_name}' must be a boolean")
    return value


def _ensure_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"Configuration field '{field_name}' must be a non-empty string")
    return value


def _ensure_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigError(f"Configuration field '{field_name}' must be a list of strings")
    return list(value)


def _parse_rule(key: str, raw: Any) -> RuleSpec:
    if not isinstance(raw, dict):
        raise ConfigError(f"Rule for '{key}' must be a table/object")

    unknown = set(raw.keys()) - ALLOWED_RULE_KEYS
    if unknown:
        unknown_str = ", ".join(sorted(unknown))
        raise ConfigError(f"Unknown rule option(s) for '{key}': {unknown_str}")

    required = _ensure_bool(raw.get("required", False), f"rules.{key}.required")
    allow_empty = _ensure_bool(raw.get("allow_empty", False), f"rules.{key}.allow_empty")

    rule_type: str | None = None
    if "type" in raw:
        rule_type = _ensure_str(raw["type"], f"rules.{key}.type")
        if rule_type not in ALLOWED_RULE_TYPES:
            allowed = ", ".join(sorted(ALLOWED_RULE_TYPES))
            raise ConfigError(
                f"Invalid type '{rule_type}' for rule '{key}' (allowed: {allowed})"
            )

    enum_values: list[str] | None = None
    if "enum" in raw:
        enum_values = _ensure_str_list(raw["enum"], f"rules.{key}.enum")
        if not enum_values:
            raise ConfigError(f"Rule '{key}.enum' must contain at least one allowed value")
        if rule_type not in (None, "enum", "str"):
            raise ConfigError(
                f"Rule '{key}' cannot combine 'enum' with incompatible type '{rule_type}'"
            )

    if rule_type == "enum" and enum_values is None:
        raise ConfigError(f"Rule '{key}' has type='enum' but is missing 'enum' values")

    non_placeholder: bool | None = None
    if "non_placeholder" in raw:
        non_placeholder = _ensure_bool(raw["non_placeholder"], f"rules.{key}.non_placeholder")

    url_schemes: list[str] | None = None
    if "url_schemes" in raw:
        schemes = _ensure_str_list(raw["url_schemes"], f"rules.{key}.url_schemes")
        if not schemes or any(not s.strip() for s in schemes):
            raise ConfigError(f"Rule '{key}.url_schemes' must contain non-empty scheme names")
        url_schemes = [s.strip().lower() for s in schemes]

    min_length: int | None = None
    if "min_length" in raw:
        raw_min = raw["min_length"]
        if isinstance(raw_min, bool) or not isinstance(raw_min, int) or raw_min < 0:
            raise ConfigError(
                f"Rule '{key}.min_length' must be a non-negative integer"
            )
        min_length = raw_min

    pattern: str | None = None
    if "pattern" in raw:
        pattern = _ensure_str(raw["pattern"], f"rules.{key}.pattern")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ConfigError(f"Invalid regex in rule '{key}.pattern': {exc}") from exc

    description: str | None = None
    if "description" in raw:
        if not isinstance(raw["description"], str):
            raise ConfigError(f"Rule '{key}.description' must be a string")
        description = raw["description"]

    return RuleSpec(
        key=key,
        required=required,
        type=rule_type,
        enum=enum_values,
        non_placeholder=non_placeholder,
        url_schemes=url_schemes,
        min_length=min_length,
        pattern=pattern,
        allow_empty=allow_empty,
        description=description,
    )


def parse_config_dict(data: Any, *, config_path: str | None = None) -> EnvSpecConfig:
    """Validate and convert a raw configuration mapping into EnvSpecConfig."""
    if not isinstance(data, dict):
        raise ConfigError("Top-level configuration must be a TOML table or JSON object")

    unknown = set(data.keys()) - ALLOWED_CONFIG_KEYS
    if unknown:
        unknown_str = ", ".join(sorted(unknown))
        raise ConfigError(f"Unknown configuration key(s): {unknown_str}")

    config = EnvSpecConfig(config_path=config_path)

    if "env_file" in data:
        config.env_file = _ensure_str(data["env_file"], "env_file")
    if "example_file" in data:
        config.example_file = _ensure_str(data["example_file"], "example_file")
    if "scan_paths" in data:
        paths = _ensure_str_list(data["scan_paths"], "scan_paths")
        if not paths:
            raise ConfigError("Configuration field 'scan_paths' must not be empty")
        config.scan_paths = paths
    if "exclude_dirs" in data:
        extra_excludes = _ensure_str_list(data["exclude_dirs"], "exclude_dirs")
        config.exclude_dirs = sorted(DEFAULT_EXCLUDE_DIRS | set(extra_excludes))
    if "ignore_keys" in data:
        config.ignore_keys = _ensure_str_list(data["ignore_keys"], "ignore_keys")
    if "allow_extra" in data:
        config.allow_extra = _ensure_bool(data["allow_extra"], "allow_extra")
    if "allow_missing_in_env" in data:
        config.allow_missing_in_env = _ensure_bool(
            data["allow_missing_in_env"], "allow_missing_in_env"
        )
    if "allow_unreferenced" in data:
        config.allow_unreferenced = _ensure_bool(
            data["allow_unreferenced"], "allow_unreferenced"
        )
    if "check_placeholders" in data:
        config.check_placeholders = _ensure_bool(
            data["check_placeholders"], "check_placeholders"
        )
    if "check_secrets" in data:
        config.check_secrets = _ensure_bool(data["check_secrets"], "check_secrets")

    if "rules" in data:
        raw_rules = data["rules"]
        if not isinstance(raw_rules, dict):
            raise ConfigError("Configuration field 'rules' must be a table/object")
        for key, rule_data in raw_rules.items():
            if not isinstance(key, str) or not key.strip():
                raise ConfigError("Rule keys must be non-empty variable names")
            config.rules[key] = _parse_rule(key, rule_data)

    return config


def load_config(
    config_path: str | Path | None = None,
    *,
    base_dir: Path | None = None,
) -> EnvSpecConfig:
    """Load envspec configuration from TOML/JSON file or auto-discover in base_dir."""
    root = base_dir if base_dir is not None else Path.cwd()

    if config_path is not None:
        explicit = Path(config_path)
        if not explicit.is_absolute() and not explicit.exists():
            candidate = root / explicit
            if candidate.exists():
                explicit = candidate
        if not explicit.exists():
            raise EnvFileNotFoundError(f"Configuration file not found: {explicit}")
        return _load_explicit_config_file(explicit)

    toml_path = root / "envspec.toml"
    if toml_path.exists():
        return _load_explicit_config_file(toml_path)

    json_path = root / ".envspec.json"
    if json_path.exists():
        return _load_explicit_config_file(json_path)

    pyproject_path = root / "pyproject.toml"
    if pyproject_path.exists():
        raw_toml = _read_toml_file(pyproject_path)
        tool_section = raw_toml.get("tool")
        if isinstance(tool_section, dict) and "envspec" in tool_section:
            return parse_config_dict(
                tool_section["envspec"],
                config_path=str(pyproject_path),
            )

    return EnvSpecConfig()


def _read_toml_file(path: Path) -> dict[str, Any]:
    text = read_text_utf8(path)
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in '{path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Invalid TOML structure in '{path}'")
    return data


def _load_explicit_config_file(path: Path) -> EnvSpecConfig:
    suffix = path.suffix.lower()
    if suffix == ".json":
        text = read_text_utf8(path)
        if text.startswith("\ufeff"):
            text = text[1:]
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"Invalid JSON in '{path}' (line {exc.lineno}): {exc.msg}") from exc
        return parse_config_dict(data, config_path=str(path))

    if suffix == ".toml":
        data = _read_toml_file(path)
        if path.name == "pyproject.toml":
            tool_section = data.get("tool")
            if isinstance(tool_section, dict) and "envspec" in tool_section:
                return parse_config_dict(tool_section["envspec"], config_path=str(path))
            raise ConfigError(f"No [tool.envspec] section found in '{path}'")
        return parse_config_dict(data, config_path=str(path))

    # Fallback: try JSON then TOML for non-standard extensions
    text = read_text_utf8(path)
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        return parse_config_dict(json.loads(text), config_path=str(path))
    except json.JSONDecodeError:
        try:
            return parse_config_dict(tomllib.loads(text), config_path=str(path))
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Unable to parse config '{path}' as JSON or TOML: {exc}") from exc


def _validate_url(value: str, allowed_schemes: list[str] | None) -> str | None:
    """Return error reason if value is not a valid URL, or None if valid."""
    if any(ch.isspace() for ch in value):
        return "URL must not contain whitespace"

    parsed = urlparse(value)
    scheme = parsed.scheme.lower()
    if not scheme:
        return "URL is missing a scheme (e.g., https:// or postgresql://)"

    valid_schemes = set(allowed_schemes) if allowed_schemes is not None else DEFAULT_URL_SCHEMES
    if scheme not in valid_schemes:
        allowed_str = ", ".join(sorted(valid_schemes))
        return f"URL scheme '{scheme}' is not allowed (expected one of: {allowed_str})"

    try:
        _ = parsed.port
    except ValueError:
        return "URL contains an invalid port number"

    if scheme == "sqlite":
        if not parsed.netloc and not parsed.path:
            return "SQLite URL must specify a database path"
        return None

    if not parsed.netloc or not parsed.hostname:
        return "URL must include a valid host"

    return None


def validate_entry_against_rule(
    entry: EnvEntry,
    rule: RuleSpec | None,
    *,
    file_label: str,
    check_placeholders: bool,
) -> list[Issue]:
    """Validate a single .env entry against an optional RuleSpec and placeholder check."""
    issues: list[Issue] = []
    val = entry.value
    stripped = val.strip()

    should_check_placeholder = (
        rule.non_placeholder if (rule is not None and rule.non_placeholder is not None) else check_placeholders
    )

    if stripped == "":
        if rule is not None and rule.required and not rule.allow_empty:
            issues.append(
                Issue(
                    code="REQUIRED_EMPTY",
                    severity=Severity.ERROR,
                    message=f"Required key '{entry.key}' must not be empty",
                    file=file_label,
                    line=entry.line,
                    key=entry.key,
                )
            )
        return issues

    if should_check_placeholder and is_placeholder_value(val):
        issues.append(
            Issue(
                code="PLACEHOLDER_IN_ENV",
                severity=Severity.ERROR,
                message=f"Key '{entry.key}' appears to contain a template/placeholder value",
                file=file_label,
                line=entry.line,
                key=entry.key,
                hint="Replace the placeholder with a real runtime value.",
            )
        )

    if rule is None:
        return issues

    effective_type = rule.type or ("enum" if rule.enum is not None else None)

    if effective_type == "int":
        if not INT_PATTERN.fullmatch(stripped):
            issues.append(
                Issue(
                    code="INVALID_INT",
                    severity=Severity.ERROR,
                    message=f"Value for key '{entry.key}' must be an integer",
                    file=file_label,
                    line=entry.line,
                    key=entry.key,
                )
            )
    elif effective_type == "float":
        if "_" in stripped:
            valid_float = False
        else:
            try:
                parsed_float = float(stripped)
                valid_float = math.isfinite(parsed_float)
            except ValueError:
                valid_float = False
        if not valid_float:
            issues.append(
                Issue(
                    code="INVALID_FLOAT",
                    severity=Severity.ERROR,
                    message=f"Value for key '{entry.key}' must be a finite number",
                    file=file_label,
                    line=entry.line,
                    key=entry.key,
                )
            )
    elif effective_type == "bool":
        if stripped.lower() not in BOOL_VALUES:
            issues.append(
                Issue(
                    code="INVALID_BOOL",
                    severity=Severity.ERROR,
                    message=(
                        f"Value for key '{entry.key}' must be a boolean "
                        "(true/false/1/0/yes/no/on/off)"
                    ),
                    file=file_label,
                    line=entry.line,
                    key=entry.key,
                )
            )
    elif effective_type == "url":
        url_error = _validate_url(stripped, rule.url_schemes)
        if url_error is not None:
            issues.append(
                Issue(
                    code="INVALID_URL",
                    severity=Severity.ERROR,
                    message=f"Invalid URL for key '{entry.key}': {url_error}",
                    file=file_label,
                    line=entry.line,
                    key=entry.key,
                )
            )

    if rule.enum is not None and val not in rule.enum:
        allowed = ", ".join(rule.enum)
        issues.append(
            Issue(
                code="INVALID_ENUM",
                severity=Severity.ERROR,
                message=f"Value for key '{entry.key}' must be one of: {allowed}",
                file=file_label,
                line=entry.line,
                key=entry.key,
            )
        )

    if rule.min_length is not None and len(val) < rule.min_length:
        issues.append(
            Issue(
                code="MIN_LENGTH_VIOLATION",
                severity=Severity.ERROR,
                message=(
                    f"Value for key '{entry.key}' must be at least {rule.min_length} characters"
                ),
                file=file_label,
                line=entry.line,
                key=entry.key,
            )
        )

    if rule.pattern is not None and re.fullmatch(rule.pattern, val) is None:
        issues.append(
            Issue(
                code="PATTERN_MISMATCH",
                severity=Severity.ERROR,
                message=f"Value for key '{entry.key}' does not match required pattern",
                file=file_label,
                line=entry.line,
                key=entry.key,
            )
        )

    return issues


def _resolve_path(raw: str | Path, base_dir: Path) -> Path:
    candidate = Path(raw)
    return candidate if candidate.is_absolute() else base_dir / candidate


def _display_rel(path: Path, base_dir: Path) -> str:
    try:
        return path.resolve().relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def run_check(
    *,
    config: EnvSpecConfig,
    base_dir: Path | None = None,
    env_path: str | Path | None = None,
    example_path: str | Path | None = None,
    scan_dirs: list[str | Path] | None = None,
    use_env: bool = True,
    use_example: bool = True,
    run_ast_scan: bool = True,
    allow_extra: bool | None = None,
    allow_missing_in_env: bool | None = None,
    allow_unreferenced: bool | None = None,
    check_placeholders: bool | None = None,
    check_secrets: bool | None = None,
    scan_repo_secrets: bool = False,
) -> AuditReport:
    """Execute a comprehensive audit across .env, .env.example, rules, and Python AST."""
    root = base_dir if base_dir is not None else Path.cwd()
    issues: list[Issue] = []

    eff_allow_extra = config.allow_extra if allow_extra is None else allow_extra
    eff_allow_missing = (
        config.allow_missing_in_env if allow_missing_in_env is None else allow_missing_in_env
    )
    eff_allow_unreferenced = (
        config.allow_unreferenced if allow_unreferenced is None else allow_unreferenced
    )
    eff_placeholders = (
        config.check_placeholders if check_placeholders is None else check_placeholders
    )
    eff_secrets = config.check_secrets if check_secrets is None else check_secrets
    ignored = set(config.ignore_keys)

    parsed_env: ParsedEnv | None = None
    env_label: str | None = None
    if use_env:
        resolved_env = _resolve_path(env_path or config.env_file, root)
        env_label = _display_rel(resolved_env, root)
        parsed_env = parse_env_file(resolved_env, display_path=env_label)
        issues.extend(parsed_env.issues)

    parsed_example: ParsedEnv | None = None
    example_label: str | None = None
    if use_example:
        resolved_example = _resolve_path(example_path or config.example_file, root)
        example_label = _display_rel(resolved_example, root)
        parsed_example = parse_env_file(resolved_example, display_path=example_label)
        issues.extend(parsed_example.issues)
        if eff_secrets:
            issues.extend(scan_env_for_secrets(parsed_example, file_label=example_label))

    missing_reported: set[str] = set()
    if parsed_env is not None and parsed_example is not None:
        for key in sorted(parsed_example.keys - parsed_env.keys - ignored):
            ex_entry = parsed_example.values[key]
            rule = config.rules.get(key)
            if rule is not None and rule.required:
                missing_reported.add(key)
                issues.append(
                    Issue(
                        code="REQUIRED_MISSING",
                        severity=Severity.ERROR,
                        message=f"Required key '{key}' is missing from {env_label}",
                        file=env_label,
                        key=key,
                        hint=f"Defined in {example_label}:{ex_entry.line}.",
                    )
                )
            elif not eff_allow_missing:
                missing_reported.add(key)
                issues.append(
                    Issue(
                        code="MISSING_IN_ENV",
                        severity=Severity.ERROR,
                        message=(
                            f"Key '{key}' is defined in {example_label} "
                            f"but missing from {env_label}"
                        ),
                        file=env_label,
                        key=key,
                        hint=f"Add '{key}' to {env_label} or run 'envspec sync --target env'.",
                    )
                )

        if not eff_allow_extra:
            for key in sorted(parsed_env.keys - parsed_example.keys - ignored):
                entry = parsed_env.values[key]
                issues.append(
                    Issue(
                        code="EXTRA_IN_ENV",
                        severity=Severity.ERROR,
                        message=(
                            f"Key '{key}' is present in {env_label} "
                            f"but missing from {example_label}"
                        ),
                        file=env_label,
                        line=entry.line,
                        key=key,
                        hint=f"Document '{key}' in {example_label} or run 'envspec sync'.",
                    )
                )

    if parsed_env is not None:
        for key in sorted(config.rules.keys() - parsed_env.keys - missing_reported - ignored):
            rule = config.rules[key]
            if rule.required:
                missing_reported.add(key)
                issues.append(
                    Issue(
                        code="REQUIRED_MISSING",
                        severity=Severity.ERROR,
                        message=f"Required key '{key}' is missing from {env_label}",
                        file=env_label,
                        key=key,
                    )
                )

        for entry in parsed_env.entries:
            if entry.key in ignored:
                continue
            issues.extend(
                validate_entry_against_rule(
                    entry,
                    config.rules.get(entry.key),
                    file_label=env_label or str(parsed_env.path),
                    check_placeholders=eff_placeholders,
                )
            )

    scan_result = ScanResult()
    if run_ast_scan:
        raw_targets = scan_dirs if scan_dirs is not None else config.scan_paths
        resolved_targets = [_resolve_path(item, root) for item in raw_targets]
        scan_result = scan_paths(
            resolved_targets,
            exclude_dirs=config.exclude_dirs,
            base_dir=root,
        )
        issues.extend(scan_result.issues)

        if scan_result.files_scanned > 0:
            first_ref_by_key = {}
            strict_ref_by_key = {}
            for ref in scan_result.references:
                if ref.key is None or ref.key in ignored:
                    continue
                first_ref_by_key.setdefault(ref.key, ref)
                if ref.required or ref.access_kind == "os.environ[]":
                    strict_ref_by_key.setdefault(ref.key, ref)

            if parsed_example is not None:
                for key in sorted(first_ref_by_key.keys()):
                    if key not in parsed_example.keys:
                        ref = first_ref_by_key[key]
                        issues.append(
                            Issue(
                                code="UNDECLARED_IN_EXAMPLE",
                                severity=Severity.ERROR,
                                message=(
                                    f"Code reads '{key}' ({ref.access_kind}) "
                                    f"which is not declared in {example_label}"
                                ),
                                file=ref.file,
                                line=ref.line,
                                key=key,
                                hint=f"Add '{key}' to {example_label}.",
                            )
                        )

            if parsed_env is not None:
                for key in sorted(strict_ref_by_key.keys()):
                    if key not in parsed_env.keys and key not in missing_reported:
                        ref = strict_ref_by_key[key]
                        issues.append(
                            Issue(
                                code="UNDECLARED_IN_ENV",
                                severity=Severity.ERROR,
                                message=(
                                    f"Code requires '{key}' via {ref.access_kind} "
                                    f"but it is missing from {env_label}"
                                ),
                                file=ref.file,
                                line=ref.line,
                                key=key,
                            )
                        )

            if not eff_allow_unreferenced:
                declared_env = parsed_env if parsed_env is not None else parsed_example
                declared_label = env_label if parsed_env is not None else example_label
                if declared_env is not None:
                    unreferenced = sorted(declared_env.keys - scan_result.literal_keys - ignored)
                    has_dynamic = bool(scan_result.dynamic_references)
                    for key in unreferenced:
                        entry = declared_env.values[key]
                        hint = (
                            "Note: dynamic env lookups exist in source code; "
                            "add to ignore_keys if accessed dynamically."
                            if has_dynamic
                            else f"Remove unused '{key}' or add to ignore_keys if used outside source code."
                        )
                        issues.append(
                            Issue(
                                code="UNREFERENCED_VAR",
                                severity=Severity.WARNING,
                                message=(
                                    f"Variable '{key}' in {declared_label} is not referenced "
                                    "in scanned source code"
                                ),
                                file=declared_label,
                                line=entry.line,
                                key=key,
                                hint=hint,
                            )
                        )

    if scan_repo_secrets:
        raw_targets = scan_dirs if scan_dirs is not None else config.scan_paths
        resolved_targets = [_resolve_path(item, root) for item in raw_targets]
        secret_issues = scan_paths_for_secrets(
            resolved_targets,
            exclude_dirs=config.exclude_dirs,
            base_dir=root,
        )
        for issue in secret_issues:
            if example_label and issue.file == example_label and eff_secrets:
                continue
            if env_label and issue.file == env_label:
                # Never treat runtime .env values as leaked repo secrets
                continue
            issues.append(issue)

    metadata: dict[str, object] = {
        "env_file": env_label,
        "example_file": example_label,
        "env_keys": len(parsed_env.keys) if parsed_env is not None else 0,
        "example_keys": len(parsed_example.keys) if parsed_example is not None else 0,
        "files_scanned": scan_result.files_scanned,
        "references_found": len(scan_result.references),
        "dynamic_references": len(scan_result.dynamic_references),
    }
    return AuditReport(
        command="check",
        issues=issues,
        metadata=metadata,
        references=scan_result.references,
    )


def run_scan(
    *,
    paths: list[str | Path],
    config: EnvSpecConfig,
    base_dir: Path | None = None,
    env_path: str | Path | None = None,
    example_path: str | Path | None = None,
    check_drift: bool = True,
    strict_dynamic: bool = False,
    scan_secrets: bool = False,
) -> AuditReport:
    """Scan Python source files via AST and optionally verify against .env/.env.example."""
    root = base_dir if base_dir is not None else Path.cwd()
    resolved_targets = [_resolve_path(item, root) for item in paths]
    scan_result = scan_paths(
        resolved_targets,
        exclude_dirs=config.exclude_dirs,
        base_dir=root,
    )

    issues: list[Issue] = list(scan_result.issues)
    ignored = set(config.ignore_keys)

    if strict_dynamic:
        for ref in scan_result.dynamic_references:
            issues.append(
                Issue(
                    code="DYNAMIC_ENV_ACCESS",
                    severity=Severity.ERROR,
                    message=f"Dynamic environment variable lookup: {ref.expression}",
                    file=ref.file,
                    line=ref.line,
                    hint="Use a static string key so envspec can verify configuration drift.",
                )
            )

    parsed_example: ParsedEnv | None = None
    example_label: str | None = None
    if check_drift:
        candidate_example = (
            _resolve_path(example_path, root)
            if example_path is not None
            else _resolve_path(config.example_file, root)
        )
        if example_path is not None or candidate_example.exists():
            example_label = _display_rel(candidate_example, root)
            parsed_example = parse_env_file(candidate_example, display_path=example_label)
            issues.extend(parsed_example.issues)

    parsed_env: ParsedEnv | None = None
    env_label: str | None = None
    if check_drift and env_path is not None:
        candidate_env = _resolve_path(env_path, root)
        env_label = _display_rel(candidate_env, root)
        parsed_env = parse_env_file(candidate_env, display_path=env_label)
        issues.extend(parsed_env.issues)

    first_ref_by_key = {}
    strict_ref_by_key = {}
    for ref in scan_result.references:
        if ref.key is None or ref.key in ignored:
            continue
        first_ref_by_key.setdefault(ref.key, ref)
        if ref.required or ref.access_kind == "os.environ[]":
            strict_ref_by_key.setdefault(ref.key, ref)

    if parsed_example is not None:
        for key in sorted(first_ref_by_key.keys()):
            if key not in parsed_example.keys:
                ref = first_ref_by_key[key]
                issues.append(
                    Issue(
                        code="UNDECLARED_IN_EXAMPLE",
                        severity=Severity.ERROR,
                        message=(
                            f"Code reads '{key}' ({ref.access_kind}) "
                            f"which is not declared in {example_label}"
                        ),
                        file=ref.file,
                        line=ref.line,
                        key=key,
                    )
                )

    if parsed_env is not None:
        for key in sorted(strict_ref_by_key.keys()):
            if key not in parsed_env.keys:
                ref = strict_ref_by_key[key]
                issues.append(
                    Issue(
                        code="UNDECLARED_IN_ENV",
                        severity=Severity.ERROR,
                        message=(
                            f"Code requires '{key}' via {ref.access_kind} "
                            f"but it is missing from {env_label}"
                        ),
                        file=ref.file,
                        line=ref.line,
                        key=key,
                    )
                )

    if scan_secrets:
        secret_issues = scan_paths_for_secrets(
            resolved_targets,
            exclude_dirs=config.exclude_dirs,
            base_dir=root,
        )
        for issue in secret_issues:
            # Never treat runtime .env files as repo leaks if passed in scan path
            if issue.file and Path(issue.file).name == ".env":
                continue
            issues.append(issue)

    metadata: dict[str, object] = {
        "files_scanned": scan_result.files_scanned,
        "references_found": len(scan_result.references),
        "literal_keys": sorted(scan_result.literal_keys),
        "dynamic_references": len(scan_result.dynamic_references),
        "example_file": example_label,
        "env_file": env_label,
    }
    return AuditReport(
        command="scan",
        issues=issues,
        metadata=metadata,
        references=scan_result.references,
    )


def _safe_placeholder_for_key(key: str, rule: RuleSpec | None) -> str:
    """Generate a safe, non-secret placeholder value for .env.example."""
    if rule is not None:
        if rule.enum:
            return rule.enum[0]
        if rule.type == "int":
            return "8000" if "PORT" in key.upper() else "0"
        if rule.type == "float":
            return "1.0"
        if rule.type == "bool":
            return "false"
        if rule.type == "url":
            scheme = rule.url_schemes[0] if rule.url_schemes else "https"
            if scheme == "sqlite":
                return "sqlite:///./app.db"
            if scheme in {"postgres", "postgresql"}:
                return f"{scheme}://user:password@localhost:5432/app"
            return f"{scheme}://localhost:8000"

    if is_sensitive_key(key):
        return f"<your-{key.lower().replace('_', '-')}>"
    return f"<{key.lower()}>"


def _format_env_value(value: str) -> str:
    """Safely format a value for a .env assignment line."""
    if value == "":
        return ""
    if any(ch in value for ch in (" ", "\t", "#", "\n", "\r", '"', "'")):
        escaped = (
            value.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
        )
        return f'"{escaped}"'
    return value


def _strip_removed_keys_from_lines(raw_text: str, keys_to_remove: set[str]) -> list[str]:
    if not raw_text:
        return []
    kept: list[str] = []
    assign_pattern = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
    for line in raw_text.splitlines():
        match = assign_pattern.match(line)
        if match and match.group(1) in keys_to_remove:
            continue
        kept.append(line)
    return kept


@dataclass(slots=True)
class SyncResult:
    """Outcome of synchronizing .env.example or .env."""

    target: str
    target_path: str
    added_keys: list[str] = field(default_factory=list)
    removed_keys: list[str] = field(default_factory=list)
    changed: bool = False
    wrote_file: bool = False
    preview: str = ""


def run_sync(
    *,
    config: EnvSpecConfig,
    base_dir: Path | None = None,
    env_path: str | Path | None = None,
    example_path: str | Path | None = None,
    target: str = "example",
    include_scan: bool = False,
    scan_dirs: list[str | Path] | None = None,
    remove_extra: bool = False,
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[SyncResult, AuditReport]:
    """Synchronize keys between .env (+ optional AST scan) and .env.example safely."""
    if target not in {"example", "env"}:
        raise ConfigError(f"Unsupported sync target '{target}' (expected 'example' or 'env')")

    root = base_dir if base_dir is not None else Path.cwd()
    resolved_env = _resolve_path(env_path or config.env_file, root)
    resolved_example = _resolve_path(example_path or config.example_file, root)
    env_label = _display_rel(resolved_env, root)
    example_label = _display_rel(resolved_example, root)
    ignored = set(config.ignore_keys)

    issues: list[Issue] = []

    if target == "example":
        source_keys: set[str] = set()
        if resolved_env.exists():
            parsed_env = parse_env_file(resolved_env, display_path=env_label)
            issues.extend(parsed_env.issues)
            source_keys.update(parsed_env.keys)
        elif not include_scan:
            raise EnvFileNotFoundError(
                f"Source file not found: {resolved_env} (pass --include-scan to generate from Python AST)"
            )

        if include_scan:
            raw_targets = scan_dirs if scan_dirs is not None else config.scan_paths
            resolved_targets = [_resolve_path(item, root) for item in raw_targets]
            scan_result = scan_paths(
                resolved_targets,
                exclude_dirs=config.exclude_dirs,
                base_dir=root,
            )
            issues.extend(scan_result.issues)
            source_keys.update(scan_result.literal_keys)

        source_keys -= ignored

        existing_text = ""
        existing_keys: set[str] = set()
        if resolved_example.exists():
            existing_text = read_text_utf8(resolved_example)
            parsed_example = parse_env_file(resolved_example, display_path=example_label)
            issues.extend(parsed_example.issues)
            existing_keys = parsed_example.keys

        added_keys = sorted(source_keys - existing_keys)
        removed_keys = (
            sorted(existing_keys - source_keys - ignored) if remove_extra else []
        )
        target_file = resolved_example
        target_label = example_label

        lines = (
            _strip_removed_keys_from_lines(existing_text, set(removed_keys))
            if removed_keys
            else (existing_text.splitlines() if existing_text else [])
        )
        for key in added_keys:
            placeholder = _safe_placeholder_for_key(key, config.rules.get(key))
            lines.append(f"{key}={placeholder}")

    else:
        parsed_example = parse_env_file(resolved_example, display_path=example_label)
        issues.extend(parsed_example.issues)
        source_keys = parsed_example.keys - ignored

        existing_text = ""
        existing_keys = set()
        if resolved_env.exists():
            existing_text = read_text_utf8(resolved_env)
            parsed_env = parse_env_file(resolved_env, display_path=env_label)
            issues.extend(parsed_env.issues)
            existing_keys = parsed_env.keys

        added_keys = sorted(source_keys - existing_keys)
        removed_keys = (
            sorted(existing_keys - source_keys - ignored) if remove_extra else []
        )
        target_file = resolved_env
        target_label = env_label

        lines = (
            _strip_removed_keys_from_lines(existing_text, set(removed_keys))
            if removed_keys
            else (existing_text.splitlines() if existing_text else [])
        )
        for key in added_keys:
            ex_entry = parsed_example.values[key]
            # Preserve non-sensitive template defaults; keep sensitive keys empty for user input
            val = "" if is_sensitive_key(key) else _format_env_value(ex_entry.value)
            lines.append(f"{key}={val}")

    new_content = ("\n".join(lines) + "\n") if lines else ""
    changed = bool(added_keys or removed_keys or not target_file.exists())
    wrote_file = False

    if check_only and (added_keys or removed_keys or not target_file.exists()):
        if not target_file.exists():
            issues.append(
                Issue(
                    code="SYNC_OUT_OF_SYNC",
                    severity=Severity.ERROR,
                    message=f"Target file {target_label} does not exist",
                    file=target_label,
                )
            )
        if added_keys:
            issues.append(
                Issue(
                    code="SYNC_OUT_OF_SYNC",
                    severity=Severity.ERROR,
                    message=(
                        f"{target_label} is missing {len(added_keys)} key(s): "
                        + ", ".join(added_keys)
                    ),
                    file=target_label,
                )
            )
        if removed_keys:
            issues.append(
                Issue(
                    code="SYNC_OUT_OF_SYNC",
                    severity=Severity.ERROR,
                    message=(
                        f"{target_label} has {len(removed_keys)} extra key(s): "
                        + ", ".join(removed_keys)
                    ),
                    file=target_label,
                )
            )
    elif not check_only and not dry_run and changed:
        target_file.parent.mkdir(parents=True, exist_ok=True)
        target_file.write_text(new_content, encoding="utf-8")
        wrote_file = True

    sync_result = SyncResult(
        target=target,
        target_path=target_label,
        added_keys=added_keys,
        removed_keys=removed_keys,
        changed=changed,
        wrote_file=wrote_file,
        preview=new_content if target == "example" else "",
    )
    metadata: dict[str, object] = {
        "target": target,
        "target_file": target_label,
        "added_keys": added_keys,
        "removed_keys": removed_keys,
        "changed": changed,
        "dry_run": dry_run,
        "check_only": check_only,
        "wrote_file": wrote_file,
    }
    report = AuditReport(command="sync", issues=issues, metadata=metadata)
    return sync_result, report


_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_str(value: str) -> str:
    """Serialize a Python string as a valid TOML basic string."""
    escaped: list[str] = ['"']
    for ch in value:
        if ch == "\\":
            escaped.append("\\\\")
        elif ch == '"':
            escaped.append('\\"')
        elif ch == "\b":
            escaped.append("\\b")
        elif ch == "\f":
            escaped.append("\\f")
        elif ch == "\n":
            escaped.append("\\n")
        elif ch == "\r":
            escaped.append("\\r")
        elif ch == "\t":
            escaped.append("\\t")
        elif ord(ch) < 0x20:
            escaped.append(f"\\u{ord(ch):04x}")
        else:
            escaped.append(ch)
    escaped.append('"')
    return "".join(escaped)


def _toml_key(key: str) -> str:
    return key if _TOML_BARE_KEY_RE.fullmatch(key) else _toml_str(key)


def _infer_starter_rule(key: str, *, required_in_code: bool) -> RuleSpec:
    """Infer starter schema rule from variable name conventions and code usage."""
    upper = key.upper()
    tokens = [part for part in upper.split("_") if part]

    inferred_type: str | None = None
    if upper == "URL" or upper.endswith(("_URL", "_DSN", "_URI", "_WEBHOOK")):
        inferred_type = "url"
    elif "PORT" in tokens:
        inferred_type = "int"
    elif upper == "DEBUG" or upper.endswith(("_DEBUG", "_ENABLED", "_FLAG")):
        inferred_type = "bool"

    is_required = required_in_code or is_sensitive_key(key)
    non_placeholder: bool | None = True if is_required else None

    return RuleSpec(
        key=key,
        required=is_required,
        type=inferred_type,
        non_placeholder=non_placeholder,
    )


def _render_init_toml(
    *,
    env_file: str,
    example_file: str,
    scan_paths_list: list[str],
    rules: dict[str, RuleSpec],
) -> str:
    """Render a clean, valid envspec.toml configuration string."""
    scan_arr = ", ".join(_toml_str(item) for item in scan_paths_list)
    lines = [
        "# Generated by envspec init",
        f"env_file = {_toml_str(env_file)}",
        f"example_file = {_toml_str(example_file)}",
        f"scan_paths = [{scan_arr}]",
    ]
    if not rules:
        lines.append("")
        lines.append("# No environment variables discovered yet. Add [rules.VAR_NAME] sections below.")
        return "\n".join(lines) + "\n"

    for key in sorted(rules.keys()):
        rule = rules[key]
        lines.append("")
        lines.append(f"[rules.{_toml_key(key)}]")
        if rule.type is not None:
            lines.append(f"type = {_toml_str(rule.type)}")
        lines.append(f"required = {'true' if rule.required else 'false'}")
        if rule.non_placeholder is not None:
            lines.append(
                f"non_placeholder = {'true' if rule.non_placeholder else 'false'}"
            )

    return "\n".join(lines) + "\n"


def _render_init_example(keys: list[str], rules: dict[str, RuleSpec]) -> str:
    """Render a safe starter .env.example template using synthetic placeholders."""
    lines = ["# Generated by envspec init"]
    for key in sorted(keys):
        placeholder = _safe_placeholder_for_key(key, rules.get(key))
        lines.append(f"{key}={placeholder}")
    return "\n".join(lines) + "\n"


@dataclass(slots=True)
class InitResult:
    """Outcome of initializing envspec.toml and optional .env.example."""

    output_path: str
    example_path: str | None = None
    discovered_keys: list[str] = field(default_factory=list)
    rules_inferred: int = 0
    wrote_toml: bool = False
    wrote_example: bool = False
    dry_run: bool = False
    toml_preview: str = ""
    example_preview: str = ""


def run_init(
    *,
    base_dir: Path | None = None,
    scan_dirs: list[str | Path] | None = None,
    output_path: str | Path = "envspec.toml",
    example_path: str | Path | None = None,
    write_example: bool = False,
    force: bool = False,
    dry_run: bool = False,
    ignore_keys: Iterable[str] = (),
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
) -> tuple[InitResult, AuditReport]:
    """Discover env references from code + .env.example and generate starter config."""
    root = base_dir if base_dir is not None else Path.cwd()
    raw_scan_dirs: list[str | Path] = list(scan_dirs) if scan_dirs else ["."]
    resolved_output = _resolve_path(output_path, root)
    output_label = _display_rel(resolved_output, root)

    eff_example = example_path if example_path is not None else ".env.example"
    resolved_example = _resolve_path(eff_example, root)
    example_label = _display_rel(resolved_example, root)

    if not dry_run:
        if resolved_output.exists() and not force:
            raise EnvSpecError(
                f"Output file already exists: {output_label} (pass --force to overwrite)"
            )
        if write_example and resolved_example.exists() and not force:
            raise EnvSpecError(
                f"Example file already exists: {example_label} (pass --force to overwrite)"
            )

    resolved_targets = [_resolve_path(item, root) for item in raw_scan_dirs]
    scan_result = scan_paths(
        resolved_targets,
        exclude_dirs=exclude_dirs,
        base_dir=root,
    )

    ignored = set(ignore_keys)
    issues: list[Issue] = list(scan_result.issues)

    discovered_keys: set[str] = set(scan_result.literal_keys)
    required_in_code: set[str] = set(scan_result.required_keys)

    if resolved_example.exists():
        parsed_example = parse_env_file(resolved_example, display_path=example_label)
        issues.extend(parsed_example.issues)
        discovered_keys.update(parsed_example.keys)

    all_keys = sorted(discovered_keys - ignored)
    rules: dict[str, RuleSpec] = {
        key: _infer_starter_rule(key, required_in_code=key in required_in_code)
        for key in all_keys
    }

    normalized_scan_paths = [_display_rel(target, root) for target in resolved_targets]
    toml_content = _render_init_toml(
        env_file=".env",
        example_file=example_label,
        scan_paths_list=normalized_scan_paths,
        rules=rules,
    )
    example_content = _render_init_example(all_keys, rules) if write_example else ""

    wrote_toml = False
    wrote_example = False
    if not dry_run:
        resolved_output.parent.mkdir(parents=True, exist_ok=True)
        resolved_output.write_text(toml_content, encoding="utf-8")
        wrote_toml = True
        if write_example:
            resolved_example.parent.mkdir(parents=True, exist_ok=True)
            resolved_example.write_text(example_content, encoding="utf-8")
            wrote_example = True

    init_result = InitResult(
        output_path=output_label,
        example_path=example_label if write_example else None,
        discovered_keys=all_keys,
        rules_inferred=len(rules),
        wrote_toml=wrote_toml,
        wrote_example=wrote_example,
        dry_run=dry_run,
        toml_preview=toml_content,
        example_preview=example_content,
    )
    metadata: dict[str, object] = {
        "output_file": output_label,
        "example_file": example_label if write_example else None,
        "discovered_keys": all_keys,
        "rules_inferred": len(rules),
        "files_scanned": scan_result.files_scanned,
        "wrote_toml": wrote_toml,
        "wrote_example": wrote_example,
        "dry_run": dry_run,
    }
    if dry_run:
        metadata["toml_preview"] = toml_content
        if write_example:
            metadata["example_preview"] = example_content

    report = AuditReport(command="init", issues=issues, metadata=metadata)
    return init_result, report
