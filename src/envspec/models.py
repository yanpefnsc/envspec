"""Core data models, exceptions, and shared constants for envspec."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
from pathlib import Path


DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".venv",
        "venv",
        "env",
        "ENV",
        "node_modules",
        ".next",
        "dist",
        "build",
        "coverage",
        ".tox",
        ".nox",
        ".eggs",
        "site-packages",
    }
)


class ExitCode(IntEnum):
    """CLI exit codes."""

    OK = 0
    AUDIT_FAILED = 1
    CONFIG_OR_USAGE_ERROR = 2


class Severity(str, Enum):
    """Severity level for audit findings."""

    ERROR = "error"
    WARNING = "warning"


class EnvSpecError(Exception):
    """Base exception for envspec operational/configuration failures."""


class EnvFileNotFoundError(EnvSpecError):
    """Raised when an expected environment or target file does not exist."""


class EnvFileReadError(EnvSpecError):
    """Raised when a file cannot be read or decoded."""


class ConfigError(EnvSpecError):
    """Raised when envspec configuration is malformed or invalid."""


@dataclass(slots=True, frozen=True)
class Issue:
    """Single audit finding. Raw secret values must never be stored here."""

    code: str
    severity: Severity
    message: str
    file: str | None = None
    line: int | None = None
    key: str | None = None
    hint: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Convert issue to a JSON-serializable dictionary."""
        return {
            "code": self.code,
            "severity": self.severity.value,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "key": self.key,
            "hint": self.hint,
        }


@dataclass(slots=True)
class EnvEntry:
    """Parsed key-value entry from a .env file.

    Values are excluded from repr to prevent accidental secret leakage in logs
    or tracebacks.
    """

    key: str
    value: str = field(repr=False)
    line: int
    quoted: str | None = None
    exported: bool = False
    inline_comment: str | None = None


@dataclass(slots=True)
class ParsedEnv:
    """Parsed representation of a .env or .env.example file."""

    path: Path
    entries: list[EnvEntry] = field(default_factory=list)
    values: dict[str, EnvEntry] = field(default_factory=dict, repr=False)
    duplicate_keys: dict[str, list[int]] = field(default_factory=dict)
    issues: list[Issue] = field(default_factory=list)

    @property
    def keys(self) -> set[str]:
        """Return set of defined variable names."""
        return set(self.values.keys())


@dataclass(slots=True, frozen=True)
class EnvRef:
    """Reference to an environment variable found in source code."""

    key: str | None
    file: str
    line: int
    col: int
    access_kind: str
    has_default: bool = False
    is_dynamic: bool = False
    expression: str | None = None
    required: bool = False

    def __post_init__(self) -> None:
        if self.access_kind == "os.environ[]" and not self.required:
            object.__setattr__(self, "required", True)

    def to_dict(self) -> dict[str, object]:
        """Convert reference to a JSON-serializable dictionary."""
        return {
            "key": self.key,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "access_kind": self.access_kind,
            "has_default": self.has_default,
            "is_dynamic": self.is_dynamic,
            "expression": self.expression,
            "required": self.required,
        }


@dataclass(slots=True)
class ScanResult:
    """Aggregated result from scanning Python and JS/TS source files."""

    files_scanned: int = 0
    references: list[EnvRef] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)

    @property
    def literal_keys(self) -> set[str]:
        """Return unique statically known variable names referenced in code."""
        return {ref.key for ref in self.references if ref.key is not None}

    @property
    def required_keys(self) -> set[str]:
        """Return keys accessed via strict indexing or required settings without defaults."""
        return {
            ref.key
            for ref in self.references
            if ref.key is not None and (ref.required or ref.access_kind == "os.environ[]")
        }

    @property
    def dynamic_references(self) -> list[EnvRef]:
        """Return references whose key could not be statically resolved."""
        return [ref for ref in self.references if ref.is_dynamic]


@dataclass(slots=True)
class RuleSpec:
    """Validation rule for a single environment variable."""

    key: str
    required: bool = False
    type: str | None = None
    enum: list[str] | None = None
    non_placeholder: bool | None = None
    url_schemes: list[str] | None = None
    min_length: int | None = None
    pattern: str | None = None
    allow_empty: bool = False
    description: str | None = None


@dataclass(slots=True)
class EnvSpecConfig:
    """Loaded configuration from envspec.toml, .envspec.json, or defaults."""

    env_file: str = ".env"
    example_file: str = ".env.example"
    scan_paths: list[str] = field(default_factory=lambda: ["."])
    exclude_dirs: list[str] = field(default_factory=lambda: sorted(DEFAULT_EXCLUDE_DIRS))
    ignore_keys: list[str] = field(default_factory=list)
    allow_extra: bool = False
    allow_missing_in_env: bool = False
    allow_unreferenced: bool = False
    check_placeholders: bool = True
    check_secrets: bool = True
    rules: dict[str, RuleSpec] = field(default_factory=dict)
    config_path: str | None = None


@dataclass(slots=True)
class AuditReport:
    """Complete result of an envspec audit or scan invocation."""

    command: str
    issues: list[Issue] = field(default_factory=list)
    metadata: dict[str, object] = field(default_factory=dict)
    references: list[EnvRef] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        """Return count of error-level issues."""
        return sum(1 for issue in self.issues if issue.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        """Return count of warning-level issues."""
        return sum(1 for issue in self.issues if issue.severity == Severity.WARNING)

    @property
    def passed(self) -> bool:
        """Return True when zero issues were recorded."""
        return len(self.issues) == 0

    def exit_code(self) -> int:
        """Compute CLI exit code for this report."""
        return int(ExitCode.OK if self.passed else ExitCode.AUDIT_FAILED)
