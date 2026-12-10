"""Secret and credential leak detection for .env.example and repository files."""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from envspec.models import (
    DEFAULT_EXCLUDE_DIRS,
    EnvFileNotFoundError,
    Issue,
    ParsedEnv,
    Severity,
)

IGNORE_COMMENT_MARKERS = ("envspec:ignore", "pragma: allowlist secret")

EXACT_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "replace_me",
        "replace-me",
        "replaceme",
        "todo",
        "tbd",
        "fixme",
        "placeholder",
        "your_api_key",
        "your-api-key",
        "your_secret_here",
        "your-secret-here",
        "your_token_here",
        "your-token-here",
        "insert_here",
        "example",
        "dummy",
        "sample",
        "not_set",
        "none_set",
        "unset",
        "set-me",
        "set_me",
    }
)

PLACEHOLDER_PREFIXES: tuple[str, ...] = (
    "your_",
    "your-",
    "replace_",
    "replace-",
    "insert_",
    "insert-",
    "example_",
    "example-",
    "sample_",
    "sample-",
    "dummy_",
    "dummy-",
    "changeme_",
    "changeme-",
    "set-me",
    "set_me",
)

PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "your-",
    "your_",
    "placeholder",
    "changeme",
    "change_me",
    "change-me",
    "replace-me",
    "replace_me",
    "insert-here",
    "insert_here",
)

SAFE_URL_PASSWORDS: frozenset[str] = frozenset(
    {
        "pass",
        "password",
        "passwd",
        "pwd",
        "secret",
        "changeme",
        "change_me",
        "change-me",
        "your_password",
        "your-password",
        "placeholder",
        "example",
        "dummy",
        "sample",
        "test",
        "postgres",
        "mysql",
        "redis",
        "root",
        "admin",
        "user",
    }
)

SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "PRIVATE_KEY",
    "AUTH_KEY",
    "CLIENT_SECRET",
    "ACCESS_KEY",
    "SIGNING_KEY",
    "WEBHOOK_SECRET",
    "ENCRYPTION_KEY",
    "CREDENTIAL",
)

NON_SECRET_KEY_TOKENS: tuple[str, ...] = (
    "PUBLIC",
    "SITE_KEY",
    "PUBLISHABLE",
    "PRIMARY_KEY",
    "FOREIGN_KEY",
    "SORT_KEY",
    "CACHE_KEY",
    "MAP_KEY",
)

SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".env",
        ".example",
        ".sample",
        ".template",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".txt",
        ".md",
    }
)

URL_CREDENTIAL_PATTERN = re.compile(
    r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@\"']+?:([^\s/@\"']+)@[^\s/\"']+"
)


@dataclass(frozen=True, slots=True)
class SecretPattern:
    """Signature pattern for identifying known secret/token formats."""

    name: str
    regex: re.Pattern[str]


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        "AWS Access Key ID",
        re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b"),
    ),
    SecretPattern(
        "GitHub Token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    SecretPattern(
        "GitLab Personal Access Token",
        re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
    ),
    SecretPattern(
        "Slack Token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    SecretPattern(
        "Stripe Live Key",
        re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b"),
    ),
    SecretPattern(
        "OpenAI-style API Key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"),
    ),
    SecretPattern(
        "Google API Key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    SecretPattern(
        "SendGrid API Key",
        re.compile(r"\bSG\.[A-Za-z0-9\-_]{16,}\.[A-Za-z0-9\-_]{16,}\b"),
    ),
    SecretPattern(
        "PyPI API Token",
        re.compile(r"\bpypi-[A-Za-z0-9\-_]{32,}\b"),
    ),
    SecretPattern(
        "npm Access Token",
        re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    ),
    SecretPattern(
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    SecretPattern(
        "JWT Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)


def is_placeholder_value(value: str) -> bool:
    """Return True if value resembles a template or placeholder string."""
    stripped = value.strip()
    if not stripped:
        return False

    lower = stripped.lower()
    if lower in EXACT_PLACEHOLDERS:
        return True

    if (
        (stripped.startswith("<") and stripped.endswith(">"))
        or (stripped.startswith("${") and stripped.endswith("}"))
        or (stripped.startswith("{{") and stripped.endswith("}}"))
        or (stripped.startswith("[") and stripped.endswith("]") and "your" in lower)
    ):
        return True

    if lower.startswith(PLACEHOLDER_PREFIXES):
        return True

    if any(marker in lower for marker in PLACEHOLDER_SUBSTRINGS):
        return True

    if len(stripped) >= 3 and len(set(lower)) == 1 and lower[0] in {"x", "*", "-", ".", "_"}:
        return True

    url_match = URL_CREDENTIAL_PATTERN.search(stripped)
    if url_match:
        password = url_match.group(1)
        if _is_strict_placeholder_password(password):
            return True

    return False


def _is_strict_placeholder_password(password: str) -> bool:
    lower = password.strip().lower()
    if lower in {
        "pass",
        "password",
        "passwd",
        "pwd",
        "secret",
        "changeme",
        "change_me",
        "change-me",
        "your_password",
        "your-password",
        "placeholder",
        "example",
        "dummy",
        "sample",
    }:
        return True
    return (
        (lower.startswith("<") and lower.endswith(">"))
        or (lower.startswith("${") and lower.endswith("}"))
        or (lower.startswith("{{") and lower.endswith("}}"))
        or lower.startswith(PLACEHOLDER_PREFIXES)
        or any(marker in lower for marker in PLACEHOLDER_SUBSTRINGS)
        or (len(lower) >= 3 and len(set(lower)) == 1 and lower[0] in {"x", "*", "-"})
    )


def _is_placeholder_password(password: str) -> bool:
    lower = password.strip().lower()
    if not lower or lower in SAFE_URL_PASSWORDS:
        return True
    if (
        (lower.startswith("<") and lower.endswith(">"))
        or (lower.startswith("{") and lower.endswith("}"))
        or (lower.startswith("${") and lower.endswith("}"))
        or (lower.startswith("{{") and lower.endswith("}}"))
        or lower.startswith(PLACEHOLDER_PREFIXES)
        or any(marker in lower for marker in PLACEHOLDER_SUBSTRINGS)
    ):
        return True
    if len(lower) >= 3 and len(set(lower)) == 1 and lower[0] in {"x", "*", "-"}:
        return True
    return False


def is_sensitive_key(key: str) -> bool:
    """Return True if key name typically holds credentials or secrets."""
    upper = key.upper()
    if any(token in upper for token in NON_SECRET_KEY_TOKENS):
        return False
    if any(token in upper for token in SENSITIVE_KEY_TOKENS):
        return True
    return upper.endswith("_KEY")


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _character_class_count(text: str) -> int:
    has_lower = any("a" <= ch <= "z" for ch in text)
    has_upper = any("A" <= ch <= "Z" for ch in text)
    has_digit = any("0" <= ch <= "9" for ch in text)
    has_symbol = any(not ch.isalnum() and ch not in {"_", "-", "."} for ch in text)
    return sum((has_lower, has_upper, has_digit, has_symbol))


def _looks_like_high_entropy_secret(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 20 or any(ch.isspace() for ch in stripped):
        return False
    if is_placeholder_value(stripped):
        return False
    if stripped.startswith(("http://", "https://", "/")):
        return False
    if _character_class_count(stripped) < 2:
        return False
    return shannon_entropy(stripped) >= 3.4


def _line_has_ignore_marker(line: str) -> bool:
    lower = line.lower()
    return any(marker in lower for marker in IGNORE_COMMENT_MARKERS)


def _is_template_wrapped(text: str) -> bool:
    stripped = text.strip()
    return (
        (stripped.startswith("<") and stripped.endswith(">"))
        or (stripped.startswith("${") and stripped.endswith("}"))
        or (stripped.startswith("{{") and stripped.endswith("}}"))
    )


def _match_secret_signatures(text: str) -> str | None:
    if _is_template_wrapped(text):
        return None

    for pattern in SECRET_PATTERNS:
        match = pattern.regex.search(text)
        if match and not is_placeholder_value(match.group(0)):
            return pattern.name

    url_match = URL_CREDENTIAL_PATTERN.search(text)
    if url_match and not _is_placeholder_password(url_match.group(1)):
        return "URL with embedded non-placeholder password"

    return None


def scan_env_for_secrets(
    parsed_env: ParsedEnv,
    *,
    file_label: str | None = None,
) -> list[Issue]:
    """Scan a parsed .env.example (or template) for accidentally committed secrets."""
    label = file_label or str(parsed_env.path)
    issues: list[Issue] = []

    for entry in parsed_env.entries:
        if entry.inline_comment and _line_has_ignore_marker(entry.inline_comment):
            continue

        matched = _match_secret_signatures(entry.value)
        if matched is not None:
            issues.append(
                Issue(
                    code="POTENTIAL_SECRET",
                    severity=Severity.ERROR,
                    message=(
                        f"Potential secret detected ({matched}) in template value for '{entry.key}'"
                    ),
                    file=label,
                    line=entry.line,
                    key=entry.key,
                    hint="Replace with a synthetic placeholder or add '# envspec:ignore' if intentional.",
                )
            )
            continue

        if is_sensitive_key(entry.key) and _looks_like_high_entropy_secret(entry.value):
            issues.append(
                Issue(
                    code="POTENTIAL_SECRET",
                    severity=Severity.ERROR,
                    message=(
                        f"High-entropy credential-like value detected for sensitive key '{entry.key}'"
                    ),
                    file=label,
                    line=entry.line,
                    key=entry.key,
                    hint="Use a clear placeholder (e.g., '<your-secret-here>') in example templates.",
                )
            )

    return issues


def _should_scan_file(path: Path) -> bool:
    name = path.name
    if name.startswith(".env"):
        return True
    return path.suffix.lower() in SCAN_EXTENSIONS


def scan_file_for_secrets(path: str | Path, *, file_label: str | None = None) -> list[Issue]:
    """Scan an arbitrary text file for leaked secret signatures."""
    file_path = Path(path)
    label = file_label or file_path.as_posix()
    try:
        raw = file_path.read_bytes()
    except OSError:
        return []
    if b"\x00" in raw:
        return []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return []

    issues: list[Issue] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if _line_has_ignore_marker(line):
            continue
        matched = _match_secret_signatures(line)
        if matched is not None:
            issues.append(
                Issue(
                    code="POTENTIAL_SECRET",
                    severity=Severity.ERROR,
                    message=f"Potential secret detected ({matched})",
                    file=label,
                    line=line_no,
                    hint="Remove committed credential or rotate it immediately.",
                )
            )
    return issues


def scan_paths_for_secrets(
    paths: Iterable[str | Path],
    *,
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
    base_dir: Path | None = None,
) -> list[Issue]:
    """Recursively scan files under paths for leaked secret signatures."""
    excluded = set(exclude_dirs)
    targets: list[Path] = []
    seen: set[Path] = set()

    for raw in paths:
        target = Path(raw)
        if not target.exists():
            raise EnvFileNotFoundError(f"Secret scan path does not exist: {target}")
        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen and _should_scan_file(target):
                seen.add(resolved)
                targets.append(target)
            continue

        for root, dirs, files in os.walk(target, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in excluded)
            for fname in sorted(files):
                candidate = Path(root) / fname
                if _should_scan_file(candidate):
                    resolved = candidate.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        targets.append(candidate)

    issues: list[Issue] = []
    for file_path in sorted(targets, key=lambda p: p.as_posix()):
        label = file_path.as_posix()
        if base_dir is not None:
            try:
                label = file_path.resolve().relative_to(base_dir.resolve()).as_posix()
            except ValueError:
                pass
        issues.extend(scan_file_for_secrets(file_path, file_label=label))
    return issues
