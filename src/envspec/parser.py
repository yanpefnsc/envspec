"""Robust zero-dependency .env file parser."""

from __future__ import annotations

import re
from pathlib import Path

from envspec.models import (
    EnvEntry,
    EnvFileNotFoundError,
    EnvFileReadError,
    Issue,
    ParsedEnv,
    Severity,
)

KEY_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def read_text_utf8(path: Path) -> str:
    """Read a text file as UTF-8, raising structured errors on failure."""
    if not path.exists():
        raise EnvFileNotFoundError(f"File not found: {path}")
    if path.is_dir():
        raise EnvFileReadError(f"Expected a file but found a directory: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise EnvFileReadError(
            f"Unable to decode '{path}' as UTF-8 (offset {exc.start}): {exc.reason}"
        ) from exc
    except OSError as exc:
        raise EnvFileReadError(f"Unable to read '{path}': {exc}") from exc


def parse_env_file(path: str | Path, *, display_path: str | None = None) -> ParsedEnv:
    """Parse a .env or .env.example file from disk."""
    file_path = Path(path)
    content = read_text_utf8(file_path)
    return parse_env_content(
        content,
        path=file_path,
        display_path=display_path or str(file_path),
    )


def _skip_horizontal_ws(content: str, idx: int) -> int:
    n = len(content)
    while idx < n and content[idx] in (" ", "\t"):
        idx += 1
    return idx


def _skip_to_eol(content: str, idx: int) -> int:
    n = len(content)
    while idx < n and content[idx] != "\n":
        idx += 1
    return idx


def _consume_after_closing_quote(
    content: str,
    idx: int,
    line: int,
    key: str,
    file_label: str,
    issues: list[Issue],
) -> tuple[int, str | None]:
    """Consume optional whitespace and inline comment after a closing quote."""
    n = len(content)
    idx = _skip_horizontal_ws(content, idx)
    if idx >= n or content[idx] == "\n":
        return idx, None
    if content[idx] == "#":
        comment_start = idx + 1
        end = _skip_to_eol(content, idx)
        return end, content[comment_start:end].strip()

    issues.append(
        Issue(
            code="MALFORMED_LINE",
            severity=Severity.ERROR,
            message=f"Unexpected trailing characters after quoted value for key '{key}'",
            file=file_label,
            line=line,
            key=key,
        )
    )
    return _skip_to_eol(content, idx), None


def _parse_double_quoted(
    content: str,
    idx: int,
    line: int,
    entry_line: int,
    key: str,
    file_label: str,
    issues: list[Issue],
) -> tuple[str, int, int, str | None]:
    """Parse a double-quoted value supporting multiline strings and escapes."""
    n = len(content)
    idx += 1  # consume opening '"'
    buf: list[str] = []
    closed = False

    while idx < n:
        ch = content[idx]
        if ch == "\\":
            if idx + 1 >= n:
                idx += 1
                break
            nxt = content[idx + 1]
            if nxt == "n":
                buf.append("\n")
            elif nxt == "r":
                buf.append("\r")
            elif nxt == "t":
                buf.append("\t")
            elif nxt in ('"', "\\", "$"):
                buf.append(nxt)
            elif nxt == "\n":
                line += 1
            else:
                buf.append("\\" + nxt)
            idx += 2
            continue
        if ch == '"':
            idx += 1
            closed = True
            break
        if ch == "\n":
            line += 1
        buf.append(ch)
        idx += 1

    if not closed:
        issues.append(
            Issue(
                code="UNTERMINATED_QUOTE",
                severity=Severity.ERROR,
                message=f"Unterminated double-quoted value for key '{key}'",
                file=file_label,
                line=entry_line,
                key=key,
            )
        )
        return "".join(buf), idx, line, None

    idx, comment = _consume_after_closing_quote(
        content, idx, line, key, file_label, issues
    )
    return "".join(buf), idx, line, comment


def _parse_single_quoted(
    content: str,
    idx: int,
    line: int,
    entry_line: int,
    key: str,
    file_label: str,
    issues: list[Issue],
) -> tuple[str, int, int, str | None]:
    """Parse a literal single-quoted value supporting multiline strings."""
    n = len(content)
    idx += 1  # consume opening "'"
    buf: list[str] = []
    closed = False

    while idx < n:
        ch = content[idx]
        if ch == "'":
            idx += 1
            closed = True
            break
        if ch == "\n":
            line += 1
        buf.append(ch)
        idx += 1

    if not closed:
        issues.append(
            Issue(
                code="UNTERMINATED_QUOTE",
                severity=Severity.ERROR,
                message=f"Unterminated single-quoted value for key '{key}'",
                file=file_label,
                line=entry_line,
                key=key,
            )
        )
        return "".join(buf), idx, line, None

    idx, comment = _consume_after_closing_quote(
        content, idx, line, key, file_label, issues
    )
    return "".join(buf), idx, line, comment


def _parse_unquoted(content: str, idx: int) -> tuple[str, int, str | None]:
    """Parse an unquoted value up to an inline comment or end of line."""
    n = len(content)
    start = idx
    inline_comment: str | None = None

    while idx < n and content[idx] != "\n":
        if content[idx] == "#" and idx > 0 and content[idx - 1] in (" ", "\t"):
            end = _skip_to_eol(content, idx)
            inline_comment = content[idx + 1 : end].strip()
            raw = content[start:idx].rstrip(" \t")
            return raw, end, inline_comment
        idx += 1

    raw = content[start:idx].rstrip(" \t")
    return raw, idx, None


def parse_env_content(
    content: str,
    *,
    path: Path | None = None,
    display_path: str | None = None,
) -> ParsedEnv:
    """Parse raw .env content into entries and structural issues."""
    if content.startswith("\ufeff"):
        content = content[1:]
    content = content.replace("\r\n", "\n").replace("\r", "\n")

    resolved_path = path if path is not None else Path(".env")
    file_label = display_path if display_path is not None else str(resolved_path)

    parsed = ParsedEnv(path=resolved_path)
    seen_lines: dict[str, list[int]] = {}

    idx = 0
    line = 1
    n = len(content)

    while idx < n:
        idx = _skip_horizontal_ws(content, idx)
        if idx >= n:
            break
        if content[idx] == "\n":
            idx += 1
            line += 1
            continue
        if content[idx] == "#":
            idx = _skip_to_eol(content, idx)
            if idx < n and content[idx] == "\n":
                idx += 1
                line += 1
            continue

        entry_line = line
        eol = _skip_to_eol(content, idx)
        eq_pos = content.find("=", idx, eol)

        if eq_pos == -1:
            parsed.issues.append(
                Issue(
                    code="MALFORMED_LINE",
                    severity=Severity.ERROR,
                    message="Malformed line: missing '=' assignment operator",
                    file=file_label,
                    line=entry_line,
                )
            )
            idx = eol + 1 if eol < n else eol
            line += 1
            continue

        lhs = content[idx:eq_pos]
        exported = False
        if lhs.startswith("export") and len(lhs) > 6 and lhs[6] in (" ", "\t"):
            exported = True
            key = lhs[6:].strip()
        else:
            key = lhs.strip()

        idx = _skip_horizontal_ws(content, eq_pos + 1)

        quoted: str | None = None
        inline_comment: str | None = None
        if idx >= n or content[idx] == "\n":
            value = ""
        elif content[idx] == '"':
            quoted = '"'
            value, idx, line, inline_comment = _parse_double_quoted(
                content, idx, line, entry_line, key or "<empty>", file_label, parsed.issues
            )
        elif content[idx] == "'":
            quoted = "'"
            value, idx, line, inline_comment = _parse_single_quoted(
                content, idx, line, entry_line, key or "<empty>", file_label, parsed.issues
            )
        else:
            value, idx, inline_comment = _parse_unquoted(content, idx)

        if idx < n and content[idx] == "\n":
            idx += 1
            line += 1

        if not KEY_PATTERN.fullmatch(key):
            parsed.issues.append(
                Issue(
                    code="INVALID_KEY_NAME",
                    severity=Severity.ERROR,
                    message=(
                        "Invalid environment variable name "
                        f"(expected [A-Za-z_][A-Za-z0-9_]*): '{key}'"
                        if key
                        else "Invalid line: missing variable name before '='"
                    ),
                    file=file_label,
                    line=entry_line,
                    key=key or None,
                )
            )
            continue

        if key in seen_lines:
            first_line = seen_lines[key][0]
            seen_lines[key].append(entry_line)
            parsed.duplicate_keys[key] = list(seen_lines[key])
            parsed.issues.append(
                Issue(
                    code="DUPLICATE_KEY",
                    severity=Severity.ERROR,
                    message=f"Duplicate key '{key}' (first defined on line {first_line})",
                    file=file_label,
                    line=entry_line,
                    key=key,
                )
            )
        else:
            seen_lines[key] = [entry_line]

        entry = EnvEntry(
            key=key,
            value=value,
            line=entry_line,
            quoted=quoted,
            exported=exported,
            inline_comment=inline_comment,
        )
        parsed.entries.append(entry)
        parsed.values[key] = entry

    return parsed
