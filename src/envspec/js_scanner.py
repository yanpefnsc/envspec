"""Comment-aware JavaScript and TypeScript environment variable scanner."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from envspec.models import EnvRef, Issue, ScanResult, Severity

JS_EXTENSIONS: tuple[str, ...] = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
VITE_INTRINSICS: frozenset[str] = frozenset({"MODE", "BASE_URL", "PROD", "DEV", "SSR"})

_REGEX_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {
        "return",
        "throw",
        "case",
        "default",
        "typeof",
        "void",
        "delete",
        "in",
        "instanceof",
        "new",
        "await",
        "yield",
        "else",
        "do",
        "of",
    }
)
_NO_REGEX_PREV_OP: frozenset[str] = frozenset({"++", "--"})
_NO_REGEX_PREV_PUNCT: frozenset[str] = frozenset({")", "]"})

_MULTI_OPS: tuple[str, ...] = (
    "===",
    "!==",
    "...",
    "??",
    "||",
    "&&",
    "==",
    "!=",
    "<=",
    ">=",
    "=>",
    "++",
    "--",
)


@dataclass(slots=True, frozen=True)
class _JsToken:
    kind: str  # IDENT, NUMBER, STRING, TEMPLATE_PART, REGEX, PUNCT, OP
    value: str
    line: int
    col: int
    offset: int
    end_offset: int


def _is_ident_start(ch: str) -> bool:
    return ch.isalpha() or ch in ("_", "$")


def _is_ident_part(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _decode_js_escape(nxt: str) -> str:
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "b": "\b",
        "f": "\f",
        "v": "\v",
        "0": "\0",
        "\\": "\\",
        "'": "'",
        '"': '"',
        "`": "`",
    }
    return escapes.get(nxt, nxt)


def _should_start_regex(last_token: _JsToken | None) -> bool:
    if last_token is None:
        return True
    if last_token.kind == "IDENT":
        return last_token.value in _REGEX_PREFIX_KEYWORDS
    if last_token.kind in {"NUMBER", "STRING", "TEMPLATE_PART", "REGEX"}:
        return False
    if last_token.kind == "PUNCT" and last_token.value in _NO_REGEX_PREV_PUNCT:
        return False
    if last_token.kind == "OP" and last_token.value in _NO_REGEX_PREV_OP:
        return False
    return True


def _normalize_source(source: str) -> str:
    if source.startswith("\ufeff"):
        source = source[1:]
    return source.replace("\r\n", "\n").replace("\r", "\n")


def _lex_js(source: str) -> tuple[str, list[_JsToken]]:
    """Lex JS/TS source, stripping comments (preserving newlines) and keeping strings intact."""
    n = len(source)
    stripped_chars: list[str] = []
    tokens: list[_JsToken] = []
    template_brace_depths: list[int] = []

    idx = 0
    line = 1
    line_start = 0

    def emit(kind: str, value: str, tok_line: int, tok_col: int, start: int, end: int) -> None:
        tokens.append(
            _JsToken(
                kind=kind,
                value=value,
                line=tok_line,
                col=tok_col,
                offset=start,
                end_offset=end,
            )
        )

    def scan_template_segment(start_idx: int, *, continuing: bool) -> int:
        nonlocal line, line_start
        seg_start = start_idx
        tok_line = line
        tok_col = start_idx - line_start
        buf: list[str] = []
        pos = start_idx + 1  # skip opening ` or closing }

        while pos < n:
            ch = source[pos]
            if ch == "\\":
                if pos + 1 < n:
                    nxt = source[pos + 1]
                    if nxt == "\n":
                        line += 1
                        line_start = pos + 2
                    else:
                        buf.append(_decode_js_escape(nxt))
                    pos += 2
                else:
                    pos += 1
                continue
            if ch == "`":
                end_pos = pos + 1
                stripped_chars.append(source[seg_start:end_pos])
                kind = "TEMPLATE_PART" if continuing else "STRING"
                emit(kind, "".join(buf), tok_line, tok_col, seg_start, end_pos)
                return end_pos
            if ch == "$" and pos + 1 < n and source[pos + 1] == "{":
                end_pos = pos + 2
                stripped_chars.append(source[seg_start:end_pos])
                emit("TEMPLATE_PART", "".join(buf), tok_line, tok_col, seg_start, end_pos)
                template_brace_depths.append(0)
                return end_pos
            if ch == "\n":
                line += 1
                line_start = pos + 1
            buf.append(ch)
            pos += 1

        stripped_chars.append(source[seg_start:n])
        emit("TEMPLATE_PART", "".join(buf), tok_line, tok_col, seg_start, n)
        return n

    while idx < n:
        ch = source[idx]

        # Whitespace
        if ch in (" ", "\t", "\v", "\f"):
            stripped_chars.append(ch)
            idx += 1
            continue
        if ch == "\n":
            stripped_chars.append(ch)
            idx += 1
            line += 1
            line_start = idx
            continue

        # Comments and regex/division
        if ch == "/":
            if idx + 1 < n and source[idx + 1] == "/":
                stripped_chars.append("  ")
                idx += 2
                while idx < n and source[idx] != "\n":
                    stripped_chars.append(" ")
                    idx += 1
                continue
            if idx + 1 < n and source[idx + 1] == "*":
                stripped_chars.append("  ")
                idx += 2
                while idx < n:
                    cur = source[idx]
                    if cur == "*" and idx + 1 < n and source[idx + 1] == "/":
                        stripped_chars.append("  ")
                        idx += 2
                        break
                    if cur == "\n":
                        stripped_chars.append("\n")
                        idx += 1
                        line += 1
                        line_start = idx
                    else:
                        stripped_chars.append(" ")
                        idx += 1
                continue

            last_tok = tokens[-1] if tokens else None
            if _should_start_regex(last_tok):
                tok_line = line
                tok_col = idx - line_start
                pos = idx + 1
                in_class = False
                closed = False
                while pos < n and source[pos] != "\n":
                    rc = source[pos]
                    if rc == "\\":
                        if pos + 1 < n and source[pos + 1] != "\n":
                            pos += 2
                        else:
                            break
                        continue
                    if rc == "[":
                        in_class = True
                    elif rc == "]":
                        in_class = False
                    elif rc == "/" and not in_class:
                        pos += 1
                        while pos < n and source[pos].isalpha():
                            pos += 1
                        closed = True
                        break
                    pos += 1
                if closed:
                    raw = source[idx:pos]
                    stripped_chars.append(raw)
                    emit("REGEX", raw, tok_line, tok_col, idx, pos)
                    idx = pos
                    continue

            tok_line = line
            tok_col = idx - line_start
            stripped_chars.append("/")
            emit("OP", "/", tok_line, tok_col, idx, idx + 1)
            idx += 1
            continue

        # Single / double quoted strings
        if ch in ("'", '"'):
            quote = ch
            tok_line = line
            tok_col = idx - line_start
            start = idx
            saved_line = line
            saved_line_start = line_start
            pos = idx + 1
            buf: list[str] = []
            closed = False
            while pos < n:
                sc = source[pos]
                if sc == "\\":
                    if pos + 1 < n:
                        nxt = source[pos + 1]
                        if nxt == "\n":
                            line += 1
                            line_start = pos + 2
                        else:
                            buf.append(_decode_js_escape(nxt))
                        pos += 2
                    else:
                        pos += 1
                    continue
                if sc == quote:
                    pos += 1
                    closed = True
                    break
                if sc == "\n":
                    break
                buf.append(sc)
                pos += 1
            if closed:
                stripped_chars.append(source[start:pos])
                emit("STRING", "".join(buf), tok_line, tok_col, start, pos)
                idx = pos
            else:
                # Unclosed quote (e.g. apostrophe in JSX text): restore and advance 1 char
                line = saved_line
                line_start = saved_line_start
                stripped_chars.append(ch)
                emit("OP", ch, tok_line, tok_col, start, start + 1)
                idx = start + 1
            continue

        # Template literals
        if ch == "`":
            idx = scan_template_segment(idx, continuing=False)
            continue

        # Brace tracking for template interpolation ${...}
        if ch == "{":
            tok_line = line
            tok_col = idx - line_start
            if template_brace_depths:
                template_brace_depths[-1] += 1
            stripped_chars.append("{")
            emit("PUNCT", "{", tok_line, tok_col, idx, idx + 1)
            idx += 1
            continue

        if ch == "}":
            if template_brace_depths and template_brace_depths[-1] == 0:
                template_brace_depths.pop()
                idx = scan_template_segment(idx, continuing=True)
                continue
            if template_brace_depths:
                template_brace_depths[-1] -= 1
            tok_line = line
            tok_col = idx - line_start
            stripped_chars.append("}")
            emit("PUNCT", "}", tok_line, tok_col, idx, idx + 1)
            idx += 1
            continue

        # Identifiers
        if _is_ident_start(ch):
            tok_line = line
            tok_col = idx - line_start
            start = idx
            idx += 1
            while idx < n and _is_ident_part(source[idx]):
                idx += 1
            ident = source[start:idx]
            stripped_chars.append(ident)
            emit("IDENT", ident, tok_line, tok_col, start, idx)
            continue

        # Numbers
        if ch.isdigit():
            tok_line = line
            tok_col = idx - line_start
            start = idx
            idx += 1
            while idx < n and (source[idx].isalnum() or source[idx] in ("_", ".")):
                idx += 1
            num = source[start:idx]
            stripped_chars.append(num)
            emit("NUMBER", num, tok_line, tok_col, start, idx)
            continue

        # Optional chaining ?. (only when not ternary like `a?.5:1`)
        if ch == "?" and idx + 1 < n and source[idx + 1] == ".":
            if not (idx + 2 < n and source[idx + 2].isdigit()):
                tok_line = line
                tok_col = idx - line_start
                stripped_chars.append("?.")
                emit("PUNCT", "?.", tok_line, tok_col, idx, idx + 2)
                idx += 2
                continue

        # Multi-character operators
        matched_op = None
        for op in _MULTI_OPS:
            if source.startswith(op, idx):
                matched_op = op
                break
        if matched_op is not None:
            tok_line = line
            tok_col = idx - line_start
            stripped_chars.append(matched_op)
            emit("OP", matched_op, tok_line, tok_col, idx, idx + len(matched_op))
            idx += len(matched_op)
            continue

        # Single-character punctuation/operators
        tok_line = line
        tok_col = idx - line_start
        stripped_chars.append(ch)
        kind = "PUNCT" if ch in (".", "[", "]", "(", ")", ",", ":", ";") else "OP"
        emit(kind, ch, tok_line, tok_col, idx, idx + 1)
        idx += 1

    return "".join(stripped_chars), tokens


def strip_js_comments(source: str) -> str:
    """Strip JS/TS comments while preserving line numbers and string/regex literals."""
    normalized = _normalize_source(source)
    stripped, _ = _lex_js(normalized)
    return stripped


def _find_matching(tokens: list[_JsToken], open_idx: int, open_val: str, close_val: str) -> int | None:
    depth = 0
    for idx in range(open_idx, len(tokens)):
        tok = tokens[idx]
        if tok.kind == "PUNCT":
            if tok.value == open_val:
                depth += 1
            elif tok.value == close_val:
                depth -= 1
                if depth == 0:
                    return idx
    return None


def _is_assignment_target(tokens: list[_JsToken], after_idx: int) -> bool:
    return after_idx < len(tokens) and tokens[after_idx].kind == "OP" and tokens[after_idx].value == "="


def _has_fallback_operator(tokens: list[_JsToken], after_idx: int) -> bool:
    idx = after_idx
    while idx < len(tokens) and tokens[idx].kind == "OP" and tokens[idx].value == "!":
        idx += 1
    return idx < len(tokens) and tokens[idx].kind == "OP" and tokens[idx].value in {"??", "||"}


def _is_member_dot(tok: _JsToken) -> bool:
    return tok.kind == "PUNCT" and tok.value in {".", "?."}


def _preceded_by_member_dot(tokens: list[_JsToken], idx: int) -> bool:
    return idx > 0 and _is_member_dot(tokens[idx - 1])


def _extract_destructuring_refs(
    tokens: list[_JsToken],
    open_brace_idx: int,
    close_brace_idx: int,
    *,
    file_label: str,
    access_kind: str,
    ignore_intrinsics: frozenset[str],
) -> list[EnvRef]:
    refs: list[EnvRef] = []
    # Split inner tokens by top-level comma
    items: list[list[_JsToken]] = []
    current: list[_JsToken] = []
    depth = 0

    for tok in tokens[open_brace_idx + 1 : close_brace_idx]:
        if tok.kind == "PUNCT":
            if tok.value in {"{", "[", "("}:
                depth += 1
            elif tok.value in {"}", "]", ")"}:
                depth -= 1
            elif tok.value == "," and depth == 0:
                if current:
                    items.append(current)
                    current = []
                continue
        current.append(tok)
    if current:
        items.append(current)

    for item in items:
        first = item[0]
        if first.kind == "OP" and first.value == "...":
            continue
        if first.kind not in {"IDENT", "STRING"}:
            continue
        key = first.value
        if key in ignore_intrinsics:
            continue

        has_default = False
        sub_depth = 0
        for tok in item[1:]:
            if tok.kind == "PUNCT":
                if tok.value in {"{", "[", "("}:
                    sub_depth += 1
                elif tok.value in {"}", "]", ")"}:
                    sub_depth -= 1
            elif sub_depth == 0 and tok.kind == "OP" and tok.value == "=":
                has_default = True
                break

        refs.append(
            EnvRef(
                key=key,
                file=file_label,
                line=first.line,
                col=first.col,
                access_kind=access_kind,
                has_default=has_default,
                is_dynamic=False,
            )
        )
    return refs


def _scan_bracket_access(
    tokens: list[_JsToken],
    *,
    env_tok: _JsToken,
    bracket_search_idx: int,
    normalized: str,
    file_label: str,
    access_kind: str,
    ignore_intrinsics: frozenset[str],
    refs: list[EnvRef],
) -> int | None:
    """Parse `[...]` or `?.[...]` on `process.env` / `import.meta.env`.

    Returns the next token index to resume scanning from, or None if not a bracket access.
    """
    n = len(tokens)
    open_bracket: int | None = None
    if bracket_search_idx < n and tokens[bracket_search_idx].kind == "PUNCT" and tokens[bracket_search_idx].value == "[":
        open_bracket = bracket_search_idx
    elif (
        bracket_search_idx + 1 < n
        and tokens[bracket_search_idx].kind == "PUNCT"
        and tokens[bracket_search_idx].value == "?."
        and tokens[bracket_search_idx + 1].kind == "PUNCT"
        and tokens[bracket_search_idx + 1].value == "["
    ):
        open_bracket = bracket_search_idx + 1

    if open_bracket is None:
        return None

    close_bracket = _find_matching(tokens, open_bracket, "[", "]")
    if close_bracket is None:
        return None

    after = close_bracket + 1
    if not _is_assignment_target(tokens, after):
        inner = tokens[open_bracket + 1 : close_bracket]
        has_default = _has_fallback_operator(tokens, after)
        if len(inner) == 1 and inner[0].kind == "STRING":
            if inner[0].value not in ignore_intrinsics:
                refs.append(
                    EnvRef(
                        key=inner[0].value,
                        file=file_label,
                        line=env_tok.line,
                        col=env_tok.col,
                        access_kind=access_kind,
                        has_default=has_default,
                        is_dynamic=False,
                    )
                )
        elif inner:
            expr_text = normalized[env_tok.offset : tokens[close_bracket].end_offset]
            refs.append(
                EnvRef(
                    key=None,
                    file=file_label,
                    line=env_tok.line,
                    col=env_tok.col,
                    access_kind=access_kind,
                    has_default=has_default,
                    is_dynamic=True,
                    expression=expr_text,
                )
            )
    return open_bracket + 1


def _scan_env_member(
    tokens: list[_JsToken],
    *,
    env_tok: _JsToken,
    member_start_idx: int,
    normalized: str,
    file_label: str,
    dot_access_kind: str,
    bracket_access_kind: str,
    ignore_intrinsics: frozenset[str],
    refs: list[EnvRef],
) -> int | None:
    """Scan `.KEY`, `?.KEY`, `[...]`, or `?.[...]` after `process.env` or `import.meta.env`."""
    n = len(tokens)
    if (
        member_start_idx + 1 < n
        and _is_member_dot(tokens[member_start_idx])
        and tokens[member_start_idx + 1].kind == "IDENT"
    ):
        key_tok = tokens[member_start_idx + 1]
        after = member_start_idx + 2
        is_method_call = (
            after < n and tokens[after].kind == "PUNCT" and tokens[after].value == "("
        )
        if (
            not is_method_call
            and not _is_assignment_target(tokens, after)
            and key_tok.value not in ignore_intrinsics
        ):
            refs.append(
                EnvRef(
                    key=key_tok.value,
                    file=file_label,
                    line=env_tok.line,
                    col=env_tok.col,
                    access_kind=dot_access_kind,
                    has_default=_has_fallback_operator(tokens, after),
                    is_dynamic=False,
                )
            )
        return after

    return _scan_bracket_access(
        tokens,
        env_tok=env_tok,
        bracket_search_idx=member_start_idx,
        normalized=normalized,
        file_label=file_label,
        access_kind=bracket_access_kind,
        ignore_intrinsics=ignore_intrinsics,
        refs=refs,
    )


def scan_js_source(source: str, *, file_label: str = "<string>") -> ScanResult:
    """Scan JavaScript or TypeScript source code for environment variable references."""
    normalized = _normalize_source(source)
    _, tokens = _lex_js(normalized)
    result = ScanResult(files_scanned=1)
    n = len(tokens)
    i = 0

    while i < n:
        tok = tokens[i]

        # Object destructuring: const { KEY, OTHER = "x" } = process.env / import.meta.env
        if tok.kind == "PUNCT" and tok.value == "{":
            close_brace = _find_matching(tokens, i, "{", "}")
            if (
                close_brace is not None
                and close_brace + 4 < n
                and tokens[close_brace + 1].kind == "OP"
                and tokens[close_brace + 1].value == "="
            ):
                rhs = close_brace + 2
                if (
                    tokens[rhs].kind == "IDENT"
                    and tokens[rhs].value == "process"
                    and _is_member_dot(tokens[rhs + 1])
                    and tokens[rhs + 2].kind == "IDENT"
                    and tokens[rhs + 2].value == "env"
                ):
                    after_env = rhs + 3
                    is_direct_env = after_env >= n or (
                        not _is_member_dot(tokens[after_env])
                        and not (tokens[after_env].kind == "PUNCT" and tokens[after_env].value == "[")
                    )
                    if is_direct_env:
                        result.references.extend(
                            _extract_destructuring_refs(
                                tokens,
                                i,
                                close_brace,
                                file_label=file_label,
                                access_kind="process.env",
                                ignore_intrinsics=frozenset(),
                            )
                        )
                        i = after_env
                        continue

                if (
                    rhs + 4 < n
                    and tokens[rhs].kind == "IDENT"
                    and tokens[rhs].value == "import"
                    and tokens[rhs + 1].kind == "PUNCT"
                    and tokens[rhs + 1].value == "."
                    and tokens[rhs + 2].kind == "IDENT"
                    and tokens[rhs + 2].value == "meta"
                    and tokens[rhs + 3].kind == "PUNCT"
                    and tokens[rhs + 3].value == "."
                    and tokens[rhs + 4].kind == "IDENT"
                    and tokens[rhs + 4].value == "env"
                ):
                    after_env = rhs + 5
                    is_direct_env = after_env >= n or (
                        not _is_member_dot(tokens[after_env])
                        and not (tokens[after_env].kind == "PUNCT" and tokens[after_env].value == "[")
                    )
                    if is_direct_env:
                        result.references.extend(
                            _extract_destructuring_refs(
                                tokens,
                                i,
                                close_brace,
                                file_label=file_label,
                                access_kind="import.meta.env",
                                ignore_intrinsics=VITE_INTRINSICS,
                            )
                        )
                        i = after_env
                        continue

        # process.env.KEY / process.env["KEY"] / process.env[expr]
        if (
            tok.kind == "IDENT"
            and tok.value == "process"
            and not _preceded_by_member_dot(tokens, i)
            and i + 3 < n
            and _is_member_dot(tokens[i + 1])
            and tokens[i + 2].kind == "IDENT"
            and tokens[i + 2].value == "env"
        ):
            next_idx = _scan_env_member(
                tokens,
                env_tok=tok,
                member_start_idx=i + 3,
                normalized=normalized,
                file_label=file_label,
                dot_access_kind="process.env",
                bracket_access_kind="process.env[]",
                ignore_intrinsics=frozenset(),
                refs=result.references,
            )
            if next_idx is not None:
                i = next_idx
                continue

        # import.meta.env.KEY / import.meta.env["KEY"] / import.meta.env[expr]
        if (
            tok.kind == "IDENT"
            and tok.value == "import"
            and not _preceded_by_member_dot(tokens, i)
            and i + 5 < n
            and tokens[i + 1].kind == "PUNCT"
            and tokens[i + 1].value == "."
            and tokens[i + 2].kind == "IDENT"
            and tokens[i + 2].value == "meta"
            and tokens[i + 3].kind == "PUNCT"
            and tokens[i + 3].value == "."
            and tokens[i + 4].kind == "IDENT"
            and tokens[i + 4].value == "env"
        ):
            next_idx = _scan_env_member(
                tokens,
                env_tok=tok,
                member_start_idx=i + 5,
                normalized=normalized,
                file_label=file_label,
                dot_access_kind="import.meta.env",
                bracket_access_kind="import.meta.env[]",
                ignore_intrinsics=VITE_INTRINSICS,
                refs=result.references,
            )
            if next_idx is not None:
                i = next_idx
                continue

        # Deno.env.get("KEY") / Deno.env.get(expr)
        if (
            tok.kind == "IDENT"
            and tok.value == "Deno"
            and not _preceded_by_member_dot(tokens, i)
            and i + 5 < n
            and _is_member_dot(tokens[i + 1])
            and tokens[i + 2].kind == "IDENT"
            and tokens[i + 2].value == "env"
            and _is_member_dot(tokens[i + 3])
            and tokens[i + 4].kind == "IDENT"
            and tokens[i + 4].value == "get"
            and tokens[i + 5].kind == "PUNCT"
            and tokens[i + 5].value == "("
        ):
            open_paren = i + 5
            close_paren = _find_matching(tokens, open_paren, "(", ")")
            if close_paren is not None:
                after = close_paren + 1
                inner = tokens[open_paren + 1 : close_paren]
                has_default = _has_fallback_operator(tokens, after)
                if len(inner) == 1 and inner[0].kind == "STRING":
                    result.references.append(
                        EnvRef(
                            key=inner[0].value,
                            file=file_label,
                            line=tok.line,
                            col=tok.col,
                            access_kind="Deno.env.get",
                            has_default=has_default,
                            is_dynamic=False,
                        )
                    )
                elif inner:
                    expr_text = normalized[tok.offset : tokens[close_paren].end_offset]
                    result.references.append(
                        EnvRef(
                            key=None,
                            file=file_label,
                            line=tok.line,
                            col=tok.col,
                            access_kind="Deno.env.get",
                            has_default=has_default,
                            is_dynamic=True,
                            expression=expr_text,
                        )
                    )
                i = open_paren + 1
                continue

        i += 1

    return result


def _format_label(path: Path, base_dir: Path | None) -> str:
    if base_dir is not None:
        try:
            return path.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def scan_js_file(path: str | Path, *, base_dir: Path | None = None) -> ScanResult:
    """Read and scan a single JavaScript or TypeScript file."""
    file_path = Path(path)
    label = _format_label(file_path, base_dir)
    try:
        source = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        return ScanResult(
            files_scanned=0,
            issues=[
                Issue(
                    code="FILE_READ_ERROR",
                    severity=Severity.ERROR,
                    message=f"Unable to decode JS/TS file as UTF-8: {exc.reason}",
                    file=label,
                )
            ],
        )
    except OSError as exc:
        return ScanResult(
            files_scanned=0,
            issues=[
                Issue(
                    code="FILE_READ_ERROR",
                    severity=Severity.ERROR,
                    message=f"Unable to read JS/TS file: {exc}",
                    file=label,
                )
            ],
        )
    return scan_js_source(source, file_label=label)
