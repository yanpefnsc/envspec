"""Tests for envspec.parser."""

from __future__ import annotations

from pathlib import Path
import pytest

from envspec.models import EnvFileNotFoundError, EnvFileReadError
from envspec.parser import parse_env_content, parse_env_file


def test_parse_basic_and_empty_values() -> None:
    content = (
        "# comment line\n"
        "   # indented comment\n"
        "\n"
        "HOST=localhost\n"
        "EMPTY_UNQUOTED=\n"
        'EMPTY_DOUBLE=""\n'
        "EMPTY_SINGLE=''\n"
        "SPACED_KEY =  trimmed_val  \n"
    )
    parsed = parse_env_content(content)
    assert parsed.issues == []
    assert parsed.values["HOST"].value == "localhost"
    assert parsed.values["EMPTY_UNQUOTED"].value == ""
    assert parsed.values["EMPTY_DOUBLE"].value == ""
    assert parsed.values["EMPTY_DOUBLE"].quoted == '"'
    assert parsed.values["EMPTY_SINGLE"].value == ""
    assert parsed.values["EMPTY_SINGLE"].quoted == "'"
    assert parsed.values["SPACED_KEY"].value == "trimmed_val"


def test_parse_export_prefix_without_false_positive() -> None:
    content = (
        "export API_PORT=9000\n"
        "export\tLOG_LEVEL=info\n"
        "export_path=/var/exports\n"
    )
    parsed = parse_env_content(content)
    assert parsed.issues == []
    assert parsed.values["API_PORT"].exported is True
    assert parsed.values["API_PORT"].value == "9000"
    assert parsed.values["LOG_LEVEL"].exported is True
    assert parsed.values["LOG_LEVEL"].value == "info"
    assert parsed.values["export_path"].exported is False
    assert parsed.values["export_path"].value == "/var/exports"


def test_parse_inline_comments_and_hash_values() -> None:
    content = (
        "PORT=8000 # server port\n"
        "TABBED=abc\t# tabbed comment\n"
        "BLANK_COMMENT= # only comment\n"
        "HEX_COLOR=#ff00aa\n"
        "PATH_HASH=foo#bar\n"
        'QUOTED_HASH="hello # world" # after quote\n'
        "SINGLE_HASH='stay # literal' # end\n"
    )
    parsed = parse_env_content(content)
    assert parsed.issues == []
    assert parsed.values["PORT"].value == "8000"
    assert parsed.values["PORT"].inline_comment == "server port"
    assert parsed.values["TABBED"].value == "abc"
    assert parsed.values["BLANK_COMMENT"].value == ""
    assert parsed.values["BLANK_COMMENT"].inline_comment == "only comment"
    assert parsed.values["HEX_COLOR"].value == "#ff00aa"
    assert parsed.values["HEX_COLOR"].inline_comment is None
    assert parsed.values["PATH_HASH"].value == "foo#bar"
    assert parsed.values["QUOTED_HASH"].value == "hello # world"
    assert parsed.values["QUOTED_HASH"].inline_comment == "after quote"
    assert parsed.values["SINGLE_HASH"].value == "stay # literal"


def test_parse_escapes_and_multiline_quotes() -> None:
    content = (
        'ESCAPED="line1\\nline2\\t\\"q\\"\\\\\\$x\\d"\n'
        "SINGLE_LIT='raw\\n\\t'\n"
        'MULTI_DOUBLE="first\nsecond\nthird"\n'
        "MULTI_SINGLE='alpha\nbeta'\n"
        "AFTER=ok\n"
    )
    parsed = parse_env_content(content)
    assert parsed.issues == []
    assert parsed.values["ESCAPED"].value == 'line1\nline2\t"q"\\$x\\d'
    assert parsed.values["SINGLE_LIT"].value == r"raw\n\t"
    assert parsed.values["MULTI_DOUBLE"].value == "first\nsecond\nthird"
    assert parsed.values["MULTI_DOUBLE"].line == 3
    assert parsed.values["MULTI_SINGLE"].value == "alpha\nbeta"
    assert parsed.values["MULTI_SINGLE"].line == 6
    assert parsed.values["AFTER"].line == 8
    assert parsed.values["AFTER"].value == "ok"


def test_parse_bom_and_crlf() -> None:
    content = "\ufeffKEY_A=one\r\nKEY_B=two\r\n"
    parsed = parse_env_content(content)
    assert parsed.issues == []
    assert parsed.values["KEY_A"].value == "one"
    assert parsed.values["KEY_B"].value == "two"


def test_parse_duplicate_keys_detected() -> None:
    content = "FOO=1\nBAR=2\nFOO=3\n"
    parsed = parse_env_content(content)
    assert parsed.duplicate_keys == {"FOO": [1, 3]}
    assert len(parsed.issues) == 1
    assert parsed.issues[0].code == "DUPLICATE_KEY"
    assert parsed.issues[0].line == 3
    assert parsed.issues[0].key == "FOO"
    assert parsed.values["FOO"].value == "3"


def test_parse_malformed_lines_and_unterminated_quotes() -> None:
    content = (
        "MISSING_EQUALS\n"
        "=no_key\n"
        "123INVALID=val\n"
        'TRAILING="ok" extra\n'
        'UNCLOSED_DQ="hello\nstill going\n'
    )
    parsed = parse_env_content(content)
    codes = [issue.code for issue in parsed.issues]
    assert codes == [
        "MALFORMED_LINE",
        "INVALID_KEY_NAME",
        "INVALID_KEY_NAME",
        "MALFORMED_LINE",
        "UNTERMINATED_QUOTE",
    ]


def test_parse_unterminated_single_quote() -> None:
    parsed = parse_env_content("KEY='never closed")
    assert len(parsed.issues) == 1
    assert parsed.issues[0].code == "UNTERMINATED_QUOTE"
    assert parsed.issues[0].line == 1


def test_env_entry_repr_redacts_value() -> None:
    parsed = parse_env_content("MY_SECRET=ultra_sensitive_value_123")
    entry_repr = repr(parsed.values["MY_SECRET"])
    parsed_repr = repr(parsed)
    assert "ultra_sensitive_value_123" not in entry_repr
    assert "ultra_sensitive_value_123" not in parsed_repr


def test_parse_env_file_errors(tmp_path: Path) -> None:
    with pytest.raises(EnvFileNotFoundError):
        parse_env_file(tmp_path / "missing.env")

    with pytest.raises(EnvFileReadError):
        parse_env_file(tmp_path)

    bad_utf8 = tmp_path / "bad.env"
    bad_utf8.write_bytes(b"KEY=\xff\xfe\xfd")
    with pytest.raises(EnvFileReadError):
        parse_env_file(bad_utf8)
