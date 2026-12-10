"""Tests for envspec.ast_scanner."""

from __future__ import annotations

from pathlib import Path
import pytest

from envspec.ast_scanner import scan_paths, scan_python_file, scan_python_source
from envspec.models import EnvFileNotFoundError


def test_scan_os_import_variants_and_access_patterns() -> None:
    source = """
import os
import os as sys_os
from os import environ as env, getenv

a = os.environ["REQ_KEY"]
b = os.environ.get("OPT_GET")
c = os.environ.get("OPT_DEFAULT", "fallback")
d = os.getenv("GETENV_NO_DEF")
e = os.getenv("GETENV_NONE", None)
f = os.getenv(key="KW_KEY", default="x")
g = sys_os.environ["ALIAS_KEY"]
h = env.pop("POP_KEY", "0")
i = env.setdefault("SETDEF_KEY", "1")
j = getenv("FROM_GETENV", "ok")
k = "IN_KEY" in os.environ
m = "NOT_IN_KEY" not in env

# Writes should not be treated as reads
os.environ["WRITTEN_ONLY"] = "abc"
"""
    result = scan_python_source(source, file_label="app.py")
    assert result.issues == []
    by_key = {ref.key: ref for ref in result.references if ref.key is not None}

    assert "WRITTEN_ONLY" not in by_key
    assert set(by_key.keys()) == {
        "REQ_KEY",
        "OPT_GET",
        "OPT_DEFAULT",
        "GETENV_NO_DEF",
        "GETENV_NONE",
        "KW_KEY",
        "ALIAS_KEY",
        "POP_KEY",
        "SETDEF_KEY",
        "FROM_GETENV",
        "IN_KEY",
        "NOT_IN_KEY",
    }

    assert by_key["REQ_KEY"].access_kind == "os.environ[]"
    assert by_key["REQ_KEY"].has_default is False
    assert by_key["OPT_GET"].has_default is False
    assert by_key["OPT_DEFAULT"].has_default is True
    assert by_key["GETENV_NO_DEF"].has_default is False
    assert by_key["GETENV_NONE"].has_default is False
    assert by_key["KW_KEY"].has_default is True
    assert by_key["SETDEF_KEY"].has_default is True
    assert by_key["IN_KEY"].access_kind == "os.environ.contains"
    assert by_key["IN_KEY"].has_default is True
    assert result.required_keys == {"REQ_KEY", "ALIAS_KEY"}


def test_scan_dynamic_lookups() -> None:
    source = """
import os

def read_prefixed(name: str) -> str | None:
    a = os.environ[name]
    b = os.getenv(f"APP_{name}", "default")
    return a or b
"""
    result = scan_python_source(source, file_label="dyn.py")
    assert len(result.dynamic_references) == 2
    assert result.literal_keys == set()
    assert result.dynamic_references[0].access_kind == "os.environ[]"
    assert result.dynamic_references[0].expression == "os.environ[name]"
    assert result.dynamic_references[1].access_kind == "os.getenv"
    assert result.dynamic_references[1].has_default is True


def test_scan_directory_skips_excluded_and_handles_syntax_errors(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "good.py").write_text('import os\nX = os.environ["GOOD_KEY"]\n', encoding="utf-8")
    (src / "broken.py").write_text("def oops(:\n    pass\n", encoding="utf-8")

    venv_dir = tmp_path / ".venv"
    venv_dir.mkdir()
    (venv_dir / "ignored.py").write_text('import os\nY = os.environ["VENV_KEY"]\n', encoding="utf-8")

    bad_utf8 = src / "binary_like.py"
    bad_utf8.write_bytes(b"\xff\xfe\x00")

    result = scan_paths([tmp_path], base_dir=tmp_path)
    assert "GOOD_KEY" in result.literal_keys
    assert "VENV_KEY" not in result.literal_keys
    issue_codes = {issue.code for issue in result.issues}
    assert "PYTHON_SYNTAX_ERROR" in issue_codes
    assert "FILE_READ_ERROR" in issue_codes


def test_scan_handles_utf8_bom() -> None:
    source = '\ufeffimport os\nPORT = os.environ["PORT"]\n'
    result = scan_python_source(source, file_label="bom.py")
    assert result.issues == []
    assert result.literal_keys == {"PORT"}


def test_scan_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(EnvFileNotFoundError):
        scan_paths([tmp_path / "nonexistent"])


def test_scan_single_file_missing(tmp_path: Path) -> None:
    res = scan_python_file(tmp_path / "nope.py", base_dir=tmp_path)
    assert res.files_scanned == 0
    assert res.issues[0].code == "FILE_READ_ERROR"
