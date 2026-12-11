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


def test_scan_basesettings_required_and_optional_fields() -> None:
    source = """
from pydantic_settings import BaseSettings
from pydantic import Field

class Settings(BaseSettings):
    DATABASE_URL: str
    API_KEY: str = Field(...)
    SECRET_TOKEN: str = Field()
    AUTH_TOKEN: str = Field(default=...)
    SIGNING_KEY: str = Field(min_length=16, description="Signing key")

    PORT: int = 8000
    DEBUG: bool = False
    OPTIONAL_NOTE: str | None = None
    DEFAULT_POS: str = Field("abc")
    DEFAULT_KW: str = Field(default="xyz")
    DEFAULT_NONE_KW: str | None = Field(default=None)
    TAGS: list[str] = Field(default_factory=list)
"""
    result = scan_python_source(source, file_label="settings.py")
    assert result.issues == []
    by_key = {ref.key: ref for ref in result.references if ref.key is not None}

    expected_required = {"DATABASE_URL", "API_KEY", "SECRET_TOKEN", "AUTH_TOKEN", "SIGNING_KEY"}
    expected_optional = {
        "PORT",
        "DEBUG",
        "OPTIONAL_NOTE",
        "DEFAULT_POS",
        "DEFAULT_KW",
        "DEFAULT_NONE_KW",
        "TAGS",
    }
    assert set(by_key.keys()) == expected_required | expected_optional
    assert result.required_keys == expected_required

    for key in expected_required:
        assert by_key[key].access_kind == "BaseSettings"
        assert by_key[key].required is True
        assert by_key[key].has_default is False

    for key in expected_optional:
        assert by_key[key].access_kind == "BaseSettings"
        assert by_key[key].required is False
        assert by_key[key].has_default is True


def test_scan_basesettings_annotated_field_defaults() -> None:
    source = """
from typing import Annotated
import typing
from pydantic import Field
from pydantic_settings import BaseSettings

class AnnotatedSettings(BaseSettings):
    REQ_ANNOTATED: Annotated[str, Field(description="required")]
    REQ_ELLIPSIS: Annotated[str, Field(default=...)]
    OPT_DEFAULT_KW: Annotated[str, Field(default="production")]
    OPT_DEFAULT_POS: Annotated[int, Field(30, ge=1)]
    OPT_FACTORY: Annotated[list[str], Field(default_factory=list)]
    OPT_NONE_KW: typing.Annotated[str | None, Field(default=None)]
    OPT_NESTED_ALIASED: Annotated[
        Annotated[str, Field(default="v1")],
        Field(alias="NESTED_API_VERSION"),
    ]
"""
    result = scan_python_source(source, file_label="annotated_settings.py")
    assert result.issues == []
    by_key = {ref.key: ref for ref in result.references if ref.key is not None}

    expected_required = {"REQ_ANNOTATED", "REQ_ELLIPSIS"}
    expected_optional = {
        "OPT_DEFAULT_KW",
        "OPT_DEFAULT_POS",
        "OPT_FACTORY",
        "OPT_NONE_KW",
        "NESTED_API_VERSION",
    }
    assert set(by_key.keys()) == expected_required | expected_optional
    assert result.required_keys == expected_required
    for key in expected_optional:
        assert by_key[key].required is False
        assert by_key[key].has_default is True


def test_scan_basesettings_import_variants_and_exclusions() -> None:
    source = """
import os
from typing import Annotated, ClassVar
import typing
import pydantic_settings as ps
import pydantic
from pydantic import PrivateAttr

class BaseCfg(ps.BaseSettings):
    BASE_KEY: str

class AppCfg(BaseCfg):
    model_config = ps.SettingsConfigDict(env_file=".env")
    APP_PORT: int = 9000
    CONST_A: ClassVar[int] = 1
    CONST_B: typing.ClassVar[str] = "ignored"
    CONST_C: Annotated[ClassVar[int], "meta"] = 2
    _private_field: str = "hidden"
    internal_attr: str = PrivateAttr(default="hidden")

    @property
    def computed_value(self) -> str:
        local_annotated: int = 42
        return os.getenv("FROM_METHOD", str(local_annotated))

    def helper(self) -> None:
        temp_var: str = "ignore_me"

class LegacyCfg(pydantic.BaseSettings):
    LEGACY_FLAG: bool = False
"""
    result = scan_python_source(source, file_label="cfg.py")
    assert result.issues == []
    by_key = {ref.key: ref for ref in result.references if ref.key is not None}

    assert set(by_key.keys()) == {"BASE_KEY", "APP_PORT", "FROM_METHOD", "LEGACY_FLAG"}
    assert by_key["BASE_KEY"].required is True
    assert by_key["APP_PORT"].required is False
    assert by_key["FROM_METHOD"].access_kind == "os.getenv"
    assert by_key["LEGACY_FLAG"].access_kind == "BaseSettings"


def test_scan_basesettings_env_prefix_case_and_aliases() -> None:
    source = """
from typing import Annotated
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class DictPrefixSettings(BaseSettings):
    model_config = {"env_prefix": "DICT_"}
    host: str = "localhost"

class ConfigClassSettings(BaseSettings):
    port: int = 8080
    class Config:
        env_prefix = "V1_"

class DirectPrefixSettings(BaseSettings):
    env_prefix = "DIRECT_"
    debug: bool = False

class PrefixedAliasSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="APP_")
    db_url: str
    custom_port: int = Field(default=5432, alias="SERVICE_PORT")
    auth_token: str = Field(validation_alias="AUTH_BEARER_TOKEN")
    annotated_secret: Annotated[str, Field(alias="ANNOTATED_SECRET")]
    multi_key: str = Field(validation_alias=AliasChoices("PRIMARY_TOKEN", "SECONDARY_TOKEN"))

class InheritedPrefixSettings(PrefixedAliasSettings):
    extra_flag: bool = True

class CaseSensitiveSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="svc_", case_sensitive=True)
    MixedCase: str
"""
    result = scan_python_source(source, file_label="prefixes.py")
    assert result.issues == []
    by_key = {ref.key: ref for ref in result.references if ref.key is not None}

    assert set(by_key.keys()) == {
        "DICT_HOST",
        "V1_PORT",
        "DIRECT_DEBUG",
        "APP_DB_URL",
        "SERVICE_PORT",
        "AUTH_BEARER_TOKEN",
        "ANNOTATED_SECRET",
        "PRIMARY_TOKEN",
        "SECONDARY_TOKEN",
        "APP_EXTRA_FLAG",
        "svc_MixedCase",
    }
    assert by_key["APP_DB_URL"].required is True
    assert by_key["SERVICE_PORT"].required is False
    assert by_key["AUTH_BEARER_TOKEN"].required is True
    assert by_key["ANNOTATED_SECRET"].required is True
    assert by_key["PRIMARY_TOKEN"].required is True
    assert by_key["SECONDARY_TOKEN"].required is True
    assert by_key["APP_EXTRA_FLAG"].required is False
    assert by_key["svc_MixedCase"].required is True
