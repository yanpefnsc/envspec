"""Tests for envspec.validator (config loading, rules, drift audit, and sync)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from envspec.models import ConfigError, EnvEntry, EnvFileNotFoundError, EnvSpecError, RuleSpec
from envspec.validator import (
    load_config,
    run_check,
    run_init,
    run_scan,
    run_sync,
    validate_entry_against_rule,
)


def test_load_config_auto_discovery_order(tmp_path: Path) -> None:
    assert load_config(base_dir=tmp_path).config_path is None

    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[tool.envspec]\nallow_extra = true\n[tool.envspec.rules.PORT]\ntype = "int"\n',
        encoding="utf-8",
    )
    cfg_py = load_config(base_dir=tmp_path)
    assert cfg_py.allow_extra is True
    assert cfg_py.rules["PORT"].type == "int"

    json_cfg = tmp_path / ".envspec.json"
    json_cfg.write_text(
        json.dumps({"allow_extra": False, "rules": {"DEBUG": {"type": "bool"}}}),
        encoding="utf-8",
    )
    cfg_json = load_config(base_dir=tmp_path)
    assert cfg_json.config_path == str(json_cfg)
    assert "DEBUG" in cfg_json.rules

    toml_cfg = tmp_path / "envspec.toml"
    toml_cfg.write_text('\ufeffenv_file = ".env.local"\n', encoding="utf-8")
    cfg_toml = load_config(base_dir=tmp_path)
    assert cfg_toml.config_path == str(toml_cfg)
    assert cfg_toml.env_file == ".env.local"


def test_load_config_errors(tmp_path: Path) -> None:
    with pytest.raises(EnvFileNotFoundError):
        load_config(tmp_path / "missing.toml", base_dir=tmp_path)

    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("rules = [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad_toml)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{bad json", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad_json)

    unknown_key = tmp_path / "unknown.toml"
    unknown_key.write_text("mystery_flag = true\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(unknown_key)

    bad_rule = tmp_path / "bad_rule.toml"
    bad_rule.write_text('[rules.PORT]\ntype = "integer"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad_rule)

    bad_enum = tmp_path / "bad_enum.toml"
    bad_enum.write_text('[rules.MODE]\ntype = "enum"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad_enum)

    bool_min_len = tmp_path / "bool_min.toml"
    bool_min_len.write_text("[rules.KEY]\nmin_length = true\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bool_min_len)

    bad_regex = tmp_path / "bad_regex.toml"
    bad_regex.write_text('[rules.KEY]\npattern = "[unclosed"\n', encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(bad_regex)


def test_validate_entry_rule_types() -> None:
    # int
    assert validate_entry_against_rule(
        EnvEntry(key="PORT", value="-8080", line=1),
        RuleSpec(key="PORT", type="int"),
        file_label=".env",
        check_placeholders=True,
    ) == []
    assert (
        validate_entry_against_rule(
            EnvEntry(key="PORT", value="1_000", line=1),
            RuleSpec(key="PORT", type="int"),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "INVALID_INT"
    )

    # float
    assert validate_entry_against_rule(
        EnvEntry(key="RATE", value="0.75", line=1),
        RuleSpec(key="RATE", type="float"),
        file_label=".env",
        check_placeholders=True,
    ) == []
    assert (
        validate_entry_against_rule(
            EnvEntry(key="RATE", value="nan", line=1),
            RuleSpec(key="RATE", type="float"),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "INVALID_FLOAT"
    )

    # bool
    for valid_b in ("true", "FALSE", "1", "0", "yes", "No", "on", "OFF"):
        assert (
            validate_entry_against_rule(
                EnvEntry(key="FLAG", value=valid_b, line=1),
                RuleSpec(key="FLAG", type="bool"),
                file_label=".env",
                check_placeholders=True,
            )
            == []
        )
    assert (
        validate_entry_against_rule(
            EnvEntry(key="FLAG", value="maybe", line=1),
            RuleSpec(key="FLAG", type="bool"),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "INVALID_BOOL"
    )

    # url (including sqlite and scheme checks)
    assert (
        validate_entry_against_rule(
            EnvEntry(key="DB", value="sqlite:///./local.db", line=1),
            RuleSpec(key="DB", type="url"),
            file_label=".env",
            check_placeholders=True,
        )
        == []
    )
    assert (
        validate_entry_against_rule(
            EnvEntry(key="DB", value="https://example.com:99999", line=1),
            RuleSpec(key="DB", type="url"),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "INVALID_URL"
    )
    assert (
        validate_entry_against_rule(
            EnvEntry(key="DB", value="ftp://files.local/data", line=1),
            RuleSpec(key="DB", type="url", url_schemes=["https"]),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "INVALID_URL"
    )

    # enum, min_length, pattern, required empty, placeholder override
    assert (
        validate_entry_against_rule(
            EnvEntry(key="ENV", value="qa", line=1),
            RuleSpec(key="ENV", type="enum", enum=["dev", "prod"]),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "INVALID_ENUM"
    )
    assert (
        validate_entry_against_rule(
            EnvEntry(key="TOK", value="short", line=1),
            RuleSpec(key="TOK", min_length=12),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "MIN_LENGTH_VIOLATION"
    )
    assert (
        validate_entry_against_rule(
            EnvEntry(key="REGION", value="us_east", line=1),
            RuleSpec(key="REGION", pattern=r"^[a-z]{2}-[a-z]+-\d$"),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "PATTERN_MISMATCH"
    )
    assert (
        validate_entry_against_rule(
            EnvEntry(key="REQ", value="   ", line=1),
            RuleSpec(key="REQ", required=True),
            file_label=".env",
            check_placeholders=True,
        )[0].code
        == "REQUIRED_EMPTY"
    )
    assert (
        validate_entry_against_rule(
            EnvEntry(key="LABEL", value="example", line=1),
            RuleSpec(key="LABEL", non_placeholder=False),
            file_label=".env",
            check_placeholders=True,
        )
        == []
    )


def test_run_check_clean_project(sample_project: Path) -> None:
    config = load_config(base_dir=sample_project)
    report = run_check(config=config, base_dir=sample_project)
    assert report.passed is True
    assert report.issues == []
    assert report.exit_code() == 0
    assert report.metadata["files_scanned"] == 1


def test_run_check_detects_drift_placeholders_and_unreferenced(sample_project: Path) -> None:
    (sample_project / ".env").write_text(
        "\n".join(
            [
                "PORT=not_an_int",
                "DEBUG=changeme",
                "APP_ENV=development",
                "EXTRA_UNUSED=something",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (sample_project / "src" / "app.py").write_text(
        "import os\n"
        'PORT = os.environ["PORT"]\n'
        'DEBUG = os.getenv("DEBUG")\n'
        'APP_ENV = os.environ["APP_ENV"]\n'
        'MISSING_CODE_KEY = os.environ["UNDECLARED_KEY"]\n',
        encoding="utf-8",
    )

    config = load_config(base_dir=sample_project)
    report = run_check(config=config, base_dir=sample_project)
    codes = {issue.code for issue in report.issues}

    assert report.passed is False
    assert "REQUIRED_MISSING" in codes  # DATABASE_URL
    assert "INVALID_INT" in codes  # PORT
    assert "PLACEHOLDER_IN_ENV" in codes  # DEBUG=changeme
    assert "EXTRA_IN_ENV" in codes  # EXTRA_UNUSED
    assert "UNDECLARED_IN_EXAMPLE" in codes  # UNDECLARED_KEY
    assert "UNDECLARED_IN_ENV" in codes  # UNDECLARED_KEY
    assert "UNREFERENCED_VAR" in codes  # DATABASE_URL & EXTRA_UNUSED


def test_run_sync_example_preserves_comments_and_never_copies_secrets(tmp_path: Path) -> None:
    secret_val = "SuperRealSecret_Value_999"
    (tmp_path / ".env").write_text(
        f"EXISTING=real_val\nAPI_KEY={secret_val}\nPORT=9000\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "# Project defaults\nEXISTING=<keep-existing>\nOBSOLETE=old\n",
        encoding="utf-8",
    )
    (tmp_path / "envspec.toml").write_text(
        '[rules.PORT]\ntype = "int"\n',
        encoding="utf-8",
    )
    config = load_config(base_dir=tmp_path)

    sync_res, report = run_sync(
        config=config,
        base_dir=tmp_path,
        target="example",
        remove_extra=True,
    )
    assert report.passed is True
    assert sync_res.added_keys == ["API_KEY", "PORT"]
    assert sync_res.removed_keys == ["OBSOLETE"]
    assert sync_res.wrote_file is True

    written = (tmp_path / ".env.example").read_text(encoding="utf-8")
    assert "# Project defaults" in written
    assert "EXISTING=<keep-existing>" in written
    assert "API_KEY=<your-api-key>" in written
    assert "PORT=8000" in written
    assert "OBSOLETE=" not in written
    assert secret_val not in written


def test_run_sync_to_env_and_check_only(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "APP_NAME=My Demo App\nAPI_SECRET=<your-secret>\nPORT=8000\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("PORT=8080\n", encoding="utf-8")
    config = load_config(base_dir=tmp_path)

    res_check, rep_check = run_sync(config=config, base_dir=tmp_path, target="env", check_only=True)
    assert rep_check.passed is False
    assert rep_check.issues[0].code == "SYNC_OUT_OF_SYNC"
    assert res_check.wrote_file is False

    res_write, rep_write = run_sync(config=config, base_dir=tmp_path, target="env")
    assert rep_write.passed is True
    assert res_write.wrote_file is True
    env_text = (tmp_path / ".env").read_text(encoding="utf-8")
    assert "PORT=8080" in env_text
    assert 'APP_NAME="My Demo App"' in env_text
    assert "API_SECRET=" in env_text
    assert "<your-secret>" not in env_text


def test_run_scan_standalone_and_strict_dynamic(tmp_path: Path) -> None:
    (tmp_path / "worker.py").write_text(
        'import os\nA = os.getenv("WORKER_URL", "redis://localhost")\nB = os.getenv(dyn_name)\n',
        encoding="utf-8",
    )
    config = load_config(base_dir=tmp_path)

    res_normal = run_scan(paths=["worker.py"], config=config, base_dir=tmp_path)
    assert res_normal.passed is True
    assert res_normal.metadata["dynamic_references"] == 1

    res_strict = run_scan(
        paths=["worker.py"],
        config=config,
        base_dir=tmp_path,
        strict_dynamic=True,
    )
    assert res_strict.passed is False
    assert res_strict.issues[0].code == "DYNAMIC_ENV_ACCESS"


def test_run_check_basesettings_and_mixed_jsts_project(tmp_path: Path) -> None:
    (tmp_path / "backend.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings, SettingsConfigDict",
                "from pydantic import Field",
                "",
                "class Settings(BaseSettings):",
                '    model_config = SettingsConfigDict(env_prefix="APP_")',
                "    db_url: str",
                '    port: int = Field(default=8000, alias="PORT")',
                "    debug: bool = False",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "frontend.tsx").write_text(
        "\n".join(
            [
                "export const api = import.meta.env.VITE_API_URL;",
                "export const dev = import.meta.env.DEV;",
                'export const mode = process.env.NODE_ENV ?? "development";',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "\n".join(
            [
                "APP_DB_URL=postgresql://user:password@localhost:5432/app",
                "PORT=8000",
                "APP_DEBUG=false",
                "VITE_API_URL=https://localhost:8000",
                "NODE_ENV=development",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                "PORT=8080",
                "APP_DEBUG=true",
                "VITE_API_URL=https://api.example.internal",
                "NODE_ENV=production",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    config = load_config(base_dir=tmp_path)
    report = run_check(config=config, base_dir=tmp_path, allow_missing_in_env=True)
    # APP_DB_URL is required in BaseSettings (no default), so UNDECLARED_IN_ENV must still fire
    assert report.passed is False
    codes_and_keys = {(issue.code, issue.key) for issue in report.issues}
    assert ("UNDECLARED_IN_ENV", "APP_DB_URL") in codes_and_keys
    assert not any(issue.code == "UNREFERENCED_VAR" for issue in report.issues)

    # Once APP_DB_URL is supplied in .env, check passes cleanly with 0 issues
    (tmp_path / ".env").write_text(
        (tmp_path / ".env").read_text(encoding="utf-8")
        + "APP_DB_URL=postgresql://appuser:postgres@localhost:5432/appdb\n",
        encoding="utf-8",
    )
    clean_report = run_check(config=config, base_dir=tmp_path)
    assert clean_report.passed is True
    assert clean_report.issues == []


def test_run_init_infers_rules_and_never_leaks_env_secrets(tmp_path: Path) -> None:
    sentinel_secret = "SYNTHETIC_RUNTIME_ONLY_SECRET_999"
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(
        "\n".join(
            [
                "import os",
                "from pydantic_settings import BaseSettings",
                "",
                "class Settings(BaseSettings):",
                "    DATABASE_URL: str",
                "    API_PORT: int = 8080",
                "    FEATURE_ENABLED: bool = False",
                "",
                'SECRET_TOKEN = os.getenv("SECRET_TOKEN")',
                'REPORT_URL = os.getenv("REPORT_URL")',
                'BETA_FLAG = os.getenv("BETA_FLAG", "false")',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "web.ts").write_text(
        "export const dbg = process.env.DEBUG;\n"
        "export const hook = process.env.ALERT_WEBHOOK;\n",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text(
        "LEGACY_DSN=https://localhost:8000\nREDIRECT_URI=https://localhost:3000/cb\nAPP_NAME=demo\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        f"SECRET_TOKEN={sentinel_secret}\nDATABASE_URL=postgresql://u:{sentinel_secret}@db/x\n",
        encoding="utf-8",
    )

    dry_res, dry_rep = run_init(
        base_dir=tmp_path,
        scan_dirs=["src"],
        write_example=True,
        dry_run=True,
    )
    assert dry_rep.passed is True
    assert dry_res.wrote_toml is False
    assert dry_res.wrote_example is False
    assert not (tmp_path / "envspec.toml").exists()
    assert sentinel_secret not in dry_res.toml_preview
    assert sentinel_secret not in dry_res.example_preview

    res, rep = run_init(
        base_dir=tmp_path,
        scan_dirs=["src"],
        write_example=True,
        force=True,
    )
    assert rep.passed is True
    assert res.wrote_toml is True
    assert res.wrote_example is True

    toml_text = (tmp_path / "envspec.toml").read_text(encoding="utf-8")
    ex_text = (tmp_path / ".env.example").read_text(encoding="utf-8")
    assert sentinel_secret not in toml_text
    assert sentinel_secret not in ex_text

    loaded = load_config(base_dir=tmp_path)
    assert loaded.scan_paths == ["src"]
    assert loaded.rules["API_PORT"].type == "int"
    assert loaded.rules["DEBUG"].type == "bool"
    assert loaded.rules["FEATURE_ENABLED"].type == "bool"
    assert loaded.rules["BETA_FLAG"].type == "bool"
    assert loaded.rules["DATABASE_URL"].type == "url"
    assert loaded.rules["DATABASE_URL"].required is True
    assert loaded.rules["DATABASE_URL"].non_placeholder is True
    assert loaded.rules["REPORT_URL"].type == "url"
    assert loaded.rules["LEGACY_DSN"].type == "url"
    assert loaded.rules["REDIRECT_URI"].type == "url"
    assert loaded.rules["ALERT_WEBHOOK"].type == "url"
    assert loaded.rules["SECRET_TOKEN"].required is True
    assert loaded.rules["SECRET_TOKEN"].non_placeholder is True
    assert loaded.rules["APP_NAME"].required is False


def test_run_init_refuses_overwrite_without_force_atomically(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text('import os\nX = os.environ["PORT"]\n', encoding="utf-8")
    (tmp_path / ".env.example").write_text("KEEP_ME=1\n", encoding="utf-8")

    # Even if envspec.toml does not exist yet, existing .env.example blocks --write-example
    with pytest.raises(EnvSpecError, match="--force"):
        run_init(base_dir=tmp_path, write_example=True, force=False)
    assert not (tmp_path / "envspec.toml").exists()
    assert (tmp_path / ".env.example").read_text(encoding="utf-8") == "KEEP_ME=1\n"

    # Existing envspec.toml without force raises and leaves it untouched
    (tmp_path / "envspec.toml").write_text('env_file = ".env.custom"\n', encoding="utf-8")
    with pytest.raises(EnvSpecError, match="--force"):
        run_init(base_dir=tmp_path, force=False)
    assert (tmp_path / "envspec.toml").read_text(encoding="utf-8") == 'env_file = ".env.custom"\n'
