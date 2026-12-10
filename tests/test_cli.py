"""End-to-end CLI tests for envspec."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
import pytest

from envspec import __version__
from envspec.cli import main


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["--version"])
    captured = capsys.readouterr()
    assert code == 0
    assert __version__ in captured.out


def test_cli_check_clean_and_ci_no_env(
    sample_project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(sample_project)
    assert main(["check"]) == 0
    out = capsys.readouterr().out
    assert "All checks passed" in out

    (sample_project / ".env").unlink()
    assert main(["check"]) == 2
    err = capsys.readouterr().err
    assert "File not found" in err

    assert main(["check", "--no-env", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "passed"
    assert payload["exit_code"] == 0


def test_cli_check_failure_and_redaction(
    sample_project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sentinel = "ULTRA_SECRET_SENTINEL_123456"
    (sample_project / ".env").write_text(
        f"PORT=bad\nDEBUG=true\nDATABASE_URL=invalid_url\nAPP_ENV=prod_bad\nEXTRA_KEY={sentinel}\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(sample_project)

    code = main(["check", "--format", "json"])
    out = capsys.readouterr().out
    assert code == 1
    assert sentinel not in out
    data = json.loads(out)
    codes = {item["code"] for item in data["issues"]}
    assert {"INVALID_INT", "INVALID_URL", "INVALID_ENUM", "EXTRA_IN_ENV", "UNREFERENCED_VAR"} <= codes


def test_cli_scan_and_sync_workflow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "app.py").write_text(
        'import os\nPORT = os.environ["PORT"]\nAPI_KEY = os.getenv("API_KEY")\n',
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("PORT=8080\nAPI_KEY=real_local_key_value\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    # First sync --check fails since .env.example does not exist yet
    assert main(["sync", "--check"]) == 1
    capsys.readouterr()

    # Dry-run does not create .env.example
    assert main(["sync", "--dry-run"]) == 0
    assert not (tmp_path / ".env.example").exists()
    capsys.readouterr()

    # Conflicting flags exit 2
    assert main(["sync", "--dry-run", "--check"]) == 2
    capsys.readouterr()

    # Write .env.example safely
    assert main(["sync", "--include-scan"]) == 0
    capsys.readouterr()
    assert (tmp_path / ".env.example").exists()
    ex_text = (tmp_path / ".env.example").read_text(encoding="utf-8")
    assert "real_local_key_value" not in ex_text
    assert "PORT=" in ex_text
    assert "API_KEY=" in ex_text

    # Now sync --check and scan both pass
    assert main(["sync", "--check"]) == 0
    capsys.readouterr()
    assert main(["scan", "app.py", "--format", "github"]) == 0
    gh_out = capsys.readouterr().out
    assert "::notice" in gh_out


def test_cli_usage_and_config_errors_return_exit_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["check", "--format", "xml"]) == 2
    capsys.readouterr()

    (tmp_path / "envspec.toml").write_text("[rules.PORT]\ntype = 'badtype'\n", encoding="utf-8")
    assert main(["check", "--format", "json"]) == 2
    err_json = json.loads(capsys.readouterr().out)
    assert err_json["exit_code"] == 2
    assert err_json["status"] == "error"


def test_cli_subprocess_entrypoint(sample_project: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "envspec.cli", "check"],
        cwd=sample_project,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "All checks passed" in proc.stdout


def test_cli_init_workflow_dry_run_force_and_secret_safety(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sentinel = "SYNTHETIC_ENV_SECRET_DO_NOT_LEAK"
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "settings.py").write_text(
        "\n".join(
            [
                "from pydantic_settings import BaseSettings",
                "",
                "class Settings(BaseSettings):",
                "    PORT: int = 8000",
                "    API_KEY: str",
                "    DEBUG: bool = False",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (src_dir / "client.ts").write_text(
        "export const api = import.meta.env.VITE_API_URL;\n"
        "export const dev = import.meta.env.DEV;\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        f"PORT=9000\nAPI_KEY={sentinel}\nDEBUG=true\nVITE_API_URL=https://api.example.test\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    # Dry-run writes nothing and previews both files in text mode
    assert main(["init", "--src", "src", "--write-example", "--dry-run"]) == 0
    dry_out = capsys.readouterr().out
    assert "Dry run: no files were modified." in dry_out
    assert "[rules.API_KEY]" in dry_out
    assert "--- .env.example ---" in dry_out
    assert sentinel not in dry_out
    assert not (tmp_path / "envspec.toml").exists()
    assert not (tmp_path / ".env.example").exists()

    # JSON dry-run output works cleanly
    assert main(["init", "--src", "src", "--dry-run", "--format", "json"]) == 0
    dry_json = json.loads(capsys.readouterr().out)
    assert dry_json["command"] == "init"
    assert dry_json["status"] == "passed"
    assert dry_json["metadata"]["rules_inferred"] == 4
    assert sentinel not in dry_json["metadata"]["toml_preview"]

    # Normal init writes envspec.toml and .env.example cleanly
    assert main(["init", "--src", "src", "--write-example"]) == 0
    init_out = capsys.readouterr().out
    assert "Wrote envspec.toml." in init_out
    assert "Wrote .env.example." in init_out
    assert (tmp_path / "envspec.toml").exists()
    assert (tmp_path / ".env.example").exists()
    assert sentinel not in (tmp_path / "envspec.toml").read_text(encoding="utf-8")
    assert sentinel not in (tmp_path / ".env.example").read_text(encoding="utf-8")

    # Running init again without --force returns exit 2 and leaves files unchanged
    (tmp_path / "envspec.toml").write_text("# sentinel-keep\n", encoding="utf-8")
    assert main(["init", "--src", "src"]) == 2
    err_out = capsys.readouterr().err
    assert "--force" in err_out
    assert (tmp_path / "envspec.toml").read_text(encoding="utf-8") == "# sentinel-keep\n"

    # Running init --write-example without --force fails exit 2 when .env.example exists
    assert main(["init", "--src", "src", "--output", "alt.toml", "--write-example"]) == 2
    err_out_ex = capsys.readouterr().err
    assert "--force" in err_out_ex
    assert not (tmp_path / "alt.toml").exists()

    # --force overwrites cleanly and generated config + example pass envspec check
    assert main(["init", "--src", "src", "--write-example", "--force"]) == 0
    capsys.readouterr()
    assert main(["check", "--no-env", "--scan-secrets"]) == 0
    check_out = capsys.readouterr().out
    assert "All checks passed" in check_out

    # Invalid empty --output exits 2
    assert main(["init", "--output", "   "]) == 2
    capsys.readouterr()


def test_cli_scan_basesettings_and_jsts_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "cfg.py").write_text(
        "from pydantic_settings import BaseSettings\nclass S(BaseSettings):\n    SECRET_KEY: str\n    PORT: int = 8000\n",
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        'const url = process.env.API_URL;\nconst tok = Deno.env.get("DENO_TOKEN");\n',
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    assert main(["scan", "--no-drift", "."]) == 0
    out = capsys.readouterr().out
    assert "SECRET_KEY (BaseSettings [required])" in out
    assert "PORT (BaseSettings [default])" in out
    assert "API_URL (process.env [no-default])" in out
    assert "DENO_TOKEN (Deno.env.get [no-default])" in out
    assert "scanned 2 source file(s), 4 unique key(s)" in out
