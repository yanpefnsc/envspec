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
