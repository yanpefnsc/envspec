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

    mod_proc = subprocess.run(
        [sys.executable, "-m", "envspec", "--version"],
        cwd=sample_project,
        capture_output=True,
        text=True,
        check=False,
    )
    assert mod_proc.returncode == 0
    assert f"envspec {__version__}" in mod_proc.stdout

    mod_check = subprocess.run(
        [sys.executable, "-m", "envspec", "check"],
        cwd=sample_project,
        capture_output=True,
        text=True,
        check=False,
    )
    assert mod_check.returncode == 0
    assert "All checks passed" in mod_check.stdout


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


def test_cli_sarif_stdout_and_sarif_out_across_check_and_scan(
    sample_project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(sample_project)

    # Clean check --format sarif emits valid empty SARIF 2.1.0 on stdout
    assert main(["check", "--format", "sarif"]) == 0
    clean_sarif = json.loads(capsys.readouterr().out)
    assert clean_sarif["version"] == "2.1.0"
    assert clean_sarif["runs"][0]["tool"]["driver"]["name"] == "envspec"
    assert clean_sarif["runs"][0]["results"] == []

    # Failing check with --format sarif and --sarif-out writes file and redacts secret values
    sentinel = "SYNTHETIC_SARIF_SECRET_11223344"
    (sample_project / ".env").write_text(
        f"PORT=bad_port\nDEBUG=true\nDATABASE_URL=invalid_url\nAPP_ENV=development\nEXTRA_SECRET={sentinel}\n",
        encoding="utf-8",
    )
    sarif_file = sample_project / "reports" / "check.sarif"
    code = main(["check", "--format", "sarif", "--sarif-out", str(sarif_file)])
    out = capsys.readouterr().out
    assert code == 1
    assert sarif_file.exists()
    assert sentinel not in out
    assert "bad_port" not in out

    file_text = sarif_file.read_text(encoding="utf-8")
    assert sentinel not in file_text
    assert "bad_port" not in file_text

    parsed_file = json.loads(file_text)
    parsed_stdout = json.loads(out)
    assert parsed_file == parsed_stdout
    rule_ids = [r["id"] for r in parsed_file["runs"][0]["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    assert {"INVALID_INT", "INVALID_URL", "EXTRA_IN_ENV"} <= set(rule_ids)
    for res in parsed_file["runs"][0]["results"]:
        phys = res["locations"][0]["physicalLocation"]
        assert phys["artifactLocation"]["uri"]
        assert phys["region"]["startLine"] >= 1

    # Combining --format github with --sarif-out emits GH annotations on stdout and writes SARIF file
    gh_sarif = sample_project / "reports" / "gh.sarif"
    assert main(["check", "--format", "github", "--sarif-out", str(gh_sarif)]) == 1
    gh_out = capsys.readouterr().out
    assert "::error file=.env" in gh_out
    assert gh_sarif.exists()
    assert json.loads(gh_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # scan --format sarif --secrets --sarif-out catches leaked signature without exposing secret
    synthetic_stripe = "sk_" + "live_" + "9876543210SynthKeyValue"
    (sample_project / "src" / "leak.py").write_text(
        f'STRIPE_KEY = "{synthetic_stripe}"\n',
        encoding="utf-8",
    )
    scan_sarif_path = sample_project / "reports" / "scan.sarif"
    assert main(["scan", "src", "--no-drift", "--secrets", "--format", "sarif", "--sarif-out", str(scan_sarif_path)]) == 1
    scan_out = capsys.readouterr().out
    assert synthetic_stripe not in scan_out
    scan_sarif_text = scan_sarif_path.read_text(encoding="utf-8")
    assert synthetic_stripe not in scan_sarif_text
    scan_sarif = json.loads(scan_sarif_text)
    assert scan_sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"] == "POTENTIAL_SECRET"
    assert scan_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/leak.py"


def test_cli_sarif_out_error_cases(
    sample_project: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(sample_project)

    assert main(["check", "--sarif-out", "   "]) == 2
    err = capsys.readouterr().err
    assert "--sarif-out" in err

    existing_dir = sample_project / "src"
    assert main(["scan", "src", "--no-drift", "--sarif-out", str(existing_dir)]) == 2
    err_dir = capsys.readouterr().err
    assert "Unable to write SARIF output" in err_dir

    (sample_project / ".env").unlink()
    assert main(["check", "--format", "sarif"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "File not found" in captured.err


def test_action_yml_and_publish_workflow_structure() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    action_path = repo_root / "action.yml"
    publish_path = repo_root / ".github" / "workflows" / "publish.yml"

    assert action_path.exists()
    assert publish_path.exists()

    action_text = action_path.read_text(encoding="utf-8")
    assert "\t" not in action_text

    required_inputs = {
        "command": "check",
        "src": ".",
        "env": ".env",
        "example": ".env.example",
        "config": "",
        "format": "github",
        "no-env": "true",
        "scan-secrets": "true",
        "sarif-file": "",
        "fail-on-error": "true",
    }
    for key, default_val in required_inputs.items():
        assert f"\n  {key}:\n" in action_text
        assert f'default: "{default_val}"' in action_text

    assert "\noutputs:\n" in action_text
    assert "\n  exit-code:\n" in action_text
    assert "\n  sarif-file:\n" in action_text
    assert 'using: "composite"' in action_text
    assert "actions/setup-python@v5" in action_text
    assert 'python-version: "3.11"' in action_text
    assert 'pip install "${{ github.action_path }}"' in action_text
    assert "--sarif-out" in action_text
    assert "$GITHUB_OUTPUT" in action_text

    publish_text = publish_path.read_text(encoding="utf-8")
    assert "\t" not in publish_text
    assert "release:" in publish_text
    assert "types: [published]" in publish_text
    assert "workflow_dispatch:" in publish_text
    assert "id-token: write" in publish_text
    assert "python -m build" in publish_text
    assert "twine check dist/*" in publish_text
    assert "pypa/gh-action-pypi-publish@release/v1" in publish_text


def test_examples_verify_cleanly(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    fastapi_dir = repo_root / "examples" / "fastapi-app"
    vite_dir = repo_root / "examples" / "vite-react"

    assert (fastapi_dir / "app.py").exists()
    assert (fastapi_dir / ".env.example").exists()
    assert (fastapi_dir / "envspec.toml").exists()
    assert (vite_dir / "src" / "config.ts").exists()
    assert (vite_dir / ".env.example").exists()
    assert (vite_dir / "envspec.toml").exists()

    monkeypatch.chdir(fastapi_dir)
    assert main(["check", "--no-env", "--scan-secrets"]) == 0
    assert "All checks passed" in capsys.readouterr().out
    assert main(["scan", "--no-drift", "--format", "json"]) == 0
    fastapi_scan = json.loads(capsys.readouterr().out)
    assert set(fastapi_scan["metadata"]["literal_keys"]) == {
        "APP_DATABASE_URL",
        "APP_DEBUG",
        "APP_PORT",
        "APP_SECRET_KEY",
        "LOG_LEVEL",
    }

    monkeypatch.chdir(vite_dir)
    assert main(["check", "--no-env", "--scan-secrets"]) == 0
    assert "All checks passed" in capsys.readouterr().out
    assert main(["scan", "--no-drift", "--format", "json"]) == 0
    vite_scan = json.loads(capsys.readouterr().out)
    assert set(vite_scan["metadata"]["literal_keys"]) == {
        "VITE_API_URL",
        "VITE_APP_NAME",
        "VITE_ENABLE_ANALYTICS",
    }
