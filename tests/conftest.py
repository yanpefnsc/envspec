"""Shared pytest fixtures for envspec tests."""

from __future__ import annotations

from pathlib import Path
import pytest


@pytest.fixture
def sample_project(tmp_path: Path) -> Path:
    """Create a clean temporary project with .env, .env.example, envspec.toml, and src/app.py."""
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "app.py").write_text(
        "\n".join(
            [
                "import os",
                "",
                'PORT = int(os.environ["PORT"])',
                'DEBUG = os.getenv("DEBUG", "false")',
                'DATABASE_URL = os.environ.get("DATABASE_URL")',
                'APP_ENV = os.environ["APP_ENV"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (tmp_path / ".env.example").write_text(
        "\n".join(
            [
                "PORT=8000",
                "DEBUG=false",
                "DATABASE_URL=postgresql://user:password@localhost:5432/app",
                "APP_ENV=development",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (tmp_path / ".env").write_text(
        "\n".join(
            [
                "PORT=8080",
                "DEBUG=true",
                "DATABASE_URL=postgresql://appuser:postgres@localhost:5432/appdb",
                "APP_ENV=development",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    (tmp_path / "envspec.toml").write_text(
        "\n".join(
            [
                'scan_paths = ["src"]',
                "",
                "[rules.PORT]",
                'type = "int"',
                "required = true",
                "",
                "[rules.DEBUG]",
                'type = "bool"',
                "",
                "[rules.DATABASE_URL]",
                'type = "url"',
                "required = true",
                'url_schemes = ["postgres", "postgresql", "sqlite"]',
                "",
                "[rules.APP_ENV]",
                'type = "enum"',
                'enum = ["development", "staging", "production"]',
                "required = true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return tmp_path
