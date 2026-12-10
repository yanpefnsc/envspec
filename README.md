# envspec

[![CI](https://github.com/yanpefnsc/envspec/actions/workflows/ci.yml/badge.svg)](https://github.com/yanpefnsc/envspec/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#installation)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency CLI and Python library for auditing `.env` files, `.env.example` templates, and Python / JS / TS source code before deployment or CI.**

<p align="center">
  <img src="assets/envspec-terminal-preview.png" alt="envspec terminal preview" width="840" />
</p>

## The Problem

Environment configuration silently drifts across repositories:
- A developer adds `os.environ["STRIPE_KEY"]`, a Pydantic `BaseSettings` field, or `process.env.STRIPE_KEY` without updating `.env.example` or `.env`.
- Template placeholders (`changeme`, `<your-token>`) sneak into runtime `.env` files.
- Invalid types (`PORT=abc`, broken URLs, invalid enum modes) only surface after deployment.
- Real API keys or database credentials get accidentally pasted into `.env.example`.
- Unused legacy variables accumulate in `.env` long after code references are deleted.

`envspec` catches all of these statically using only the Python standard library (`ast`, `tomllib`, `json`, `urllib.parse`, `argparse`).

## Features

- **Robust `.env` parser**: Supports single/double quotes, escapes, multiline quoted values, `export ` prefixes, `#` inline comments, UTF-8 BOM handling, duplicate key detection, and malformed-line diagnostics.
- **Python AST & Pydantic `BaseSettings` scanner**: Finds `os.environ[...]`, `os.environ.get(...)`, `os.getenv(...)`, `os.environ.pop(...)`, `os.environ.setdefault(...)`, `"KEY" in os.environ`, import aliases, dynamic lookups, and `BaseSettings` classes (`BaseSettings`, `pydantic_settings.BaseSettings`, `pydantic.BaseSettings`) with `env_prefix` (`SettingsConfigDict`, `Config`, or `env_prefix = ...`), `Field(alias=...)` / `validation_alias`, and required-field detection (excluding `ClassVar`, `model_config`, `_...` private attrs, and `@property`/methods).
- **JavaScript / TypeScript scanner**: Scans `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs` files (skipping `node_modules`, `.next`, `dist`, `build`, `coverage`, `.git`, `.venv`) for `process.env.KEY`, `process.env["KEY"]`, `process.env['KEY']`, `import.meta.env.KEY`, `Deno.env.get("KEY")`, destructuring, and dynamic `process.env[expr]`, stripping `//` and `/*...*/` comments safely without breaking URLs in string literals. Ignores `import.meta.env` runtime intrinsics (`MODE`, `BASE_URL`, `PROD`, `DEV`, `SSR`); `process.env.NODE_ENV` is reported normally (add `"NODE_ENV"` to `ignore_keys` if intentionally omitted from `.env.example`).
- **Starter config generation (`envspec init`)**: Discovers environment keys from code and existing `.env.example` (never copying raw `.env` values), infers starter rules (`int` for `*PORT*`, `bool` for `DEBUG`/`*_ENABLED`/`*_FLAG`, `url` for `*_URL`/`*_DSN`/`*_URI`/`*_WEBHOOK`, `required` + `non_placeholder` for sensitive keys or required lookups), and generates `envspec.toml` and optional `.env.example`.
- **Schema & type validation**: Optional `envspec.toml`, `.envspec.json`, or `[tool.envspec]` in `pyproject.toml` supporting `required`, `int`, `float`, `bool`, `url`, `enum`, `min_length`, `pattern`, and `non_placeholder`.
- **Secret leak detection**: Flags likely real provider tokens, private keys, embedded URL passwords, and high-entropy credential values accidentally placed in `.env.example` or repository files (with `# envspec:ignore` opt-out).
- **Safe redaction by default**: Raw `.env` values and matched secret strings are never printed in text reports, JSON output, GitHub Actions annotations, or SARIF 2.1.0 output.
- **Safe template syncing**: `envspec sync` adds missing keys to `.env.example` using safe synthetic placeholders without ever copying secret values.
- **CI-ready outputs**: Human-readable `text`, machine-readable `json`, GitHub Actions `::error` / `::warning` annotations, and SARIF `2.1.0` (`--format sarif`, `--sarif-out <path>`).

## Installation

Install directly from GitHub (`v0.3.1`):

```bash
pip install "git+https://github.com/yanpefnsc/envspec.git@v0.3.1"
# or isolated with pipx / uv:
pipx install "git+https://github.com/yanpefnsc/envspec.git@v0.3.1"
uv tool install "git+https://github.com/yanpefnsc/envspec.git@v0.3.1"
```

You can invoke `envspec` either directly or as a Python module (`python -m envspec`).

For local development and tests:

```bash
pip install -e ".[dev]"
```

Requires **Python 3.11+** with zero third-party runtime dependencies (`pytest` is only required for running tests).

## Quickstart

1. Create an optional `envspec.toml` contract:

```toml
scan_paths = ["src"]

[rules.PORT]
type = "int"
required = true

[rules.DEBUG]
type = "bool"

[rules.DATABASE_URL]
type = "url"
required = true
url_schemes = ["postgres", "postgresql", "sqlite"]

[rules.APP_ENV]
type = "enum"
enum = ["development", "staging", "production"]
required = true
```

2. Run `envspec check`:

```bash
envspec check
```

## Verified CLI Examples

### 1. Audit `.env`, `.env.example`, rules, and source code (`envspec check`)

```text
$ envspec check
[ERROR] .env:4 (API_KEY) [EXTRA_IN_ENV]: Key 'API_KEY' is present in .env but missing from .env.example
  hint: Document 'API_KEY' in .env.example or run 'envspec sync'.
[ERROR] .env:5 (LEGACY_FLAG) [EXTRA_IN_ENV]: Key 'LEGACY_FLAG' is present in .env but missing from .env.example
  hint: Document 'LEGACY_FLAG' in .env.example or run 'envspec sync'.
[ERROR] .env:1 (PORT) [INVALID_INT]: Value for key 'PORT' must be an integer
[ERROR] .env:4 (API_KEY) [PLACEHOLDER_IN_ENV]: Key 'API_KEY' appears to contain a template/placeholder value
  hint: Replace the placeholder with a real runtime value.
[ERROR] src/app.py:6 (API_KEY) [UNDECLARED_IN_EXAMPLE]: Code reads 'API_KEY' (os.environ.get) which is not declared in .env.example
  hint: Add 'API_KEY' to .env.example.
[WARNING] .env:5 (LEGACY_FLAG) [UNREFERENCED_VAR]: Variable 'LEGACY_FLAG' in .env is not referenced in scanned source code
  hint: Remove unused 'LEGACY_FLAG' or add to ignore_keys if used outside source code.

Summary: 5 error(s), 1 warning(s).
```

In CI environments without a `.env` file, audit `.env.example` and source code using `--no-env`:

```bash
envspec check --no-env --format github
```

### 2. Scan Python (`BaseSettings`) and JS/TS source code (`envspec scan`)

```text
$ envspec scan --no-drift src
Discovered environment variable references:
  - VITE_API_URL (import.meta.env [no-default]) at src/client.ts:1
  - NODE_ENV (process.env [default]) at src/client.ts:3
  - APP_PORT (BaseSettings [default]) at src/settings.py:5
  - APP_DATABASE_URL (BaseSettings [required]) at src/settings.py:6
  - APP_DEBUG (BaseSettings [default]) at src/settings.py:7

Summary: scanned 2 source file(s), 5 unique key(s), 0 dynamic lookup(s), 0 error(s), 0 warning(s).
```

Useful scan flags:
- `--no-drift`: Inventory references without comparing against `.env` / `.env.example`.
- `--strict-dynamic`: Fail when dynamic keys (e.g. `os.getenv(name)` or `process.env[name]`) are encountered.
- `--secrets`: Scan target paths for accidentally committed credential signatures.

### 3. Initialize starter config (`envspec init`)

```text
$ envspec init --src src --write-example --dry-run
Init target: envspec.toml
  Discovered (5): APP_DATABASE_URL, APP_DEBUG, APP_PORT, NODE_ENV, VITE_API_URL
  Inferred rules: 5
  Dry run: no files were modified.

--- envspec.toml ---
# Generated by envspec init
env_file = ".env"
example_file = ".env.example"
scan_paths = ["src"]

[rules.APP_DATABASE_URL]
type = "url"
required = true
non_placeholder = true

[rules.APP_DEBUG]
type = "bool"
required = false

[rules.APP_PORT]
type = "int"
required = false

[rules.NODE_ENV]
required = false

[rules.VITE_API_URL]
type = "url"
required = false

--- .env.example ---
# Generated by envspec init
APP_DATABASE_URL=https://localhost:8000
APP_DEBUG=false
APP_PORT=8000
NODE_ENV=<node_env>
VITE_API_URL=https://localhost:8000
```

Useful init flags:
- `--output PATH`: Write TOML config to a custom path (default: `envspec.toml`).
- `--write-example`: Also generate a safe starter `.env.example` using synthetic placeholders.
- `--dry-run`: Preview generated files without writing to disk.
- `--force`: Allow overwriting existing `envspec.toml` or `.env.example` (exits with code `2` otherwise).

### 4. Synchronize `.env.example` safely (`envspec sync`)

```text
$ envspec sync --include-scan
Sync target: .env.example (mode: to-example)
  Added (2): API_KEY, LEGACY_FLAG
  Updated .env.example.
```

Useful sync flags:
- `--dry-run`: Preview changes without writing files.
- `--check`: Exit with code `1` if the target file is out of sync (useful in CI/pre-commit).
- `--target env`: Populate missing keys from `.env.example` into `.env` while keeping sensitive keys blank.

## GitHub Action & SARIF Code Scanning

Use the composite GitHub Action (`action.yml`) in CI:

```yaml
- uses: actions/checkout@v4

- name: Audit env config and secrets
  uses: yanpefnsc/envspec@v0.3.1
  with:
    command: check
    no-env: "true"
    scan-secrets: "true"
    format: github
```

To emit **SARIF 2.1.0** and upload findings to GitHub Code Scanning (requires `security-events: write` permission):

```yaml
- name: Run envspec with SARIF output
  id: envspec
  uses: yanpefnsc/envspec@v0.3.1
  with:
    command: check
    no-env: "true"
    scan-secrets: "true"
    format: github
    sarif-file: envspec.sarif
    fail-on-error: "false"

- name: Upload SARIF to GitHub Code Scanning
  if: always() && steps.envspec.outputs.sarif-file != ''
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ${{ steps.envspec.outputs.sarif-file }}

- name: Enforce audit status
  if: steps.envspec.outputs.exit-code != '0'
  run: exit "${{ steps.envspec.outputs.exit-code }}"
```

Or generate SARIF locally via CLI (`check` or `scan`):

```bash
envspec check --no-env --scan-secrets --format sarif --sarif-out envspec.sarif
envspec scan --no-drift --secrets --format sarif src
```

## Runnable Examples (`examples/`)

Two self-contained examples demonstrate `envspec` against Python (`BaseSettings` + `os.getenv`) and Vite/React (`import.meta.env.VITE_*`):

```bash
cd examples/fastapi-app && envspec check --no-env --scan-secrets
# OK: All checks passed (env keys: 0, example keys: 5, source files scanned: 1).

cd examples/vite-react && envspec check --no-env --scan-secrets
# OK: All checks passed (env keys: 0, example keys: 3, source files scanned: 1).
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean — all checks passed or `init` / `sync` succeeded |
| `1` | Audit issues found (drift, rule violations, secret leaks, or `--check` out of sync) |
| `2` | Usage error, missing input file, existing `init` target without `--force`, unreadable UTF-8 file, or invalid configuration schema |

## Pre-commit Integration

Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/yanpefnsc/envspec
    rev: v0.3.1
    hooks:
      - id: envspec-check
```

Or use a local hook (`envspec-check` / `envspec-scan` from `.pre-commit-hooks.yaml`):

```yaml
repos:
  - repo: local
    hooks:
      - id: envspec-check
        name: envspec check
        entry: envspec check --no-env --scan-secrets
        language: system
        pass_filenames: false
```

## PyPI Trusted Publishing

Releases are automated in [.github/workflows/publish.yml](.github/workflows/publish.yml): on `release: [published]` (and `workflow_dispatch`), it builds the sdist and wheel via `python -m build`, validates distributions with `twine check dist/*`, and publishes via `pypa/gh-action-pypi-publish@release/v1` using OIDC (`permissions: id-token: write`) targeting the `pypi` GitHub environment once repository variable `ENABLE_PYPI_PUBLISH` is set to `'true'` (or when manually dispatched via `workflow_dispatch`).

## Running Tests

```bash
python -m pytest -v
```

## License

MIT License — Copyright (c) 2026 Leonardo Damaceno. See [LICENSE](LICENSE).
