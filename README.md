# envspec

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#installation)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Zero-dependency CLI and Python library for auditing `.env` files, `.env.example` templates, and Python source code before deployment or CI.**

## The Problem

Environment configuration silently drifts across repositories:
- A developer adds `os.environ["STRIPE_KEY"]` in Python without updating `.env.example` or `.env`.
- Template placeholders (`changeme`, `<your-token>`) sneak into runtime `.env` files.
- Invalid types (`PORT=abc`, broken URLs, invalid enum modes) only surface after deployment.
- Real API keys or database credentials get accidentally pasted into `.env.example`.
- Unused legacy variables accumulate in `.env` long after code references are deleted.

`envspec` catches all of these statically using only the Python standard library (`ast`, `tomllib`, `json`, `urllib.parse`, `argparse`).

## Features

- **Robust `.env` parser**: Supports single/double quotes, escapes, multiline quoted values, `export ` prefixes, `#` inline comments, UTF-8 BOM handling, duplicate key detection, and malformed-line diagnostics.
- **Python AST scanner**: Finds `os.environ[...]`, `os.environ.get(...)`, `os.getenv(...)`, `os.environ.pop(...)`, `os.environ.setdefault(...)`, `"KEY" in os.environ`, import aliases, and dynamic lookups.
- **Schema & type validation**: Optional `envspec.toml`, `.envspec.json`, or `[tool.envspec]` in `pyproject.toml` supporting `required`, `int`, `float`, `bool`, `url`, `enum`, `min_length`, `pattern`, and `non_placeholder`.
- **Secret leak detection**: Flags likely real provider tokens, private keys, embedded URL passwords, and high-entropy credential values accidentally placed in `.env.example` or repository files (with `# envspec:ignore` opt-out).
- **Safe redaction by default**: Raw `.env` values and matched secret strings are never printed in text reports, JSON output, or GitHub Actions annotations.
- **Safe template syncing**: `envspec sync` adds missing keys to `.env.example` using safe synthetic placeholders without ever copying secret values.
- **CI-ready outputs**: Human-readable `text`, machine-readable `json`, and GitHub Actions `::error` / `::warning` annotations.

## Installation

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

### 1. Audit `.env`, `.env.example`, rules, and Python AST (`envspec check`)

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
[WARNING] .env:5 (LEGACY_FLAG) [UNREFERENCED_VAR]: Variable 'LEGACY_FLAG' in .env is not referenced in scanned Python code
  hint: Remove unused 'LEGACY_FLAG' or add to ignore_keys if used outside Python.

Summary: 5 error(s), 1 warning(s).
```

In CI environments without a `.env` file, audit `.env.example` and source code using `--no-env`:

```bash
envspec check --no-env --format github
```

### 2. Scan Python source code (`envspec scan`)

```text
$ envspec scan src
Discovered environment variable references:
  - PORT (os.environ[] [required]) at src/app.py:3
  - DEBUG (os.getenv [default]) at src/app.py:4
  - DATABASE_URL (os.environ[] [required]) at src/app.py:5
  - API_KEY (os.environ.get [no-default]) at src/app.py:6

[ERROR] src/app.py:6 (API_KEY) [UNDECLARED_IN_EXAMPLE]: Code reads 'API_KEY' (os.environ.get) which is not declared in .env.example

Summary: scanned 1 Python file(s), 4 unique key(s), 0 dynamic lookup(s), 1 error(s), 0 warning(s).
```

Useful scan flags:
- `--no-drift`: Inventory AST references without comparing against `.env` / `.env.example`.
- `--strict-dynamic`: Fail when dynamic keys (e.g. `os.getenv(name)`) are encountered.
- `--secrets`: Scan target paths for accidentally committed credential signatures.

### 3. Synchronize `.env.example` safely (`envspec sync`)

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

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Clean — all checks passed or sync succeeded |
| `1` | Audit issues found (drift, rule violations, secret leaks, or `--check` out of sync) |
| `2` | Usage error, missing input file, unreadable UTF-8 file, or invalid configuration schema |

## Pre-commit Integration

Add to `.pre-commit-config.yaml`:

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

Or reference the included `.pre-commit-hooks.yaml` hooks (`envspec-check` and `envspec-scan`).

## Running Tests

```bash
python -m pytest -v
```

## License

MIT License — Copyright (c) 2026 Leonardo Damaceno. See [LICENSE](LICENSE).
