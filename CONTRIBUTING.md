# Contributing to envspec

Thank you for your interest in contributing to **envspec**!

`envspec` intentionally maintains **zero third-party runtime dependencies**, relying strictly on the Python 3.11+ standard library.

## Local Setup

```bash
git clone https://github.com/yanpefnsc/envspec.git
cd envspec
python -m venv .venv
source .venv/bin/activate  # On Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Running Tests

```bash
pytest -v
```

Verify the example apps and CLI entrypoint:

```bash
python -m envspec --version
cd examples/fastapi-app && envspec check --no-env --scan-secrets
cd ../vite-react && envspec check --no-env --scan-secrets
```

## Pull Request Guidelines

- Keep runtime dependencies strictly standard-library only (`ast`, `tomllib`, `json`, `urllib.parse`, `argparse`, `pathlib`, etc.).
- Add unit or CLI tests for any bug fix or new feature in `tests/`.
- Never log, echo, or expose raw `.env` values or matched secret literals in reports or test fixtures (use clearly synthetic test sentinels).
- Keep pull requests focused and include reproduction/test verification notes in the description.
