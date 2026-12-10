"""Command-line interface for envspec."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from envspec import __version__
from envspec.models import AuditReport, EnvFileNotFoundError, EnvSpecError, ExitCode
from envspec.reporter import SUPPORTED_FORMATS, format_error_output, format_report
from envspec.validator import InitResult, SyncResult, load_config, run_check, run_init, run_scan, run_sync


def _add_common_config_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        dest="config_path",
        default=None,
        help="Path to envspec.toml, .envspec.json, or pyproject.toml",
    )
    parser.add_argument(
        "--env",
        dest="env_path",
        default=None,
        help="Path to runtime .env file (default: .env or config env_file)",
    )
    parser.add_argument(
        "--example",
        dest="example_path",
        default=None,
        help="Path to .env.example template (default: .env.example or config example_file)",
    )
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=SUPPORTED_FORMATS,
        default="text",
        help="Output format (default: text)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="envspec",
        description=(
            "Audit .env files, .env.example templates, and Python/JS/TS source code "
            "for configuration drift, invalid types, placeholders, and secret leaks."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # check subcommand
    check_parser = subparsers.add_parser(
        "check",
        help="Run full audit across .env, .env.example, rules, secrets, and source code.",
    )
    _add_common_config_args(check_parser)
    check_parser.add_argument(
        "--src",
        action="append",
        dest="src_paths",
        default=None,
        help="Source file or directory to scan (repeatable)",
    )
    check_parser.add_argument(
        "--no-env",
        action="store_true",
        help="Skip .env file validation (useful in CI environments)",
    )
    check_parser.add_argument(
        "--no-example",
        action="store_true",
        help="Skip .env.example diff and secret checks",
    )
    check_parser.add_argument(
        "--no-scan",
        action="store_true",
        help="Skip source code scanning",
    )
    check_parser.add_argument(
        "--allow-extra",
        action="store_true",
        default=None,
        help="Allow keys in .env that are not in .env.example",
    )
    check_parser.add_argument(
        "--allow-missing",
        action="store_true",
        default=None,
        help="Allow non-required keys in .env.example to be absent from .env",
    )
    check_parser.add_argument(
        "--allow-unreferenced",
        action="store_true",
        default=None,
        help="Do not warn on declared variables unreferenced in Python source",
    )
    check_parser.add_argument(
        "--no-placeholder-check",
        action="store_true",
        help="Disable template/placeholder detection for .env values",
    )
    check_parser.add_argument(
        "--no-secret-check",
        action="store_true",
        help="Disable secret leak checks on .env.example",
    )
    check_parser.add_argument(
        "--scan-secrets",
        action="store_true",
        help="Also scan source/config files under scan paths for leaked credentials",
    )
    check_parser.add_argument(
        "--sarif-out",
        dest="sarif_out",
        default=None,
        help="Write SARIF 2.1.0 output to a file path",
    )

    # scan subcommand
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan Python and JS/TS source files for environment variable usage.",
    )
    scan_parser.add_argument(
        "paths",
        nargs="*",
        default=None,
        help="Source files or directories to scan (default: config scan_paths or '.')",
    )
    _add_common_config_args(scan_parser)
    scan_parser.add_argument(
        "--no-drift",
        action="store_true",
        help="List AST references without checking against .env or .env.example",
    )
    scan_parser.add_argument(
        "--strict-dynamic",
        action="store_true",
        help="Fail when dynamic environment variable keys are encountered",
    )
    scan_parser.add_argument(
        "--secrets",
        action="store_true",
        help="Scan target paths for accidentally committed credential signatures",
    )
    scan_parser.add_argument(
        "--sarif-out",
        dest="sarif_out",
        default=None,
        help="Write SARIF 2.1.0 output to a file path",
    )

    # sync subcommand
    sync_parser = subparsers.add_parser(
        "sync",
        help="Synchronize keys between .env (or AST scan) and .env.example safely.",
    )
    _add_common_config_args(sync_parser)
    sync_parser.add_argument(
        "--src",
        action="append",
        dest="src_paths",
        default=None,
        help="Source file or directory to scan when --include-scan is used (repeatable)",
    )
    sync_parser.add_argument(
        "--include-scan",
        action="store_true",
        help="Include environment keys discovered in scanned source code",
    )
    sync_parser.add_argument(
        "--target",
        choices=("example", "env"),
        default="example",
        help="Target file to update: 'example' (safe placeholders) or 'env' (default: example)",
    )
    sync_parser.add_argument(
        "--remove-extra",
        action="store_true",
        help="Remove keys from the target file that are absent in the source",
    )
    sync_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview planned changes without writing to disk",
    )
    sync_parser.add_argument(
        "--check",
        dest="check_only",
        action="store_true",
        help="Exit with code 1 if target file is out of sync (no writes)",
    )

    # init subcommand
    init_parser = subparsers.add_parser(
        "init",
        help="Generate starter envspec.toml (and optional .env.example) from code and .env.example.",
    )
    init_parser.add_argument(
        "--src",
        action="append",
        dest="src_paths",
        default=None,
        help="Source file or directory to scan (repeatable; default: '.')",
    )
    init_parser.add_argument(
        "--output",
        default="envspec.toml",
        help="Output config path (default: envspec.toml)",
    )
    init_parser.add_argument(
        "--example",
        dest="example_path",
        default=None,
        help="Path to existing or output .env.example template (default: .env.example)",
    )
    init_parser.add_argument(
        "--write-example",
        action="store_true",
        help="Also write a safe starter .env.example template using synthetic placeholders",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing envspec.toml or .env.example",
    )
    init_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview generated files without writing to disk",
    )
    init_parser.add_argument(
        "--format",
        dest="fmt",
        choices=SUPPORTED_FORMATS,
        default="text",
        help="Output format (default: text)",
    )

    return parser


def _write_sarif_out(
    sarif_content: str,
    sarif_out: str,
    *,
    base_dir: Path,
) -> None:
    if not sarif_out.strip():
        raise EnvSpecError("Option --sarif-out must be a non-empty file path")
    target = Path(sarif_out)
    if not target.is_absolute():
        target = base_dir / target
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(sarif_content + "\n", encoding="utf-8")
    except OSError as exc:
        raise EnvSpecError(f"Unable to write SARIF output to '{target}': {exc}") from exc


def _emit_report(
    report: AuditReport,
    *,
    fmt: str,
    sarif_out: str | None,
    base_dir: Path,
) -> int:
    sarif_payload: str | None = None
    if sarif_out is not None:
        sarif_payload = format_report(report, fmt="sarif")
        _write_sarif_out(sarif_payload, sarif_out, base_dir=base_dir)
    stdout_text = (
        sarif_payload
        if (fmt == "sarif" and sarif_payload is not None)
        else format_report(report, fmt=fmt)
    )
    print(stdout_text)
    return report.exit_code()


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning process exit code (0, 1, or 2)."""
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        if exc.code is None:
            return int(ExitCode.OK)
        return int(exc.code) if isinstance(exc.code, int) else int(ExitCode.CONFIG_OR_USAGE_ERROR)

    fmt: str = getattr(args, "fmt", "text")
    base_dir = Path.cwd()

    try:
        if args.command == "init":
            if not str(args.output).strip():
                raise EnvSpecError("Option --output must be a non-empty file path")
            init_result: InitResult
            init_result, report = run_init(
                base_dir=base_dir,
                scan_dirs=args.src_paths,
                output_path=args.output,
                example_path=args.example_path,
                write_example=args.write_example,
                force=args.force,
                dry_run=args.dry_run,
            )
            print(format_report(report, fmt=fmt, init_result=init_result))
            return report.exit_code()

        config = load_config(args.config_path, base_dir=base_dir)

        if args.command == "check":
            report = run_check(
                config=config,
                base_dir=base_dir,
                env_path=args.env_path,
                example_path=args.example_path,
                scan_dirs=args.src_paths,
                use_env=not args.no_env,
                use_example=not args.no_example,
                run_ast_scan=not args.no_scan,
                allow_extra=True if args.allow_extra else None,
                allow_missing_in_env=True if args.allow_missing else None,
                allow_unreferenced=True if args.allow_unreferenced else None,
                check_placeholders=False if args.no_placeholder_check else None,
                check_secrets=False if args.no_secret_check else None,
                scan_repo_secrets=args.scan_secrets,
            )
            return _emit_report(report, fmt=fmt, sarif_out=args.sarif_out, base_dir=base_dir)

        if args.command == "scan":
            scan_targets = args.paths if args.paths else list(config.scan_paths)
            report = run_scan(
                paths=scan_targets,
                config=config,
                base_dir=base_dir,
                env_path=args.env_path,
                example_path=args.example_path,
                check_drift=not args.no_drift,
                strict_dynamic=args.strict_dynamic,
                scan_secrets=args.secrets,
            )
            return _emit_report(report, fmt=fmt, sarif_out=args.sarif_out, base_dir=base_dir)

        if args.command == "sync":
            if args.dry_run and args.check_only:
                raise EnvSpecError("Options --dry-run and --check cannot be combined")
            sync_result: SyncResult
            sync_result, report = run_sync(
                config=config,
                base_dir=base_dir,
                env_path=args.env_path,
                example_path=args.example_path,
                target=args.target,
                include_scan=args.include_scan,
                scan_dirs=args.src_paths,
                remove_extra=args.remove_extra,
                dry_run=args.dry_run,
                check_only=args.check_only,
            )
            print(format_report(report, fmt=fmt, sync_result=sync_result))
            return report.exit_code()

        raise EnvSpecError(f"Unknown command: {args.command}")

    except (EnvFileNotFoundError, EnvSpecError) as exc:
        err_out = format_error_output(str(exc), fmt=fmt, exit_code=int(ExitCode.CONFIG_OR_USAGE_ERROR))
        target_stream = sys.stdout if fmt == "json" else sys.stderr
        print(err_out, file=target_stream)
        return int(ExitCode.CONFIG_OR_USAGE_ERROR)


if __name__ == "__main__":
    raise SystemExit(main())
