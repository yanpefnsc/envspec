"""AST-based scanner for Python environment variable references."""

from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import Iterable

from envspec.models import (
    DEFAULT_EXCLUDE_DIRS,
    EnvFileNotFoundError,
    EnvRef,
    Issue,
    ScanResult,
    Severity,
)


def _extract_kwarg(node: ast.Call, name: str) -> ast.expr | None:
    for kw in node.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _is_non_none_default(expr: ast.expr | None) -> bool:
    if expr is None:
        return False
    if isinstance(expr, ast.Constant) and expr.value is None:
        return False
    return True


class _EnvAstVisitor(ast.NodeVisitor):
    """Collect environment variable accesses from a single Python AST."""

    def __init__(self, file_label: str) -> None:
        self.file_label = file_label
        self.os_aliases: set[str] = set()
        self.environ_aliases: set[str] = set()
        self.getenv_aliases: set[str] = set()
        self.references: list[EnvRef] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "os":
                self.os_aliases.add(alias.asname or "os")
            elif alias.name.startswith("os.") and alias.asname is None:
                self.os_aliases.add("os")
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "os" and node.level == 0:
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "environ":
                    self.environ_aliases.add(bound)
                elif alias.name == "getenv":
                    self.getenv_aliases.add(bound)
        self.generic_visit(node)

    def _is_environ_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name) and expr.id in self.environ_aliases:
            return True
        if (
            isinstance(expr, ast.Attribute)
            and expr.attr == "environ"
            and isinstance(expr.value, ast.Name)
            and expr.value.id in self.os_aliases
        ):
            return True
        return False

    def _is_getenv_expr(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name) and expr.id in self.getenv_aliases:
            return True
        if (
            isinstance(expr, ast.Attribute)
            and expr.attr == "getenv"
            and isinstance(expr.value, ast.Name)
            and expr.value.id in self.os_aliases
        ):
            return True
        return False

    def _record_expr(
        self,
        *,
        key_expr: ast.expr | None,
        node: ast.AST,
        access_kind: str,
        has_default: bool,
    ) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        if isinstance(key_expr, ast.Constant) and isinstance(key_expr.value, str):
            self.references.append(
                EnvRef(
                    key=key_expr.value,
                    file=self.file_label,
                    line=line,
                    col=col,
                    access_kind=access_kind,
                    has_default=has_default,
                    is_dynamic=False,
                )
            )
            return

        if key_expr is not None:
            self.references.append(
                EnvRef(
                    key=None,
                    file=self.file_label,
                    line=line,
                    col=col,
                    access_kind=access_kind,
                    has_default=has_default,
                    is_dynamic=True,
                    expression=ast.unparse(node),
                )
            )

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.ctx, ast.Load) and self._is_environ_expr(node.value):
            self._record_expr(
                key_expr=node.slice,
                node=node,
                access_kind="os.environ[]",
                has_default=False,
            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if self._is_getenv_expr(func):
            key_expr = node.args[0] if node.args else _extract_kwarg(node, "key")
            default_expr = node.args[1] if len(node.args) >= 2 else _extract_kwarg(node, "default")
            self._record_expr(
                key_expr=key_expr,
                node=node,
                access_kind="os.getenv",
                has_default=_is_non_none_default(default_expr),
            )
        elif (
            isinstance(func, ast.Attribute)
            and func.attr in {"get", "pop", "setdefault"}
            and self._is_environ_expr(func.value)
        ):
            key_expr = node.args[0] if node.args else _extract_kwarg(node, "key")
            default_expr = node.args[1] if len(node.args) >= 2 else _extract_kwarg(node, "default")
            has_default = (
                True
                if func.attr == "setdefault" and (len(node.args) >= 2 or default_expr is not None)
                else _is_non_none_default(default_expr)
            )
            self._record_expr(
                key_expr=key_expr,
                node=node,
                access_kind=f"os.environ.{func.attr}",
                has_default=has_default,
            )
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
            comparator = node.comparators[0]
            if self._is_environ_expr(comparator):
                self._record_expr(
                    key_expr=node.left,
                    node=node,
                    access_kind="os.environ.contains",
                    has_default=True,
                )
        self.generic_visit(node)


def scan_python_source(source: str, *, file_label: str = "<string>") -> ScanResult:
    """Scan Python source code string for environment variable references."""
    if source.startswith("\ufeff"):
        source = source[1:]
    result = ScanResult(files_scanned=1)
    try:
        tree = ast.parse(source, filename=file_label)
    except SyntaxError as exc:
        result.issues.append(
            Issue(
                code="PYTHON_SYNTAX_ERROR",
                severity=Severity.ERROR,
                message=f"Unable to parse Python syntax: {exc.msg}",
                file=file_label,
                line=exc.lineno or 1,
            )
        )
        return result

    visitor = _EnvAstVisitor(file_label=file_label)
    visitor.visit(tree)
    result.references.extend(visitor.references)
    return result


def scan_python_file(path: str | Path, *, base_dir: Path | None = None) -> ScanResult:
    """Read and AST-scan a single Python file."""
    file_path = Path(path)
    label = _format_label(file_path, base_dir)
    try:
        source = file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        return ScanResult(
            files_scanned=0,
            issues=[
                Issue(
                    code="FILE_READ_ERROR",
                    severity=Severity.ERROR,
                    message=f"Unable to decode Python file as UTF-8: {exc.reason}",
                    file=label,
                )
            ],
        )
    except OSError as exc:
        return ScanResult(
            files_scanned=0,
            issues=[
                Issue(
                    code="FILE_READ_ERROR",
                    severity=Severity.ERROR,
                    message=f"Unable to read Python file: {exc}",
                    file=label,
                )
            ],
        )
    return scan_python_source(source, file_label=label)


def _format_label(path: Path, base_dir: Path | None) -> str:
    if base_dir is not None:
        try:
            return path.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def iter_python_files(
    paths: Iterable[str | Path],
    *,
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
) -> list[Path]:
    """Collect sorted unique Python files from directories or file paths."""
    excluded = set(exclude_dirs)
    discovered: list[Path] = []
    seen: set[Path] = set()

    for raw in paths:
        target = Path(raw)
        if not target.exists():
            raise EnvFileNotFoundError(f"Scan path does not exist: {target}")
        if target.is_file():
            if target.suffix == ".py":
                resolved = target.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    discovered.append(target)
            continue

        for root, dirs, files in os.walk(target, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in excluded)
            for fname in sorted(files):
                if fname.endswith(".py"):
                    candidate = Path(root) / fname
                    resolved = candidate.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        discovered.append(candidate)

    return sorted(discovered, key=lambda p: p.as_posix())


def scan_paths(
    paths: Iterable[str | Path],
    *,
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
    base_dir: Path | None = None,
) -> ScanResult:
    """Scan Python files across multiple file/directory paths."""
    files = iter_python_files(paths, exclude_dirs=exclude_dirs)
    aggregated = ScanResult()

    for py_file in files:
        file_result = scan_python_file(py_file, base_dir=base_dir)
        aggregated.files_scanned += file_result.files_scanned
        aggregated.references.extend(file_result.references)
        aggregated.issues.extend(file_result.issues)

    aggregated.references.sort(key=lambda ref: (ref.file, ref.line, ref.col))
    return aggregated
