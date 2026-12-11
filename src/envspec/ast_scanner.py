"""AST-based scanner for Python and JS/TS environment variable references."""

from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import Iterable

from envspec.js_scanner import JS_EXTENSIONS, scan_js_file
from envspec.models import (
    DEFAULT_EXCLUDE_DIRS,
    EnvFileNotFoundError,
    EnvRef,
    Issue,
    ScanResult,
    Severity,
)

SOURCE_EXTENSIONS: frozenset[str] = frozenset({".py", *JS_EXTENSIONS})
_PYDANTIC_MODULES: frozenset[str] = frozenset({"pydantic", "pydantic_settings"})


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


def _is_annotated_name(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id == "Annotated"
    if isinstance(expr, ast.Attribute):
        return expr.attr == "Annotated"
    return False


def _is_classvar_annotation(expr: ast.expr) -> bool:
    if isinstance(expr, ast.Name):
        return expr.id == "ClassVar"
    if isinstance(expr, ast.Attribute):
        return expr.attr == "ClassVar"
    if isinstance(expr, ast.Subscript):
        if isinstance(expr.value, ast.Name) and expr.value.id == "ClassVar":
            return True
        if isinstance(expr.value, ast.Attribute) and expr.value.attr == "ClassVar":
            return True
        if _is_annotated_name(expr.value) and isinstance(expr.slice, ast.Tuple) and expr.slice.elts:
            return _is_classvar_annotation(expr.slice.elts[0])
    return False


def _extract_assign_targets(stmt: ast.Assign | ast.AnnAssign) -> list[str]:
    if isinstance(stmt, ast.AnnAssign):
        return [stmt.target.id] if isinstance(stmt.target, ast.Name) else []
    return [target.id for target in stmt.targets if isinstance(target, ast.Name)]


class _EnvAstVisitor(ast.NodeVisitor):
    """Collect environment variable accesses and BaseSettings fields from a Python AST."""

    def __init__(self, file_label: str) -> None:
        self.file_label = file_label
        self.os_aliases: set[str] = set()
        self.environ_aliases: set[str] = set()
        self.getenv_aliases: set[str] = set()

        self.pydantic_module_aliases: set[str] = set(_PYDANTIC_MODULES)
        self.base_settings_names: set[str] = {"BaseSettings"}
        self.settings_config_dict_names: set[str] = {"SettingsConfigDict", "ConfigDict"}
        self.field_names: set[str] = {"Field"}
        self.private_attr_names: set[str] = {"PrivateAttr"}
        self.alias_choices_names: set[str] = {"AliasChoices"}
        self.settings_config_by_class: dict[str, tuple[str, bool]] = {}

        self.references: list[EnvRef] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "os":
                self.os_aliases.add(alias.asname or "os")
            elif alias.name.startswith("os.") and alias.asname is None:
                self.os_aliases.add("os")
            elif alias.name in _PYDANTIC_MODULES:
                self.pydantic_module_aliases.add(alias.asname or alias.name)
            elif alias.name.startswith(("pydantic.", "pydantic_settings.")) and alias.asname is None:
                self.pydantic_module_aliases.add(alias.name.split(".", 1)[0])
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "os" and node.level == 0:
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "environ":
                    self.environ_aliases.add(bound)
                elif alias.name == "getenv":
                    self.getenv_aliases.add(bound)
        elif node.module in _PYDANTIC_MODULES and node.level == 0:
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "BaseSettings":
                    self.base_settings_names.add(bound)
                elif alias.name in {"SettingsConfigDict", "ConfigDict"}:
                    self.settings_config_dict_names.add(bound)
                elif alias.name == "Field":
                    self.field_names.add(bound)
                elif alias.name == "PrivateAttr":
                    self.private_attr_names.add(bound)
                elif alias.name == "AliasChoices":
                    self.alias_choices_names.add(bound)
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

    def _is_pydantic_symbol(
        self,
        expr: ast.expr,
        local_names: set[str],
        attr_names: frozenset[str],
    ) -> bool:
        if isinstance(expr, ast.Name) and expr.id in local_names:
            return True
        if (
            isinstance(expr, ast.Attribute)
            and expr.attr in attr_names
            and isinstance(expr.value, ast.Name)
            and expr.value.id in self.pydantic_module_aliases
        ):
            return True
        return False

    def _is_base_settings_base(self, base: ast.expr) -> bool:
        return self._is_pydantic_symbol(
            base,
            self.base_settings_names,
            frozenset({"BaseSettings"}),
        )

    def _is_settings_config_dict_call(self, expr: ast.expr) -> bool:
        if isinstance(expr, ast.Name) and expr.id == "dict":
            return True
        return self._is_pydantic_symbol(
            expr,
            self.settings_config_dict_names,
            frozenset({"SettingsConfigDict", "ConfigDict"}),
        )

    def _is_field_call(self, expr: ast.expr | None) -> bool:
        return isinstance(expr, ast.Call) and self._is_pydantic_symbol(
            expr.func,
            self.field_names,
            frozenset({"Field"}),
        )

    def _is_private_attr_call(self, expr: ast.expr | None) -> bool:
        return isinstance(expr, ast.Call) and self._is_pydantic_symbol(
            expr.func,
            self.private_attr_names,
            frozenset({"PrivateAttr"}),
        )

    def _extract_alias_names(self, expr: ast.expr | None) -> list[str] | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return [expr.value]
        if isinstance(expr, ast.Call) and self._is_pydantic_symbol(
            expr.func,
            self.alias_choices_names,
            frozenset({"AliasChoices"}),
        ):
            choices = [
                arg.value
                for arg in expr.args
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
            ]
            return choices or None
        return None

    def _extract_aliases_from_field_call(self, call: ast.Call) -> list[str] | None:
        validation_alias = _extract_kwarg(call, "validation_alias")
        extracted = self._extract_alias_names(validation_alias)
        if extracted:
            return extracted
        alias = _extract_kwarg(call, "alias")
        return self._extract_alias_names(alias)

    def _extract_annotated_field_calls(self, annotation: ast.expr) -> list[ast.Call]:
        """Collect Field(...) metadata calls from typing.Annotated[...] wrappers."""
        calls: list[ast.Call] = []
        current: ast.expr | None = annotation
        while (
            isinstance(current, ast.Subscript)
            and _is_annotated_name(current.value)
            and isinstance(current.slice, ast.Tuple)
            and current.slice.elts
        ):
            for meta in current.slice.elts[1:]:
                if self._is_field_call(meta):
                    assert isinstance(meta, ast.Call)
                    calls.append(meta)
            current = current.slice.elts[0]
        return calls

    def _extract_annotated_field_aliases(self, annotation: ast.expr) -> list[str] | None:
        for field_call in self._extract_annotated_field_calls(annotation):
            aliases = self._extract_aliases_from_field_call(field_call)
            if aliases:
                return aliases
        return None

    def _field_call_has_default(self, call: ast.Call) -> bool:
        default_kw = _extract_kwarg(call, "default")
        if default_kw is not None:
            return not (isinstance(default_kw, ast.Constant) and default_kw.value is Ellipsis)

        default_factory_kw = _extract_kwarg(call, "default_factory")
        if default_factory_kw is not None and not (
            isinstance(default_factory_kw, ast.Constant) and default_factory_kw.value is None
        ):
            return True

        if call.args:
            first_arg = call.args[0]
            return not (isinstance(first_arg, ast.Constant) and first_arg.value is Ellipsis)

        return False

    def _field_has_default(self, stmt: ast.AnnAssign) -> bool:
        value = stmt.value
        if value is not None:
            if not self._is_field_call(value):
                return True
            assert isinstance(value, ast.Call)
            return self._field_call_has_default(value)

        return any(
            self._field_call_has_default(field_call)
            for field_call in self._extract_annotated_field_calls(stmt.annotation)
        )

    def _extract_config_mapping(
        self,
        expr: ast.expr,
    ) -> tuple[str | None, bool | None]:
        env_prefix: str | None = None
        case_sensitive: bool | None = None

        if isinstance(expr, ast.Call) and self._is_settings_config_dict_call(expr.func):
            prefix_node = _extract_kwarg(expr, "env_prefix")
            if isinstance(prefix_node, ast.Constant) and isinstance(prefix_node.value, str):
                env_prefix = prefix_node.value
            case_node = _extract_kwarg(expr, "case_sensitive")
            if isinstance(case_node, ast.Constant) and isinstance(case_node.value, bool):
                case_sensitive = case_node.value
        elif isinstance(expr, ast.Dict):
            for key_node, val_node in zip(expr.keys, expr.values):
                if isinstance(key_node, ast.Constant) and key_node.value == "env_prefix":
                    if isinstance(val_node, ast.Constant) and isinstance(val_node.value, str):
                        env_prefix = val_node.value
                elif isinstance(key_node, ast.Constant) and key_node.value == "case_sensitive":
                    if isinstance(val_node, ast.Constant) and isinstance(val_node.value, bool):
                        case_sensitive = val_node.value

        return env_prefix, case_sensitive

    def _extract_settings_config(self, node: ast.ClassDef) -> tuple[str, bool]:
        env_prefix = ""
        case_sensitive = False

        for base in node.bases:
            if isinstance(base, ast.Name) and base.id in self.settings_config_by_class:
                env_prefix, case_sensitive = self.settings_config_by_class[base.id]
                break

        inner_prefix: str | None = None
        inner_case: bool | None = None
        direct_prefix: str | None = None
        direct_case: bool | None = None
        model_prefix: str | None = None
        model_case: bool | None = None

        for stmt in node.body:
            if isinstance(stmt, ast.ClassDef) and stmt.name == "Config":
                for cfg_stmt in stmt.body:
                    if isinstance(cfg_stmt, (ast.Assign, ast.AnnAssign)) and cfg_stmt.value is not None:
                        targets = _extract_assign_targets(cfg_stmt)
                        if "env_prefix" in targets and isinstance(cfg_stmt.value, ast.Constant) and isinstance(cfg_stmt.value.value, str):
                            inner_prefix = cfg_stmt.value.value
                        if "case_sensitive" in targets and isinstance(cfg_stmt.value, ast.Constant) and isinstance(cfg_stmt.value.value, bool):
                            inner_case = cfg_stmt.value.value
            elif isinstance(stmt, ast.Assign):
                targets = _extract_assign_targets(stmt)
                if "env_prefix" in targets and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                    direct_prefix = stmt.value.value
                if "case_sensitive" in targets and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, bool):
                    direct_case = stmt.value.value
                if "model_config" in targets:
                    mp, mc = self._extract_config_mapping(stmt.value)
                    if mp is not None:
                        model_prefix = mp
                    if mc is not None:
                        model_case = mc
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
                targets = _extract_assign_targets(stmt)
                if "model_config" in targets:
                    mp, mc = self._extract_config_mapping(stmt.value)
                    if mp is not None:
                        model_prefix = mp
                    if mc is not None:
                        model_case = mc
                elif _is_classvar_annotation(stmt.annotation):
                    if "env_prefix" in targets and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                        direct_prefix = stmt.value.value
                    if "case_sensitive" in targets and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, bool):
                        direct_case = stmt.value.value

        for candidate in (inner_prefix, direct_prefix, model_prefix):
            if candidate is not None:
                env_prefix = candidate
        for candidate in (inner_case, direct_case, model_case):
            if candidate is not None:
                case_sensitive = candidate

        return env_prefix, case_sensitive

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if any(self._is_base_settings_base(base) for base in node.bases):
            self.base_settings_names.add(node.name)
            env_prefix, case_sensitive = self._extract_settings_config(node)
            self.settings_config_by_class[node.name] = (env_prefix, case_sensitive)

            for stmt in node.body:
                if not isinstance(stmt, ast.AnnAssign):
                    continue
                if not isinstance(stmt.target, ast.Name):
                    continue
                field_name = stmt.target.id
                if field_name == "model_config" or field_name.startswith("_"):
                    continue
                if _is_classvar_annotation(stmt.annotation):
                    continue
                if self._is_private_attr_call(stmt.value):
                    continue

                aliases: list[str] | None = None
                if self._is_field_call(stmt.value):
                    assert isinstance(stmt.value, ast.Call)
                    aliases = self._extract_aliases_from_field_call(stmt.value)
                if aliases is None:
                    aliases = self._extract_annotated_field_aliases(stmt.annotation)

                has_default = self._field_has_default(stmt)
                is_required = not has_default

                if aliases is not None:
                    env_keys = aliases
                else:
                    raw_key = f"{env_prefix}{field_name}"
                    env_keys = [raw_key if case_sensitive else raw_key.upper()]

                for env_key in env_keys:
                    self.references.append(
                        EnvRef(
                            key=env_key,
                            file=self.file_label,
                            line=stmt.lineno,
                            col=stmt.col_offset,
                            access_kind="BaseSettings",
                            has_default=has_default,
                            is_dynamic=False,
                            required=is_required,
                        )
                    )

        self.generic_visit(node)

    def _record_expr(
        self,
        *,
        key_expr: ast.expr | None,
        node: ast.AST,
        access_kind: str,
        has_default: bool,
        required: bool = False,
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
                    required=required,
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
                    required=required,
                )
            )

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.ctx, ast.Load) and self._is_environ_expr(node.value):
            self._record_expr(
                key_expr=node.slice,
                node=node,
                access_kind="os.environ[]",
                has_default=False,
                required=True,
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


def _iter_matching_files(
    paths: Iterable[str | Path],
    *,
    extensions: frozenset[str],
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
) -> list[Path]:
    """Collect sorted unique source files matching extensions from directories or files."""
    excluded = set(exclude_dirs)
    discovered: list[Path] = []
    seen: set[Path] = set()

    for raw in paths:
        target = Path(raw)
        if not target.exists():
            raise EnvFileNotFoundError(f"Scan path does not exist: {target}")
        if target.is_file():
            if target.suffix.lower() in extensions:
                resolved = target.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    discovered.append(target)
            continue

        for root, dirs, files in os.walk(target, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in excluded)
            for fname in sorted(files):
                candidate = Path(root) / fname
                if candidate.suffix.lower() in extensions:
                    resolved = candidate.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        discovered.append(candidate)

    return sorted(discovered, key=lambda p: p.as_posix())


def iter_python_files(
    paths: Iterable[str | Path],
    *,
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
) -> list[Path]:
    """Collect sorted unique Python files from directories or file paths."""
    return _iter_matching_files(
        paths,
        extensions=frozenset({".py"}),
        exclude_dirs=exclude_dirs,
    )


def iter_source_files(
    paths: Iterable[str | Path],
    *,
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
) -> list[Path]:
    """Collect sorted unique Python and JS/TS source files from paths."""
    return _iter_matching_files(
        paths,
        extensions=SOURCE_EXTENSIONS,
        exclude_dirs=exclude_dirs,
    )


def scan_paths(
    paths: Iterable[str | Path],
    *,
    exclude_dirs: Iterable[str] = DEFAULT_EXCLUDE_DIRS,
    base_dir: Path | None = None,
) -> ScanResult:
    """Scan Python and JS/TS source files across multiple file/directory paths."""
    files = iter_source_files(paths, exclude_dirs=exclude_dirs)
    aggregated = ScanResult()

    for src_file in files:
        if src_file.suffix.lower() == ".py":
            file_result = scan_python_file(src_file, base_dir=base_dir)
        else:
            file_result = scan_js_file(src_file, base_dir=base_dir)
        aggregated.files_scanned += file_result.files_scanned
        aggregated.references.extend(file_result.references)
        aggregated.issues.extend(file_result.issues)

    aggregated.references.sort(key=lambda ref: (ref.file, ref.line, ref.col))
    return aggregated
