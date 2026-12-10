"""Tests for envspec.js_scanner and JS/TS integration in scan_paths."""

from __future__ import annotations

from pathlib import Path

from envspec.ast_scanner import scan_paths
from envspec.js_scanner import scan_js_file, scan_js_source, strip_js_comments


def test_strip_js_comments_preserves_urls_regex_and_line_numbers() -> None:
    source = (
        '/* multi-line\n'
        '   comment process.env.BLOCK_IGNORED */\n'
        'const url = "https://example.com//keep-url/*and-stars*/"; // process.env.LINE_IGNORED\n'
        "const single = 'http://localhost:3000//keep';\n"
        "const re = /^https:\\/\\//; // after regex\n"
        "const tpl = `https://api.example.com/${process.env.API_VERSION}/users`;\n"
        "const key = process.env.AFTER_COMMENT;\n"
    )
    stripped = strip_js_comments(source)
    assert len(stripped.splitlines()) == len(source.splitlines())
    assert '"https://example.com//keep-url/*and-stars*/"' in stripped
    assert "'http://localhost:3000//keep'" in stripped
    assert "/^https:\\/\\//" in stripped
    assert "BLOCK_IGNORED" not in stripped
    assert "LINE_IGNORED" not in stripped
    assert "after regex" not in stripped

    result = scan_js_source(source, file_label="app.ts")
    keys_and_lines = [(ref.key, ref.line) for ref in result.references]
    assert keys_and_lines == [
        ("API_VERSION", 6),
        ("AFTER_COMMENT", 7),
    ]


def test_scan_js_all_patterns_and_intrinsics() -> None:
    source = """
// Ignored: process.env.COMMENTED_KEY
/* Ignored: import.meta.env.BLOCK_KEY */
const msg = "Do not match process.env.IN_STRING";
const nodeEnv = process.env.NODE_ENV;
const port = process.env.PORT ?? "3000";
const apiKey = process.env["API_KEY"];
const dbUrl = process.env['DATABASE_URL'] || "sqlite://local";
const backtickKey = process.env[`BACKTICK_KEY`];
const optKey = process.env?.OPTIONAL_KEY;
const viteUrl = import.meta.env.VITE_API_URL;
const viteToken = import.meta.env["VITE_TOKEN"];
const denoSecret = Deno.env.get("DENO_SECRET");
const denoHost = Deno.env.get('DENO_HOST') ?? "localhost";

// Vite runtime intrinsics on import.meta.env must be ignored
const mode = import.meta.env.MODE;
const base = import.meta.env.BASE_URL;
const isProd = import.meta.env.PROD;
const isDev = import.meta.env.DEV;
const isSsr = import.meta.env.SSR;
const bracketMode = import.meta.env["MODE"];

// Writes, method calls, and non-global objects must not be treated as reads
process.env.WRITTEN_KEY = "test";
process.env["WRITTEN_BRACKET"] = "test";
const hasKey = process.env.hasOwnProperty("PORT");
const otherObj = customObj.process.env.IGNORED_CUSTOM;
"""
    result = scan_js_source(source, file_label="client.tsx")
    by_key = {ref.key: ref for ref in result.references if ref.key is not None}

    assert set(by_key.keys()) == {
        "NODE_ENV",
        "PORT",
        "API_KEY",
        "DATABASE_URL",
        "BACKTICK_KEY",
        "OPTIONAL_KEY",
        "VITE_API_URL",
        "VITE_TOKEN",
        "DENO_SECRET",
        "DENO_HOST",
    }
    assert by_key["NODE_ENV"].access_kind == "process.env"
    assert by_key["PORT"].access_kind == "process.env"
    assert by_key["PORT"].has_default is True
    assert by_key["API_KEY"].access_kind == "process.env[]"
    assert by_key["API_KEY"].has_default is False
    assert by_key["DATABASE_URL"].has_default is True
    assert by_key["VITE_API_URL"].access_kind == "import.meta.env"
    assert by_key["VITE_TOKEN"].access_kind == "import.meta.env[]"
    assert by_key["DENO_SECRET"].access_kind == "Deno.env.get"
    assert by_key["DENO_HOST"].has_default is True


def test_scan_js_dynamic_lookups_and_destructuring() -> None:
    source = """
const { HOST, PORT = "3000", ...rest } = process.env;
const { VITE_APP_NAME, DEV } = import.meta.env;
const dyn1 = process.env[keyName];
const dyn2 = process.env[`APP_${suffix}`];
const dyn3 = import.meta.env[metaKey];
const dyn4 = Deno.env.get(denoKey);
"""
    result = scan_js_source(source, file_label="dyn.ts")
    literal_by_key = {ref.key: ref for ref in result.references if ref.key is not None}

    assert set(literal_by_key.keys()) == {"HOST", "PORT", "VITE_APP_NAME"}
    assert literal_by_key["HOST"].has_default is False
    assert literal_by_key["PORT"].has_default is True
    assert literal_by_key["VITE_APP_NAME"].access_kind == "import.meta.env"

    assert len(result.dynamic_references) == 4
    assert result.dynamic_references[0].access_kind == "process.env[]"
    assert result.dynamic_references[0].expression == "process.env[keyName]"
    assert result.dynamic_references[1].expression == "process.env[`APP_${suffix}`]"
    assert result.dynamic_references[2].access_kind == "import.meta.env[]"
    assert result.dynamic_references[3].access_kind == "Deno.env.get"


def test_scan_js_bom_crlf_and_jsx_apostrophe() -> None:
    source = (
        "\ufeffexport function Banner() {\r\n"
        "  return <div>Don't forget {process.env.NEXT_PUBLIC_SITE_URL}</div>;\r\n"
        "}\r\n"
    )
    result = scan_js_source(source, file_label="Banner.jsx")
    assert result.literal_keys == {"NEXT_PUBLIC_SITE_URL"}
    assert result.references[0].line == 2


def test_scan_paths_handles_all_js_extensions_and_skips_excluded_dirs(tmp_path: Path) -> None:
    for ext, key in [
        (".js", "KEY_JS"),
        (".jsx", "KEY_JSX"),
        (".ts", "KEY_TS"),
        (".tsx", "KEY_TSX"),
        (".mjs", "KEY_MJS"),
        (".cjs", "KEY_CJS"),
    ]:
        (tmp_path / f"mod{ext}").write_text(f"export const v = process.env.{key};\n", encoding="utf-8")

    for excluded_dir in ("node_modules", ".next", "dist", "build", "coverage", ".git", ".venv"):
        d = tmp_path / excluded_dir
        d.mkdir()
        (d / "ignored.ts").write_text(
            f"export const x = process.env.IGNORED_{excluded_dir.strip('.').upper()};\n",
            encoding="utf-8",
        )

    bad_js = tmp_path / "bad.ts"
    bad_js.write_bytes(b"\xff\xfe\x00")

    result = scan_paths([tmp_path], base_dir=tmp_path)
    assert result.literal_keys == {
        "KEY_JS",
        "KEY_JSX",
        "KEY_TS",
        "KEY_TSX",
        "KEY_MJS",
        "KEY_CJS",
    }
    assert result.files_scanned == 6
    assert any(issue.code == "FILE_READ_ERROR" and issue.file == "bad.ts" for issue in result.issues)


def test_scan_js_file_missing(tmp_path: Path) -> None:
    res = scan_js_file(tmp_path / "missing.ts", base_dir=tmp_path)
    assert res.files_scanned == 0
    assert res.issues[0].code == "FILE_READ_ERROR"
