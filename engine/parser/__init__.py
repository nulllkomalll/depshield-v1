"""Parser package exposing unified AST import extraction across Python and JS/TS."""

from __future__ import annotations

from pathlib import Path

from engine import Ecosystem, IgnoreConfig, ParsedImport
from engine.parser.js_parser import NODE_BUILTIN_MODULES, normalize_npm_package, parse_js_imports
from engine.parser.py_parser import parse_python_imports

PYTHON_EXTENSIONS: frozenset[str] = frozenset({".py", ".pyw"})
JS_TS_EXTENSIONS: frozenset[str] = frozenset(
    {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
)


def detect_ecosystem(file_path: str) -> Ecosystem | None:
    """Infer package ecosystem from a source file's extension."""
    ext = Path(file_path).suffix.lower()
    if ext in PYTHON_EXTENSIONS:
        return "pypi"
    if ext in JS_TS_EXTENSIONS:
        return "npm"
    return None


def extract_imports_for_file(
    file_path: str,
    source: str,
    ignore_config: IgnoreConfig | None = None,
    ecosystem: Ecosystem | None = None,
) -> list[ParsedImport]:
    """Dispatch AST import parsing based on file extension or explicit ecosystem."""
    target_ecosystem = ecosystem or detect_ecosystem(file_path)
    if target_ecosystem == "pypi":
        return parse_python_imports(source, file_path=file_path, ignore_config=ignore_config)
    if target_ecosystem == "npm":
        return parse_js_imports(source, file_path=file_path, ignore_config=ignore_config)
    return []


__all__ = [
    "JS_TS_EXTENSIONS",
    "NODE_BUILTIN_MODULES",
    "PYTHON_EXTENSIONS",
    "detect_ecosystem",
    "extract_imports_for_file",
    "normalize_npm_package",
    "parse_js_imports",
    "parse_python_imports",
]
