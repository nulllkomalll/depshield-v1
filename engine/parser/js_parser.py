"""JavaScript & TypeScript Tree-sitter import/require extractor."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

import tree_sitter_javascript as tsjavascript
import tree_sitter_typescript as tstypescript
from tree_sitter import Language, Node, Parser

from engine import IgnoreConfig, ParsedImport

_JS_LANGUAGE = Language(tsjavascript.language())
_TS_LANGUAGE = Language(tstypescript.language_typescript())
_TSX_LANGUAGE = Language(tstypescript.language_tsx())

_PARSERS: dict[str, Parser] = {
    "js": Parser(_JS_LANGUAGE),
    "ts": Parser(_TS_LANGUAGE),
    "tsx": Parser(_TSX_LANGUAGE),
}

NODE_BUILTIN_MODULES: frozenset[str] = frozenset(
    {
        "assert",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "domain",
        "events",
        "fs",
        "http",
        "http2",
        "https",
        "inspector",
        "module",
        "net",
        "os",
        "path",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "repl",
        "sea",
        "sqlite",
        "stream",
        "string_decoder",
        "sys",
        "test",
        "timers",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
    }
)


def _select_parser(file_path: str) -> Parser:
    ext = Path(file_path).suffix.lower()
    if ext == ".tsx":
        return _PARSERS["tsx"]
    if ext in {".ts", ".mts", ".cts"}:
        return _PARSERS["ts"]
    return _PARSERS["js"]


def _node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_string_literal(node: Node, source_bytes: bytes) -> str | None:
    """Return unquoted string content if node is a static string literal."""
    if node.type == "string":
        raw = _node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] in {"'", '"'} and raw[-1] == raw[0]:
            return raw[1:-1].strip()
        return raw.strip("'\" ")
    if node.type == "template_string":
        # Only accept template strings without interpolation expressions
        if any(child.type == "template_substitution" for child in node.children):
            return None
        raw = _node_text(node, source_bytes)
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
            return raw[1:-1].strip()
    return None


def normalize_npm_package(specifier: str) -> str | None:
    """Normalize an npm import specifier to its root package name.

    Returns None for relative imports, URLs, `node:` built-ins, and subpath `#` imports.
    Handles scoped packages (`@org/pkg/subpath` -> `@org/pkg`) and unscoped subpaths
    (`lodash/debounce` -> `lodash`).
    """
    spec = specifier.strip()
    if not spec:
        return None
    if spec.startswith((".", "/", "#", "http://", "https://", "data:", "file:")):
        return None
    if spec.startswith("node:"):
        return None

    parts = spec.split("/")
    if spec.startswith("@"):
        if len(parts) < 2 or not parts[1]:
            return None
        root = f"{parts[0]}/{parts[1]}"
    else:
        root = parts[0]

    if root in NODE_BUILTIN_MODULES:
        return None
    return root


def _walk_tree(root: Node) -> Iterable[Node]:
    stack: list[Node] = [root]
    while stack:
        current = stack.pop()
        yield current
        for child in reversed(current.children):
            stack.append(child)


def _extract_call_specifier(node: Node, source_bytes: bytes) -> tuple[str, int] | None:
    """Extract module specifier from `require('...')` or dynamic `import('...')`."""
    func_node = node.child_by_field_name("function")
    args_node = node.child_by_field_name("arguments")
    if func_node is None or args_node is None:
        return None

    is_require = func_node.type == "identifier" and _node_text(func_node, source_bytes) == "require"
    is_dynamic_import = func_node.type == "import"
    if not (is_require or is_dynamic_import):
        return None

    for arg in args_node.named_children:
        spec = _extract_string_literal(arg, source_bytes)
        if spec is not None:
            return spec, node.start_point[0] + 1
        # Only inspect the first positional argument
        break
    return None


def parse_js_imports(
    source: str,
    file_path: str = "index.js",
    ignore_config: IgnoreConfig | None = None,
) -> list[ParsedImport]:
    """Parse JS/TS source with Tree-sitter and return external npm package imports.

    Handles ES `import` / `export ... from`, CommonJS `require()`, and dynamic `import()`.
    Filters out Node built-in modules, relative imports, and `.slopsquattingignore.yml` entries.
    """
    if not source.strip():
        return []

    config = ignore_config or IgnoreConfig()
    if config.is_ignored_path(file_path):
        return []

    parser = _select_parser(file_path)
    source_bytes = source.encode("utf-8", errors="replace")
    tree = parser.parse(source_bytes)

    results: list[ParsedImport] = []
    seen: set[tuple[str, int]] = set()

    for node in _walk_tree(tree.root_node):
        spec: str | None = None
        line: int = 0

        if node.type in {"import_statement", "export_statement"}:
            source_node = node.child_by_field_name("source")
            if source_node is not None:
                spec = _extract_string_literal(source_node, source_bytes)
                line = node.start_point[0] + 1
        elif node.type == "call_expression":
            extracted = _extract_call_specifier(node, source_bytes)
            if extracted is not None:
                spec, line = extracted
        else:
            continue

        if not spec:
            continue

        pkg = normalize_npm_package(spec)
        if pkg is None:
            continue
        if config.is_ignored_package(pkg, "npm"):
            continue

        key = (pkg, line)
        if key in seen:
            continue
        seen.add(key)
        results.append(
            ParsedImport(
                file=file_path,
                line=line,
                package=pkg,
                ecosystem="npm",
                raw_module=spec,
            )
        )

    return results
