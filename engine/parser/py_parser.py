"""Python AST / Tree-sitter import extractor with stdlib and ignore filtering."""

from __future__ import annotations

import sys
from typing import Iterable

import tree_sitter_python as tspython
from tree_sitter import Language, Node, Parser

from engine import IgnoreConfig, ParsedImport

_PY_LANGUAGE = Language(tspython.language())
_PY_PARSER = Parser(_PY_LANGUAGE)

# Fallback stdlib names combined with sys.stdlib_module_names (Python 3.10+)
_BUILTIN_MODULES: frozenset[str] = frozenset(
    getattr(sys, "stdlib_module_names", frozenset())
    | frozenset(sys.builtin_module_names)
    | {"__future__", "builtins", "typing_extensions" if False else "__main__"}
)


def _node_text(node: Node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _root_package(dotted: str) -> str:
    return dotted.strip().split(".", 1)[0].strip()


def _extract_from_import_statement(
    node: Node, source_bytes: bytes
) -> Iterable[tuple[str, int]]:
    """Extract (root_package, 1-based line) from `import ...` statements."""
    for child in node.children:
        if child.type == "dotted_name":
            pkg = _root_package(_node_text(child, source_bytes))
            if pkg:
                yield pkg, child.start_point[0] + 1
        elif child.type == "aliased_import":
            name_node = child.child_by_field_name("name")
            if name_node is None:
                for sub in child.children:
                    if sub.type == "dotted_name":
                        name_node = sub
                        break
            if name_node is not None:
                pkg = _root_package(_node_text(name_node, source_bytes))
                if pkg:
                    yield pkg, name_node.start_point[0] + 1


def _extract_from_import_from_statement(
    node: Node, source_bytes: bytes
) -> Iterable[tuple[str, int]]:
    """Extract (root_package, 1-based line) from `from ... import ...` statements."""
    module_node = node.child_by_field_name("module_name")
    if module_node is None:
        return

    # Skip relative imports such as `from . import foo` or `from ..bar import baz`
    if module_node.type == "relative_import":
        return

    raw_module = _node_text(module_node, source_bytes)
    if raw_module.startswith("."):
        return

    pkg = _root_package(raw_module)
    if pkg:
        yield pkg, node.start_point[0] + 1


def _walk_tree(root: Node) -> Iterable[Node]:
    """Iterative pre-order AST traversal to avoid recursion limits on large files."""
    stack: list[Node] = [root]
    while stack:
        current = stack.pop()
        yield current
        # Push children in reverse so left-to-right order is preserved
        for child in reversed(current.children):
            stack.append(child)


def parse_python_imports(
    source: str,
    file_path: str = "<string>",
    ignore_config: IgnoreConfig | None = None,
) -> list[ParsedImport]:
    """Parse Python source with Tree-sitter and return external package imports.

    Filters out Python standard library modules, relative imports, `__future__`,
    and entries matched by `.slopsquattingignore.yml`.
    """
    if not source.strip():
        return []

    config = ignore_config or IgnoreConfig()
    if config.is_ignored_path(file_path):
        return []

    source_bytes = source.encode("utf-8", errors="replace")
    tree = _PY_PARSER.parse(source_bytes)

    results: list[ParsedImport] = []
    seen: set[tuple[str, int]] = set()

    for node in _walk_tree(tree.root_node):
        if node.type == "import_statement":
            pairs = _extract_from_import_statement(node, source_bytes)
        elif node.type == "import_from_statement":
            pairs = _extract_from_import_from_statement(node, source_bytes)
        else:
            continue

        for pkg, line in pairs:
            if pkg in _BUILTIN_MODULES:
                continue
            if config.is_ignored_package(pkg, "pypi"):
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
                    ecosystem="pypi",
                    raw_module=pkg,
                )
            )

    return results
