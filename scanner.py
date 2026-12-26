"""Standalone local CLI scanner for DepShield (`python scanner.py --file <path>`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import uuid
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from engine import ParsedImport, ScanFinding, load_ignore_config
from engine.parser import detect_ecosystem, extract_imports_for_file
from engine.verifier import RegistryVerifier

console = Console()

_STATUS_COLORS = {
    "CRITICAL": "bold red",
    "WARNING": "bold yellow",
    "SAFE": "bold green",
}


def _collect_target_files(files: list[str], directory: str | None) -> list[Path]:
    targets: list[Path] = []
    for raw in files:
        p = Path(raw)
        if p.is_file():
            targets.append(p)
        else:
            console.print(f"[red]File not found:[/red] {raw}", style="bold")

    if directory:
        root = Path(directory)
        if root.is_dir():
            for path in sorted(root.rglob("*")):
                if path.is_file() and detect_ecosystem(str(path)) is not None:
                    targets.append(path)
        else:
            console.print(f"[red]Directory not found:[/red] {directory}", style="bold")

    # Deduplicate preserving order
    seen: set[Path] = set()
    unique: list[Path] = []
    for item in targets:
        resolved = item.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(item)
    return unique


async def scan_paths(
    paths: list[Path],
    ignore_config_path: str | None = None,
    scan_id: str | None = None,
) -> list[ScanFinding]:
    """Parse and verify all supported imports across the given file paths."""
    config = load_ignore_config(ignore_config_path)
    resolved_scan_id = scan_id or f"cli-{uuid.uuid4().hex[:8]}"

    all_imports: list[ParsedImport] = []
    for path in paths:
        if detect_ecosystem(str(path)) is None:
            continue
        source = path.read_text(encoding="utf-8", errors="replace")
        display_path = path.as_posix()
        all_imports.extend(
            extract_imports_for_file(display_path, source, ignore_config=config)
        )

    if not all_imports:
        return []

    async with RegistryVerifier() as verifier:
        return await verifier.verify_imports(all_imports, scan_id=resolved_scan_id)


def _render_rich_output(findings: list[ScanFinding]) -> None:
    if not findings:
        console.print(
            Panel(
                "[green]No external third-party imports found in target file(s).[/green]",
                title="DepShield Local Scanner",
                border_style="green",
            )
        )
        return

    console.print()
    for finding in findings:
        color = _STATUS_COLORS[finding.status]
        console.print(
            f"[cyan]{finding.file}:{finding.line}[/cyan] -> "
            f"[bold white]{finding.package}[/bold white] "
            f"[{color}][{finding.status}][/{color}] "
            f"[dim]({finding.ecosystem})[/dim] — {finding.reason}"
        )

    table = Table(title="\nDepShield Verification Summary", show_lines=False)
    table.add_column("Location", style="cyan")
    table.add_column("Package", style="bold")
    table.add_column("Ecosystem")
    table.add_column("Status")
    table.add_column("Action")
    table.add_column("Reason")

    for finding in findings:
        color = _STATUS_COLORS[finding.status]
        table.add_row(
            f"{finding.file}:{finding.line}",
            finding.package,
            finding.ecosystem,
            f"[{color}]{finding.status}[/{color}]",
            f"[{color}]{finding.action}[/{color}]",
            finding.reason,
        )

    console.print(table)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="DepShield — Deterministic AST Slopsquatting & Dependency Hallucination Scanner",
    )
    parser.add_argument(
        "--file",
        "-f",
        action="append",
        default=[],
        help="Path to a Python or JS/TS file to scan (can be specified multiple times).",
    )
    parser.add_argument(
        "--dir",
        "-d",
        default=None,
        help="Directory to recursively scan for Python and JS/TS files.",
    )
    parser.add_argument(
        "--ignore-config",
        default=None,
        help="Optional path to .slopsquattingignore.yml.",
    )
    parser.add_argument(
        "--scan-id",
        default=None,
        help="Optional custom scan_id for findings output.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output findings as JSON conforming to the shared DepShield contract.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not args.file and not args.dir:
        parser.print_help()
        return 2

    targets = _collect_target_files(args.file, args.dir)
    if not targets:
        console.print("[red]No supported files found to scan.[/red]")
        return 2

    findings = asyncio.run(
        scan_paths(
            targets,
            ignore_config_path=args.ignore_config,
            scan_id=args.scan_id,
        )
    )

    if args.json_output:
        print(json.dumps([f.model_dump() for f in findings], indent=2))
    else:
        _render_rich_output(findings)

    has_blocking = any(f.status in {"CRITICAL", "WARNING"} for f in findings)
    return 1 if has_blocking else 0


if __name__ == "__main__":
    sys.exit(main())
