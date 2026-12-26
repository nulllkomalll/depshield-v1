"""Git diff -U0 parser mapping changed files to newly added line numbers."""

from __future__ import annotations

import logging
import os
import re
import subprocess
from pathlib import Path

logger = logging.getLogger(__name__)

_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def parse_git_diff(diff_text: str) -> dict[str, set[int]]:
    """Parse `git diff -U0` output into `{file_path: {added_line_numbers}}`."""
    added_lines: dict[str, set[int]] = {}
    current_file: str | None = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                continue
            if target.startswith('"') and target.endswith('"'):
                target = target[1:-1]
            if target.startswith("b/"):
                target = target[2:]
            current_file = target.replace("\\", "/")
            added_lines.setdefault(current_file, set())
            continue

        if current_file is None:
            continue

        match = _HUNK_HEADER_RE.match(raw_line)
        if not match:
            continue

        new_start = int(match.group(1))
        new_count = int(match.group(2)) if match.group(2) is not None else 1
        if new_count <= 0:
            continue

        added_lines[current_file].update(range(new_start, new_start + new_count))

    # Drop files that had only deletions
    return {path: lines for path, lines in added_lines.items() if lines}


def _run_git_diff(diff_range: str, repo_root: Path) -> str | None:
    cmd = ["git", "diff", diff_range, "-U0", "--no-color"]
    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode == 0:
        return proc.stdout
    logger.debug("git diff %s failed (%s): %s", diff_range, proc.returncode, proc.stderr.strip())
    return None


def get_added_lines_map(
    repo_root: str | Path = ".",
    base_ref: str | None = None,
) -> dict[str, set[int]]:
    """Run `git diff origin/main...HEAD -U0` (with `HEAD~1...HEAD` fallback).

    Returns a mapping of relative POSIX file paths to sets of added 1-based line numbers.
    """
    root = Path(repo_root).resolve()

    candidates: list[str] = []
    if base_ref:
        candidates.append(f"{base_ref}...HEAD")
    gh_base = os.getenv("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.append(f"origin/{gh_base}...HEAD")
    candidates.extend(["origin/main...HEAD", "origin/master...HEAD", "HEAD~1...HEAD"])

    seen: set[str] = set()
    for diff_range in candidates:
        if diff_range in seen:
            continue
        seen.add(diff_range)
        output = _run_git_diff(diff_range, root)
        if output is not None:
            logger.info("Parsed git diff using range %s", diff_range)
            return parse_git_diff(output)

    logger.warning("Unable to compute git diff from any base ref; returning empty diff map.")
    return {}
