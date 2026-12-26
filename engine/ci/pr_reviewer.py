"""CI/CD PR Gatekeeper orchestrating diff parsing, verification, GitHub comments & exit 1."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

import httpx
from github import Auth, Github

from engine import IgnoreConfig, ParsedImport, ScanFinding, load_ignore_config
from engine.ci.git_diff import get_added_lines_map
from engine.parser import detect_ecosystem, extract_imports_for_file
from engine.verifier import RegistryVerifier

logger = logging.getLogger(__name__)


def _resolve_pr_number() -> int | None:
    raw_num = os.getenv("PR_NUMBER", "").strip()
    if raw_num.isdigit():
        return int(raw_num)

    event_path = os.getenv("GITHUB_EVENT_PATH", "").strip()
    if event_path and Path(event_path).is_file():
        try:
            payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
            pr_num = (payload.get("pull_request") or {}).get("number") or payload.get("number")
            if isinstance(pr_num, int):
                return pr_num
        except Exception as exc:
            logger.warning("Failed to parse GITHUB_EVENT_PATH: %s", exc)
    return None


def _resolve_scan_id(pr_number: int | None) -> str:
    if pr_number is not None:
        return f"audit-pr-{pr_number}"
    run_id = os.getenv("GITHUB_RUN_ID", "").strip()
    if run_id:
        return f"audit-run-{run_id}"
    return "audit-ci-local"


def format_pr_summary_markdown(scan_id: str, findings: list[ScanFinding]) -> str:
    """Format DepShield findings into a Markdown PR comment table."""
    critical_count = sum(1 for f in findings if f.status == "CRITICAL")
    warning_count = sum(1 for f in findings if f.status == "WARNING")
    safe_count = sum(1 for f in findings if f.status == "SAFE")

    verdict = (
        "BLOCKED — Malicious or unverified dependencies detected"
        if (critical_count > 0 or warning_count > 0)
        else "PASSED — All newly added dependencies verified"
    )

    lines = [
        f"## DepShield Security Gatekeeper (`{scan_id}`)",
        "",
        f"**Verdict:** {verdict}",
        (
            f"**Summary:** {critical_count} Critical (404/Blocked) · "
            f"{warning_count} Warning · {safe_count} Safe"
        ),
        "",
    ]

    if not findings:
        lines.append("No new third-party package imports were introduced in this PR diff.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Status | File | Package | Ecosystem | Action | Reason |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for finding in findings:
        badge = {
            "CRITICAL": "🔴 CRITICAL",
            "WARNING": "🟡 WARNING",
            "SAFE": "🟢 SAFE",
        }[finding.status]
        lines.append(
            f"| {badge} | `{finding.file}:{finding.line}` | `{finding.package}` | "
            f"`{finding.ecosystem}` | **{finding.action}** | {finding.reason} |"
        )
    return "\n".join(lines)


def post_github_review(scan_id: str, findings: list[ScanFinding]) -> None:
    """Post Markdown summary and inline PR review comments on offending lines via PyGithub."""
    token = os.getenv("GITHUB_TOKEN", "").strip()
    repo_name = os.getenv("GITHUB_REPOSITORY", "").strip()
    pr_number = _resolve_pr_number()

    if not (token and repo_name and pr_number is not None):
        logger.info("GitHub PR environment variables not set; skipping PR comment posting.")
        return

    summary_body = format_pr_summary_markdown(scan_id, findings)
    offending = [f for f in findings if f.status in {"CRITICAL", "WARNING"}]

    try:
        gh = Github(auth=Auth.Token(token))
        repo = gh.get_repo(repo_name)
        pr = repo.get_pull(pr_number)

        inline_comments: list[dict[str, Any]] = [
            {
                "path": item.file,
                "line": item.line,
                "body": (
                    f"**DepShield [{item.status}] — `{item.package}` ({item.ecosystem})**\n\n"
                    f"- **Action:** `{item.action}`\n"
                    f"- **Reason:** {item.reason}\n"
                    f"- **Scan ID:** `{item.scan_id}`"
                ),
            }
            for item in offending
        ]

        if inline_comments:
            latest_commit = pr.get_commits().reversed[0]
            try:
                pr.create_review(
                    commit=latest_commit,
                    body=summary_body,
                    event="REQUEST_CHANGES",
                    comments=inline_comments,
                )
                return
            except Exception as exc:
                logger.warning(
                    "Inline PR review failed (%s); falling back to PR issue comment.", exc
                )

        pr.create_issue_comment(summary_body)
    except Exception as exc:
        logger.warning("Failed to post GitHub PR review/comment: %s", exc)


async def publish_telemetry(
    scan_id: str,
    findings: list[ScanFinding],
    repo_name: str | None = None,
    pr_number: int | None = None,
    api_url: str | None = None,
) -> None:
    """POST scan telemetry to the FastAPI `/api/scans` (and `/api/audits`) endpoint."""
    base_url = (api_url or os.getenv("DEPSHIELD_API_URL", "http://localhost:8000")).rstrip("/")
    endpoint = f"{base_url}/api/scans"

    payload = {
        "scan_id": scan_id,
        "repository": repo_name or os.getenv("GITHUB_REPOSITORY", "local/repository"),
        "pr_number": pr_number,
        "findings": [f.model_dump() for f in findings],
    }

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(endpoint, json=payload)
            if resp.status_code >= 400:
                logger.warning("Telemetry POST %s returned HTTP %s", endpoint, resp.status_code)
    except Exception as exc:
        logger.warning("Could not reach DepShield API at %s (%s)", endpoint, exc)


async def review_pr_diff(
    repo_root: str | Path = ".",
    base_ref: str | None = None,
    ignore_config: IgnoreConfig | None = None,
    verifier: RegistryVerifier | None = None,
    scan_id: str | None = None,
    publish: bool = True,
    post_github: bool = True,
) -> list[ScanFinding]:
    """Scan added diff lines in a PR, verify imports, post review & telemetry."""
    root = Path(repo_root).resolve()
    config = ignore_config or load_ignore_config(root / ".slopsquattingignore.yml")
    added_map = get_added_lines_map(repo_root=root, base_ref=base_ref)

    pr_number = _resolve_pr_number()
    resolved_scan_id = scan_id or _resolve_scan_id(pr_number)

    diff_imports: list[ParsedImport] = []
    for rel_path, added_lines in added_map.items():
        if detect_ecosystem(rel_path) is None:
            continue
        full_path = root / rel_path
        if not full_path.is_file():
            continue
        source = full_path.read_text(encoding="utf-8", errors="replace")
        parsed = extract_imports_for_file(rel_path, source, ignore_config=config)
        for imp in parsed:
            if imp.line in added_lines:
                diff_imports.append(imp)

    if verifier is not None:
        findings = await verifier.verify_imports(diff_imports, scan_id=resolved_scan_id)
    else:
        async with RegistryVerifier() as active_verifier:
            findings = await active_verifier.verify_imports(
                diff_imports, scan_id=resolved_scan_id
            )

    if post_github:
        post_github_review(resolved_scan_id, findings)

    if publish:
        await publish_telemetry(
            scan_id=resolved_scan_id,
            findings=findings,
            pr_number=pr_number,
        )

    return findings


def main() -> int:
    """CLI entrypoint for GitHub Actions PR gatekeeper."""
    logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
    findings = asyncio.run(review_pr_diff())

    print(format_pr_summary_markdown(_resolve_scan_id(_resolve_pr_number()), findings))
    has_blocking = any(f.status in {"CRITICAL", "WARNING"} for f in findings)
    if has_blocking:
        logger.error("DepShield blocked PR due to CRITICAL or WARNING dependency findings.")
        return 1
    logger.info("DepShield PR gatekeeper passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
