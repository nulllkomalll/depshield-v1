"""Unit tests for RegistryVerifier, Two-Tier Risk Engine, Cache, and git_diff."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from engine import ParsedImport, ScanFinding
from engine.ci.git_diff import parse_git_diff
from engine.verifier.cache import RegistryCache
from engine.verifier.registry_api import RegistryVerifier


def _build_mock_transport(call_counts: dict[str, int], now: datetime) -> httpx.MockTransport:
    old_ts = (now - timedelta(days=900)).isoformat()
    recent_ts = (now - timedelta(hours=12)).isoformat()

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        call_counts[url] = call_counts.get(url, 0) + 1

        if "pypi.org/pypi/requests/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {
                        "author": "Kenneth Reitz",
                        "summary": "Python HTTP for Humans.",
                        "home_page": "https://requests.readthedocs.io",
                    },
                    "releases": {
                        "2.31.0": [{"upload_time_iso_8601": old_ts}],
                        "2.32.0": [{"upload_time_iso_8601": old_ts}],
                    },
                },
            )

        if "pypi.org/pypi/aws_s3_fast_uploader/json" in url:
            return httpx.Response(404, json={"message": "Not Found"})

        if "pypi.org/pypi/fresh_slopsquat_pkg/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {
                        "author": "anon",
                        "summary": "Fast helper",
                        "home_page": "https://example.com",
                    },
                    "releases": {
                        "0.0.1": [{"upload_time_iso_8601": recent_ts}],
                    },
                },
            )

        if "pypi.org/pypi/unverified_single_release/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {"author": "", "summary": "", "home_page": ""},
                    "releases": {
                        "0.1.0": [{"upload_time_iso_8601": old_ts}],
                    },
                },
            )

        if "registry.npmjs.org/express" in url:
            return httpx.Response(
                200,
                json={
                    "description": "Fast, unopinionated, minimalist web framework",
                    "homepage": "https://expressjs.com/",
                    "maintainers": [{"name": "dougwilson"}],
                    "time": {"created": old_ts},
                    "versions": {"4.18.0": {}, "4.19.2": {}},
                },
            )

        if "registry.npmjs.org/ghost-npm-hallucination" in url:
            return httpx.Response(404, json={"error": "Not found"})

        return httpx.Response(404)

    return httpx.MockTransport(handler)


@pytest.mark.asyncio
async def test_verifier_two_tier_risk_and_contract(tmp_path: Path) -> None:
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    counts: dict[str, int] = {}
    transport = _build_mock_transport(counts, now)

    cache = RegistryCache(
        sqlite_path=tmp_path / "cache.db",
        enable_redis=False,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        async with RegistryVerifier(cache=cache, client=client) as verifier:
            imports = [
                ParsedImport(
                    file="src/services/storage.py",
                    line=4,
                    package="aws_s3_fast_uploader",
                    ecosystem="pypi",
                ),
                ParsedImport(
                    file="src/services/storage.py",
                    line=5,
                    package="requests",
                    ecosystem="pypi",
                ),
                ParsedImport(
                    file="src/services/storage.py",
                    line=6,
                    package="fresh_slopsquat_pkg",
                    ecosystem="pypi",
                ),
                ParsedImport(
                    file="src/services/storage.py",
                    line=7,
                    package="unverified_single_release",
                    ecosystem="pypi",
                ),
                ParsedImport(
                    file="src/index.js",
                    line=1,
                    package="express",
                    ecosystem="npm",
                ),
                ParsedImport(
                    file="src/index.js",
                    line=2,
                    package="ghost-npm-hallucination",
                    ecosystem="npm",
                ),
            ]
            findings = await verifier.verify_imports(
                imports, scan_id="audit-pr-104", now=now
            )

    by_pkg = {f.package: f for f in findings}
    assert isinstance(by_pkg["aws_s3_fast_uploader"], ScanFinding)
    assert by_pkg["aws_s3_fast_uploader"].model_dump() == {
        "scan_id": "audit-pr-104",
        "file": "src/services/storage.py",
        "line": 4,
        "package": "aws_s3_fast_uploader",
        "ecosystem": "pypi",
        "status": "CRITICAL",
        "reason": "404 Not Found on PyPI (Hallucinated Dependency / Slopsquat Target)",
        "action": "BLOCK",
    }

    assert by_pkg["requests"].status == "SAFE"
    assert by_pkg["requests"].action == "ALLOW"

    assert by_pkg["fresh_slopsquat_pkg"].status == "WARNING"
    assert by_pkg["fresh_slopsquat_pkg"].action == "BLOCK"

    assert by_pkg["unverified_single_release"].status == "WARNING"
    assert by_pkg["unverified_single_release"].action == "BLOCK"

    assert by_pkg["express"].status == "SAFE"
    assert by_pkg["express"].action == "ALLOW"

    assert by_pkg["ghost-npm-hallucination"].status == "CRITICAL"
    assert by_pkg["ghost-npm-hallucination"].action == "BLOCK"


@pytest.mark.asyncio
async def test_verifier_caches_responses_and_falls_back_from_unavailable_redis(
    tmp_path: Path,
) -> None:
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    counts: dict[str, int] = {}
    transport = _build_mock_transport(counts, now)

    cache = RegistryCache(
        redis_url="redis://127.0.0.1:63999/0",
        sqlite_path=tmp_path / "fallback_cache.db",
        enable_redis=True,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        async with RegistryVerifier(cache=cache, client=client) as verifier:
            assert verifier.cache.backend_name == "sqlite"

            first = await verifier.verify_package("requests", "pypi", now=now)
            second = await verifier.verify_package("requests", "pypi", now=now)

    assert first.status == "SAFE"
    assert second.status == "SAFE"
    assert second.cached is True
    assert counts["https://pypi.org/pypi/requests/json"] == 1


def test_parse_git_diff_extracts_only_added_lines() -> None:
    diff_sample = """diff --git a/src/services/storage.py b/src/services/storage.py
index 1111111..2222222 100644
--- a/src/services/storage.py
+++ b/src/services/storage.py
@@ -3,0 +4,2 @@
+import aws_s3_fast_uploader
+import requests
@@ -10,2 +12,0 @@
-import old_unused
diff --git a/src/old.py b/src/old.py
deleted file mode 100644
--- a/src/old.py
+++ /dev/null
@@ -1,3 +0,0 @@
-import deleted_pkg
"""
    added = parse_git_diff(diff_sample)
    assert added == {"src/services/storage.py": {4, 5}}


def test_fastapi_telemetry_and_scan_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from engine.main import app

    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
    counts: dict[str, int] = {}
    transport = _build_mock_transport(counts, now)

    monkeypatch.setenv("AUDIT_DB_PATH", str(tmp_path / "audits.db"))
    monkeypatch.setenv("CACHE_DB_PATH", str(tmp_path / "lifespan_cache.db"))

    with TestClient(app) as client:
        # Swap app verifier client + cache to deterministic mock transport & temp SQLite
        mock_cache = RegistryCache(sqlite_path=tmp_path / "api_cache.db", enable_redis=False)
        mock_http = httpx.AsyncClient(transport=transport)
        app.state.verifier = RegistryVerifier(cache=mock_cache, client=mock_http)

        scan_resp = client.post(
            "/api/scan",
            json={
                "file": "src/services/storage.py",
                "code": "import os\nimport requests\nimport aws_s3_fast_uploader\n",
                "scan_id": "audit-pr-104",
                "repository": "acme/backend",
            },
        )
        assert scan_resp.status_code == 200
        scan_data = scan_resp.json()
        assert scan_data["scan_id"] == "audit-pr-104"
        assert scan_data["summary"] == {"total": 2, "critical": 1, "warning": 0, "safe": 1}

        ingest_resp = client.post(
            "/api/scans",
            json={
                "scan_id": "audit-pr-105",
                "repository": "acme/frontend",
                "pr_number": 105,
                "findings": [
                    {
                        "scan_id": "audit-pr-105",
                        "file": "src/app.ts",
                        "line": 2,
                        "package": "ghost-npm-hallucination",
                        "ecosystem": "npm",
                        "status": "CRITICAL",
                        "reason": "404 Not Found on npm (Hallucinated Dependency / Slopsquat Target)",
                        "action": "BLOCK",
                    }
                ],
            },
        )
        assert ingest_resp.status_code == 201

        audits_resp = client.get("/api/audits", params={"status": "CRITICAL"})
        assert audits_resp.status_code == 200
        audits_data = audits_resp.json()
        assert audits_data["total"] == 2
        assert {item["package"] for item in audits_data["items"]} == {
            "aws_s3_fast_uploader",
            "ghost-npm-hallucination",
        }

        stats_resp = client.get("/api/stats")
        assert stats_resp.status_code == 200
        stats = stats_resp.json()
        assert stats["total_repos_scanned"] == 2
        assert stats["total_scans"] == 2
        assert stats["hallucinations_blocked"] == 2
        assert stats["safe_packages"] == 1

