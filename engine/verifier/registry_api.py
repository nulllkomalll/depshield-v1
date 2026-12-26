"""Async HTTPX PyPI & npm registry verifier with deterministic Two-Tier Risk Engine."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

import httpx

from engine import Ecosystem, FindingAction, FindingStatus, ParsedImport, ScanFinding
from engine.verifier.cache import RegistryCache

PYPI_URL_TEMPLATE = "https://pypi.org/pypi/{package}/json"
NPM_URL_TEMPLATE = "https://registry.npmjs.org/{package}"
RECENT_PACKAGE_THRESHOLD_HOURS = 72


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Deterministic registry risk verdict for a package."""

    package: str
    ecosystem: Ecosystem
    status: FindingStatus
    reason: str
    action: FindingAction
    cached: bool = False

    def to_cache_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "ecosystem": self.ecosystem,
            "status": self.status,
            "reason": self.reason,
            "action": self.action,
        }

    @classmethod
    def from_cache_dict(cls, data: dict[str, Any]) -> VerificationResult:
        return cls(
            package=str(data["package"]),
            ecosystem=data["ecosystem"],
            status=data["status"],
            reason=str(data["reason"]),
            action=data["action"],
            cached=True,
        )


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _evaluate_pypi_metadata(
    package: str,
    payload: dict[str, Any],
    now: datetime,
) -> VerificationResult:
    """Tier 2 deterministic metadata fingerprinting for PyPI JSON responses."""
    releases = payload.get("releases") or {}
    info = payload.get("info") or {}

    upload_times: list[datetime] = []
    non_empty_versions = 0
    for files in releases.values():
        if isinstance(files, list) and files:
            non_empty_versions += 1
            for file_meta in files:
                if not isinstance(file_meta, dict):
                    continue
                dt = _parse_iso_datetime(
                    file_meta.get("upload_time_iso_8601") or file_meta.get("upload_time")
                )
                if dt is not None:
                    upload_times.append(dt)

    version_count = non_empty_versions if non_empty_versions > 0 else len(releases)
    earliest = min(upload_times) if upload_times else None

    if earliest is not None and (now - earliest) < timedelta(hours=RECENT_PACKAGE_THRESHOLD_HOURS):
        age_hours = max(0, int((now - earliest).total_seconds() // 3600))
        return VerificationResult(
            package=package,
            ecosystem="pypi",
            status="WARNING",
            reason=(
                f"Recently created PyPI package ({age_hours}h ago, < 72h threshold) "
                "— potential slopsquatting"
            ),
            action="BLOCK",
        )

    if version_count == 0:
        return VerificationResult(
            package=package,
            ecosystem="pypi",
            status="WARNING",
            reason="PyPI project has zero published release artifacts",
            action="BLOCK",
        )

    has_links = bool(info.get("project_urls") or info.get("home_page"))
    has_author = bool(
        (info.get("author") or "").strip()
        or (info.get("author_email") or "").strip()
        or (info.get("maintainer") or "").strip()
    )
    has_summary = bool((info.get("summary") or "").strip())

    if version_count <= 1 and (not has_links or not has_author or not has_summary):
        return VerificationResult(
            package=package,
            ecosystem="pypi",
            status="WARNING",
            reason="Single PyPI release with low/unverified metadata history",
            action="BLOCK",
        )

    return VerificationResult(
        package=package,
        ecosystem="pypi",
        status="SAFE",
        reason=f"Verified on PyPI ({version_count} releases)",
        action="ALLOW",
    )


def _evaluate_npm_metadata(
    package: str,
    payload: dict[str, Any],
    now: datetime,
) -> VerificationResult:
    """Tier 2 deterministic metadata fingerprinting for npm registry JSON responses."""
    time_map = payload.get("time") or {}
    versions = payload.get("versions") or {}

    if not versions and "unpublished" in time_map:
        return VerificationResult(
            package=package,
            ecosystem="npm",
            status="CRITICAL",
            reason="Package was unpublished on npm (Potential Takeover / Hallucination Target)",
            action="BLOCK",
        )

    created_dt = _parse_iso_datetime(time_map.get("created"))
    if created_dt is None:
        # Fallback to earliest version timestamp in time_map
        version_times = [
            dt
            for key, raw_ts in time_map.items()
            if key not in {"created", "modified", "unpublished"}
            and isinstance(raw_ts, str)
            and (dt := _parse_iso_datetime(raw_ts)) is not None
        ]
        created_dt = min(version_times) if version_times else None

    if created_dt is not None and (now - created_dt) < timedelta(hours=RECENT_PACKAGE_THRESHOLD_HOURS):
        age_hours = max(0, int((now - created_dt).total_seconds() // 3600))
        return VerificationResult(
            package=package,
            ecosystem="npm",
            status="WARNING",
            reason=(
                f"Recently created npm package ({age_hours}h ago, < 72h threshold) "
                "— potential slopsquatting"
            ),
            action="BLOCK",
        )

    version_count = len(versions)
    has_repo = bool(payload.get("repository") or payload.get("homepage") or payload.get("bugs"))
    maintainers = payload.get("maintainers") or []
    has_description = bool((payload.get("description") or "").strip())

    if version_count <= 1 and (not has_repo or len(maintainers) == 0 or not has_description):
        return VerificationResult(
            package=package,
            ecosystem="npm",
            status="WARNING",
            reason="Single npm release with low/unverified metadata history",
            action="BLOCK",
        )

    return VerificationResult(
        package=package,
        ecosystem="npm",
        status="SAFE",
        reason=f"Verified on npm ({version_count} releases)",
        action="ALLOW",
    )


class RegistryVerifier:
    """Async package verifier querying PyPI and npm with 24h caching."""

    def __init__(
        self,
        cache: RegistryCache | None = None,
        client: httpx.AsyncClient | None = None,
        max_concurrency: int = 10,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.cache = cache or RegistryCache()
        self._owns_cache = cache is None
        self._external_client = client
        self._client: httpx.AsyncClient | None = client
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._timeout_seconds = timeout_seconds

    async def __aenter__(self) -> RegistryVerifier:
        await self.cache.connect()
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._timeout_seconds,
                follow_redirects=True,
                headers={"User-Agent": "DepShield-Scanner/1.0"},
            )
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._external_client is None and self._client is not None:
            await self._client.aclose()
            self._client = None
        if self._owns_cache:
            await self.cache.close()

    def _build_url(self, package: str, ecosystem: Ecosystem) -> str:
        if ecosystem == "pypi":
            return PYPI_URL_TEMPLATE.format(package=quote(package, safe=""))
        # npm registry expects `/` in scoped packages (@org/pkg) encoded as %2F
        return NPM_URL_TEMPLATE.format(package=quote(package, safe="@"))

    async def verify_package(
        self,
        package: str,
        ecosystem: Ecosystem,
        now: datetime | None = None,
    ) -> VerificationResult:
        """Verify a single package against cache or live PyPI/npm registry."""
        cached = await self.cache.get(ecosystem, package)
        if cached is not None:
            return VerificationResult.from_cache_dict(cached)

        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._timeout_seconds,
                follow_redirects=True,
                headers={"User-Agent": "DepShield-Scanner/1.0"},
            )

        url = self._build_url(package, ecosystem)
        current_time = now or datetime.now(timezone.utc)

        async with self._semaphore:
            try:
                response = await self._client.get(url)
            except httpx.HTTPError as exc:
                return VerificationResult(
                    package=package,
                    ecosystem=ecosystem,
                    status="WARNING",
                    reason=f"Registry lookup network error: {exc.__class__.__name__}",
                    action="BLOCK",
                )

        if response.status_code == 404:
            registry_label = "PyPI" if ecosystem == "pypi" else "npm"
            result = VerificationResult(
                package=package,
                ecosystem=ecosystem,
                status="CRITICAL",
                reason=(
                    f"404 Not Found on {registry_label} "
                    "(Hallucinated Dependency / Slopsquat Target)"
                ),
                action="BLOCK",
            )
            await self.cache.set(ecosystem, package, result.to_cache_dict())
            return result

        if response.status_code == 200:
            try:
                payload = response.json()
            except ValueError:
                return VerificationResult(
                    package=package,
                    ecosystem=ecosystem,
                    status="WARNING",
                    reason="Malformed JSON response from package registry",
                    action="BLOCK",
                )

            if ecosystem == "pypi":
                result = _evaluate_pypi_metadata(package, payload, current_time)
            else:
                result = _evaluate_npm_metadata(package, payload, current_time)

            await self.cache.set(ecosystem, package, result.to_cache_dict())
            return result

        # Do not cache transient 429 / 5xx responses
        return VerificationResult(
            package=package,
            ecosystem=ecosystem,
            status="WARNING",
            reason=f"Registry returned unexpected HTTP {response.status_code}",
            action="BLOCK",
        )

    async def verify_imports(
        self,
        imports: list[ParsedImport],
        scan_id: str,
        now: datetime | None = None,
    ) -> list[ScanFinding]:
        """Deduplicate registry lookups across imports and emit ScanFinding records."""
        if not imports:
            return []

        unique_targets: list[tuple[Ecosystem, str]] = []
        seen_targets: set[tuple[Ecosystem, str]] = set()
        for item in imports:
            key = (item.ecosystem, item.package)
            if key not in seen_targets:
                seen_targets.add(key)
                unique_targets.append(key)

        tasks = [self.verify_package(pkg, eco, now=now) for eco, pkg in unique_targets]
        verdicts_list = await asyncio.gather(*tasks)
        verdicts = {(v.ecosystem, v.package): v for v in verdicts_list}

        findings: list[ScanFinding] = []
        for item in imports:
            verdict = verdicts[(item.ecosystem, item.package)]
            findings.append(
                ScanFinding(
                    scan_id=scan_id,
                    file=item.file,
                    line=item.line,
                    package=item.package,
                    ecosystem=item.ecosystem,
                    status=verdict.status,
                    reason=verdict.reason,
                    action=verdict.action,
                )
            )
        return findings
