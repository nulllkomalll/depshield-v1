"""FastAPI server entrypoint & DepShield audit telemetry REST API."""

from __future__ import annotations

import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Union

import aiosqlite
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from engine import Ecosystem, IgnoreConfig, ScanFinding, load_ignore_config
from engine.parser import detect_ecosystem, extract_imports_for_file
from engine.verifier import RegistryCache, RegistryVerifier

AUDIT_DB_PATH = os.getenv("AUDIT_DB_PATH", "depshield_audits.db")


class AuditIngestRequest(BaseModel):
    """Batch scan telemetry submitted by CI/CD or CLI scanners."""

    scan_id: str
    repository: str = "local/repository"
    pr_number: int | None = None
    findings: list[ScanFinding] = Field(default_factory=list)


class OnDemandScanRequest(BaseModel):
    """On-demand file/code scan request."""

    file: str
    code: str | None = None
    ecosystem: Ecosystem | None = None
    scan_id: str | None = None
    repository: str = "on-demand/playground"
    record_audit: bool = True


class AuditRecord(ScanFinding):
    """Persisted audit finding row returned to the dashboard."""

    id: int | None = None
    repository: str = "local/repository"
    pr_number: int | None = None
    created_at: str


class AuditListResponse(BaseModel):
    items: list[AuditRecord]
    total: int


class StatsResponse(BaseModel):
    total_repos_scanned: int
    total_scans: int
    hallucinations_blocked: int
    suspicious_warnings: int
    safe_packages: int
    total_findings: int
    blocked_actions: int


async def _init_audit_db(db: aiosqlite.Connection) -> None:
    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            scan_id TEXT PRIMARY KEY,
            repository TEXT NOT NULL,
            pr_number INTEGER,
            created_at TEXT NOT NULL,
            total_findings INTEGER NOT NULL,
            critical_count INTEGER NOT NULL,
            warning_count INTEGER NOT NULL,
            safe_count INTEGER NOT NULL
        )
        """
    )
    await db.execute(
        """
        CREATE TABLE IF NOT EXISTS audit_findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL,
            repository TEXT NOT NULL,
            pr_number INTEGER,
            file TEXT NOT NULL,
            line INTEGER NOT NULL,
            package TEXT NOT NULL,
            ecosystem TEXT NOT NULL,
            status TEXT NOT NULL,
            reason TEXT NOT NULL,
            action TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_audit_findings_status ON audit_findings(status)"
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_audit_findings_scan_id ON audit_findings(scan_id)"
    )
    await db.commit()


async def _persist_scan_batch(
    db: aiosqlite.Connection,
    scan_id: str,
    repository: str,
    pr_number: int | None,
    findings: list[ScanFinding],
) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    critical_count = sum(1 for f in findings if f.status == "CRITICAL")
    warning_count = sum(1 for f in findings if f.status == "WARNING")
    safe_count = sum(1 for f in findings if f.status == "SAFE")

    await db.execute(
        """
        INSERT INTO scans (
            scan_id, repository, pr_number, created_at,
            total_findings, critical_count, warning_count, safe_count
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(scan_id) DO UPDATE SET
            repository = excluded.repository,
            pr_number = excluded.pr_number,
            created_at = excluded.created_at,
            total_findings = excluded.total_findings,
            critical_count = excluded.critical_count,
            warning_count = excluded.warning_count,
            safe_count = excluded.safe_count
        """,
        (
            scan_id,
            repository,
            pr_number,
            now_iso,
            len(findings),
            critical_count,
            warning_count,
            safe_count,
        ),
    )

    # Replace findings for the same scan_id on re-runs (e.g. PR synchronize)
    await db.execute("DELETE FROM audit_findings WHERE scan_id = ?", (scan_id,))
    for f in findings:
        await db.execute(
            """
            INSERT INTO audit_findings (
                scan_id, repository, pr_number, file, line,
                package, ecosystem, status, reason, action, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                repository,
                pr_number,
                f.file,
                f.line,
                f.package,
                f.ecosystem,
                f.status,
                f.reason,
                f.action,
                now_iso,
            ),
        )
    await db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db_path = Path(os.getenv("AUDIT_DB_PATH", AUDIT_DB_PATH))
    if db_path.parent and str(db_path.parent) != ".":
        db_path.parent.mkdir(parents=True, exist_ok=True)

    db = await aiosqlite.connect(str(db_path))
    db.row_factory = aiosqlite.Row
    await _init_audit_db(db)

    cache = RegistryCache(sqlite_path=os.getenv("CACHE_DB_PATH", "depshield_cache.db"))
    verifier = RegistryVerifier(cache=cache)
    await verifier.__aenter__()

    app.state.db = db
    app.state.verifier = verifier
    app.state.ignore_config = load_ignore_config()

    try:
        yield
    finally:
        await verifier.__aexit__(None, None, None)
        await db.close()


app = FastAPI(
    title="DepShield Security Engine API",
    description="Deterministic AST-based slopsquatting & hallucinated dependency defense API.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health_check() -> dict[str, str]:
    verifier: RegistryVerifier = app.state.verifier
    return {
        "status": "ok",
        "cache_backend": verifier.cache.backend_name,
    }


@app.post("/api/scan")
async def scan_code(payload: OnDemandScanRequest) -> dict[str, Any]:
    """Scan supplied source code or a local file on demand and verify imports."""
    source = payload.code
    if source is None:
        candidate = Path(payload.file)
        if not candidate.is_file():
            raise HTTPException(
                status_code=400,
                detail="Provide `code` in request body or a valid readable `file` path.",
            )
        source = candidate.read_text(encoding="utf-8", errors="replace")

    ecosystem = payload.ecosystem or detect_ecosystem(payload.file)
    if ecosystem is None:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file extension for '{payload.file}'. Specify ecosystem ('pypi' or 'npm').",
        )

    ignore_config: IgnoreConfig = app.state.ignore_config
    imports = extract_imports_for_file(
        file_path=payload.file,
        source=source,
        ignore_config=ignore_config,
        ecosystem=ecosystem,
    )

    scan_id = payload.scan_id or f"scan-{uuid.uuid4().hex[:8]}"
    verifier: RegistryVerifier = app.state.verifier
    findings = await verifier.verify_imports(imports, scan_id=scan_id)

    if payload.record_audit:
        await _persist_scan_batch(
            db=app.state.db,
            scan_id=scan_id,
            repository=payload.repository,
            pr_number=None,
            findings=findings,
        )

    return {
        "scan_id": scan_id,
        "findings": [f.model_dump() for f in findings],
        "summary": {
            "total": len(findings),
            "critical": sum(1 for f in findings if f.status == "CRITICAL"),
            "warning": sum(1 for f in findings if f.status == "WARNING"),
            "safe": sum(1 for f in findings if f.status == "SAFE"),
        },
    }


@app.post("/api/audits", status_code=201)
@app.post("/api/scans", status_code=201)
async def ingest_audit(
    payload: Union[AuditIngestRequest, ScanFinding],
) -> dict[str, Any]:
    """Ingest CI/CD scan telemetry (batch or single ScanFinding) into SQLite."""
    if isinstance(payload, ScanFinding):
        scan_id = payload.scan_id
        repository = "ci/repository"
        pr_number = None
        findings = [payload]
    else:
        scan_id = payload.scan_id
        repository = payload.repository
        pr_number = payload.pr_number
        findings = payload.findings

    await _persist_scan_batch(
        db=app.state.db,
        scan_id=scan_id,
        repository=repository,
        pr_number=pr_number,
        findings=findings,
    )

    return {
        "status": "recorded",
        "scan_id": scan_id,
        "findings_count": len(findings),
    }


@app.get("/api/audits", response_model=AuditListResponse)
async def list_audits(
    status: Literal["CRITICAL", "WARNING", "SAFE"] | None = None,
    ecosystem: Ecosystem | None = None,
    search: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> AuditListResponse:
    """Return historical PR scan findings with optional filtering and search."""
    db: aiosqlite.Connection = app.state.db

    clauses: list[str] = []
    params: list[Any] = []

    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    if ecosystem is not None:
        clauses.append("ecosystem = ?")
        params.append(ecosystem)
    if search:
        like = f"%{search.strip()}%"
        clauses.append(
            "(package LIKE ? OR file LIKE ? OR scan_id LIKE ? OR repository LIKE ? OR reason LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    async with db.execute(
        f"SELECT COUNT(*) AS cnt FROM audit_findings {where_sql}",
        params,
    ) as cursor:
        count_row = await cursor.fetchone()
        total = int(count_row["cnt"]) if count_row else 0

    async with db.execute(
        f"""
        SELECT id, scan_id, repository, pr_number, file, line,
               package, ecosystem, status, reason, action, created_at
        FROM audit_findings
        {where_sql}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ) as cursor:
        rows = await cursor.fetchall()

    items = [AuditRecord(**dict(row)) for row in rows]
    return AuditListResponse(items=items, total=total)


@app.get("/api/stats", response_model=StatsResponse)
async def get_stats() -> StatsResponse:
    """Return aggregate security telemetry counts for the dashboard KPI cards."""
    db: aiosqlite.Connection = app.state.db

    async with db.execute(
        "SELECT COUNT(DISTINCT repository) AS repos, COUNT(*) AS scans FROM scans"
    ) as cursor:
        scan_row = await cursor.fetchone()

    async with db.execute(
        """
        SELECT
            COUNT(*) AS total_findings,
            SUM(CASE WHEN status = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_cnt,
            SUM(CASE WHEN status = 'WARNING' THEN 1 ELSE 0 END) AS warning_cnt,
            SUM(CASE WHEN status = 'SAFE' THEN 1 ELSE 0 END) AS safe_cnt,
            SUM(CASE WHEN action = 'BLOCK' THEN 1 ELSE 0 END) AS blocked_cnt
        FROM audit_findings
        """
    ) as cursor:
        finding_row = await cursor.fetchone()

    return StatsResponse(
        total_repos_scanned=int((scan_row["repos"] if scan_row else 0) or 0),
        total_scans=int((scan_row["scans"] if scan_row else 0) or 0),
        hallucinations_blocked=int((finding_row["critical_cnt"] if finding_row else 0) or 0),
        suspicious_warnings=int((finding_row["warning_cnt"] if finding_row else 0) or 0),
        safe_packages=int((finding_row["safe_cnt"] if finding_row else 0) or 0),
        total_findings=int((finding_row["total_findings"] if finding_row else 0) or 0),
        blocked_actions=int((finding_row["blocked_cnt"] if finding_row else 0) or 0),
    )
