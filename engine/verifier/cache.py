"""Async 24-hour TTL cache using Redis with automatic SQLite fallback."""

from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

import aiosqlite

try:
    import redis.asyncio as aioredis
except ImportError:  # pragma: no cover - optional runtime fallback
    aioredis = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

DEFAULT_TTL_SECONDS = 86_400  # 24 hours


class RegistryCache:
    """Two-backend async cache: Redis primary with automatic SQLite fallback."""

    def __init__(
        self,
        redis_url: str | None = None,
        sqlite_path: str | Path = "depshield_cache.db",
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        enable_redis: bool = True,
    ) -> None:
        self.redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self.sqlite_path = Path(sqlite_path)
        self.ttl_seconds = ttl_seconds
        self.enable_redis = enable_redis
        self._redis: Any = None
        self._sqlite: aiosqlite.Connection | None = None
        self._backend: str = "uninitialized"

    @property
    def backend_name(self) -> str:
        """Return active backend name ('redis' or 'sqlite')."""
        return self._backend

    async def __aenter__(self) -> RegistryCache:
        await self.connect()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def connect(self) -> None:
        """Connect to Redis if reachable; otherwise initialize SQLite fallback."""
        if self._backend != "uninitialized":
            return

        if self.enable_redis and aioredis is not None and self.redis_url:
            try:
                client = aioredis.from_url(
                    self.redis_url,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
                await client.ping()
                self._redis = client
                self._backend = "redis"
                logger.info("Connected to Redis registry cache at %s", self.redis_url)
                return
            except Exception as exc:
                logger.warning("Redis unavailable (%s); falling back to SQLite cache.", exc)
                try:
                    await client.aclose()  # type: ignore[possibly-undefined]
                except Exception:
                    pass

        await self._init_sqlite()

    async def _init_sqlite(self) -> None:
        if self._sqlite is not None:
            self._backend = "sqlite"
            return

        if self.sqlite_path.parent and str(self.sqlite_path.parent) != ".":
            self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)

        self._sqlite = await aiosqlite.connect(str(self.sqlite_path))
        await self._sqlite.execute(
            """
            CREATE TABLE IF NOT EXISTS registry_cache (
                cache_key TEXT PRIMARY KEY,
                payload TEXT NOT NULL,
                expires_at REAL NOT NULL
            )
            """
        )
        await self._sqlite.commit()
        self._backend = "sqlite"
        logger.info("Using SQLite registry cache at %s", self.sqlite_path)

    async def close(self) -> None:
        """Close open Redis / SQLite connections."""
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:
                pass
            self._redis = None

        if self._sqlite is not None:
            try:
                await self._sqlite.close()
            except Exception:
                pass
            self._sqlite = None

        self._backend = "uninitialized"

    @staticmethod
    def make_key(ecosystem: str, package: str) -> str:
        return f"depshield:registry:{ecosystem.lower()}:{package.strip()}"

    async def get(self, ecosystem: str, package: str) -> dict[str, Any] | None:
        """Fetch cached registry verification dict if present and unexpired."""
        await self.connect()
        key = self.make_key(ecosystem, package)

        if self._backend == "redis" and self._redis is not None:
            try:
                raw = await self._redis.get(key)
                if raw is None:
                    return None
                return json.loads(raw)
            except Exception as exc:
                logger.warning("Redis read failed (%s); degrading to SQLite.", exc)
                await self._init_sqlite()

        if self._sqlite is not None:
            now = time.time()
            async with self._sqlite.execute(
                "SELECT payload, expires_at FROM registry_cache WHERE cache_key = ?",
                (key,),
            ) as cursor:
                row = await cursor.fetchone()
            if row is None:
                return None
            payload, expires_at = row
            if float(expires_at) <= now:
                await self._sqlite.execute(
                    "DELETE FROM registry_cache WHERE cache_key = ?", (key,)
                )
                await self._sqlite.commit()
                return None
            return json.loads(payload)

        return None

    async def set(
        self,
        ecosystem: str,
        package: str,
        value: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> None:
        """Store registry verification dict with TTL (defaults to 24 hours)."""
        await self.connect()
        key = self.make_key(ecosystem, package)
        ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        serialized = json.dumps(value)

        if self._backend == "redis" and self._redis is not None:
            try:
                await self._redis.set(key, serialized, ex=ttl)
                return
            except Exception as exc:
                logger.warning("Redis write failed (%s); degrading to SQLite.", exc)
                await self._init_sqlite()

        if self._sqlite is not None:
            expires_at = time.time() + ttl
            await self._sqlite.execute(
                """
                INSERT INTO registry_cache (cache_key, payload, expires_at)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    payload = excluded.payload,
                    expires_at = excluded.expires_at
                """,
                (key, serialized, expires_at),
            )
            await self._sqlite.commit()
