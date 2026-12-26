"""DepShield core package: shared data contracts and ignore-config utilities."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

Ecosystem = Literal["pypi", "npm"]
FindingStatus = Literal["CRITICAL", "WARNING", "SAFE"]
FindingAction = Literal["BLOCK", "ALLOW"]


class ParsedImport(BaseModel):
    """Represents a single external dependency import extracted via AST."""

    file: str
    line: int = Field(ge=1)
    package: str
    ecosystem: Ecosystem
    raw_module: str = ""


class ScanFinding(BaseModel):
    """Shared JSON data contract passed across parser, verifier, CI, API, and UI."""

    scan_id: str
    file: str
    line: int = Field(ge=1)
    package: str
    ecosystem: Ecosystem
    status: FindingStatus
    reason: str
    action: FindingAction


@dataclass(slots=True)
class IgnoreConfig:
    """Parsed representation of `.slopsquattingignore.yml`."""

    pypi_packages: set[str] = field(default_factory=set)
    npm_packages: set[str] = field(default_factory=set)
    namespaces: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()

    def is_ignored_package(self, package: str, ecosystem: Ecosystem) -> bool:
        """Return True if the package or its namespace prefix is explicitly ignored."""
        normalized = package.strip()
        if ecosystem == "pypi":
            if normalized.lower().replace("-", "_") in {
                p.lower().replace("-", "_") for p in self.pypi_packages
            }:
                return True
        elif ecosystem == "npm":
            if normalized in self.npm_packages:
                return True

        return any(normalized.startswith(ns) for ns in self.namespaces)

    def is_ignored_path(self, file_path: str) -> bool:
        """Return True if the relative file path matches any ignored glob pattern."""
        posix_path = file_path.replace("\\", "/").lstrip("./")
        return any(fnmatch(posix_path, pattern) for pattern in self.paths)


def load_ignore_config(config_path: str | Path | None = None) -> IgnoreConfig:
    """Load `.slopsquattingignore.yml` from the provided path or repository root."""
    if config_path is None:
        candidate = Path(".slopsquattingignore.yml")
    else:
        candidate = Path(config_path)

    if not candidate.is_file():
        return IgnoreConfig()

    with candidate.open("r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}

    ignored_pkgs = raw.get("ignored_packages") or {}
    pypi_pkgs = {str(p).strip() for p in (ignored_pkgs.get("pypi") or []) if p}
    npm_pkgs = {str(p).strip() for p in (ignored_pkgs.get("npm") or []) if p}
    namespaces = tuple(str(ns).strip() for ns in (raw.get("ignored_namespaces") or []) if ns)
    paths = tuple(str(p).strip() for p in (raw.get("ignored_paths") or []) if p)

    return IgnoreConfig(
        pypi_packages=pypi_pkgs,
        npm_packages=npm_pkgs,
        namespaces=namespaces,
        paths=paths,
    )


__all__ = [
    "Ecosystem",
    "FindingAction",
    "FindingStatus",
    "IgnoreConfig",
    "ParsedImport",
    "ScanFinding",
    "load_ignore_config",
]
