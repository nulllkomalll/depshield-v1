"""Unit tests for the Python Tree-sitter import parser."""

from engine import IgnoreConfig
from engine.parser.py_parser import parse_python_imports


def test_extracts_third_party_packages_and_strips_submodules() -> None:
    code = """
import os
import json
import requests
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import httpx as client, yaml
import aws_s3_fast_uploader
"""
    findings = parse_python_imports(code, file_path="src/services/storage.py")
    extracted = [(f.package, f.line, f.ecosystem) for f in findings]

    assert extracted == [
        ("requests", 4, "pypi"),
        ("fastapi", 5, "pypi"),
        ("pydantic", 6, "pypi"),
        ("httpx", 7, "pypi"),
        ("yaml", 7, "pypi"),
        ("aws_s3_fast_uploader", 8, "pypi"),
    ]


def test_filters_stdlib_and_relative_imports() -> None:
    code = """
from __future__ import annotations
import sys
import pathlib
from collections.abc import Mapping
from datetime import datetime
from . import local_helper
from ..core.config import Settings
import fastapi
"""
    findings = parse_python_imports(code, file_path="app/main.py")
    assert [(f.package, f.line) for f in findings] == [("fastapi", 9)]


def test_applies_slopsquatting_ignore_config() -> None:
    code = """
import internal_core
import internal_metrics_v2
from acme_auth.tokens import verify_jwt
import requests
"""
    ignore = IgnoreConfig(
        pypi_packages={"internal_core", "acme_auth"},
        namespaces=("internal_",),
    )
    findings = parse_python_imports(code, file_path="app/auth.py", ignore_config=ignore)
    assert [(f.package, f.line) for f in findings] == [("requests", 5)]
