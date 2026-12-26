"""Unit tests for the JS/TS Tree-sitter import and require() parser."""

from engine import IgnoreConfig
from engine.parser.js_parser import parse_js_imports


def test_extracts_esm_cjs_dynamic_and_scoped_packages() -> None:
    code = """
import fs from "fs";
import path from "node:path";
import express from "express";
import debounce from "lodash/debounce";
import { QueryClient } from "@tanstack/react-query";
import { Button } from "@mui/material/Button";
const chalk = require("chalk");
const helper = require("./localHelper");
async function load() {
  const zod = await import("zod");
  return zod;
}
"""
    findings = parse_js_imports(code, file_path="src/server.js")
    extracted = [(f.package, f.line, f.ecosystem) for f in findings]

    assert extracted == [
        ("express", 4, "npm"),
        ("lodash", 5, "npm"),
        ("@tanstack/react-query", 6, "npm"),
        ("@mui/material", 7, "npm"),
        ("chalk", 8, "npm"),
        ("zod", 11, "npm"),
    ]


def test_supports_typescript_and_tsx_and_ignores_node_builtins() -> None:
    code = """
import { readFile } from "fs/promises";
import crypto from "node:crypto";
import type { AxiosInstance } from "axios";
import React from "react";
import { AppHeader } from "../components/AppHeader";
import slopsquatted from "ai-react-fast-router";

export function Page(): JSX.Element {
  return <div>Hello</div>;
}
"""
    findings = parse_js_imports(code, file_path="src/pages/Home.tsx")
    assert [(f.package, f.line) for f in findings] == [
        ("axios", 4),
        ("react", 5),
        ("ai-react-fast-router", 7),
    ]


def test_applies_npm_ignore_config() -> None:
    code = """
import { Button } from "@internal/ui-kit";
import type { User } from "@acme/shared-types/user";
import express from "express";
"""
    ignore = IgnoreConfig(
        npm_packages={"@internal/ui-kit"},
        namespaces=("@acme/",),
    )
    findings = parse_js_imports(code, file_path="src/index.ts", ignore_config=ignore)
    assert [(f.package, f.line) for f in findings] == [("express", 4)]
