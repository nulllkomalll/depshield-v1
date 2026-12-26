# DepShield — Automated Slopsquatting & Dependency Hallucination Defense Engine

DepShield is a deterministic, zero-ML shift-left DevSecOps security gatekeeper that intercepts Pull Request code diffs prior to manifest generation, extracts third-party imports via Tree-sitter Abstract Syntax Trees (AST), verifies package existence and metadata age against PyPI and npm in real time, blocks malicious or hallucinated merges, and streams audit telemetry to a React + Tailwind CSS dashboard.

## Architecture Overview

1. **Deterministic AST Parsers (`engine/parser/`)**
   - Uses `tree-sitter`, `tree-sitter-python`, `tree-sitter-javascript`, and `tree-sitter-typescript` to extract root package names and exact 1-based line numbers.
   - Strips submodules (`fastapi.responses` -> `fastapi`, `lodash/debounce` -> `lodash`) while preserving scoped npm packages (`@org/pkg`).
   - Filters out Python stdlib (`sys.stdlib_module_names`), Node built-ins (`fs`, `path`, `node:*`, etc.), relative imports, and internal entries in `.slopsquattingignore.yml`.

2. **Two-Tier Registry Verifier & 24h Cache (`engine/verifier/`)**
   - Async `httpx.AsyncClient` lookups against `https://pypi.org/pypi/{pkg}/json` and `https://registry.npmjs.org/{pkg}`.
   - Redis 24-hour TTL response cache with automatic SQLite fallback (`depshield_cache.db`).
   - **Tier 1 (`404 Not Found`):** Immediate `CRITICAL` / `BLOCK` verdict (hallucinated / slopsquatting target).
   - **Tier 2 (`200 OK` Metadata Fingerprinting):** Flags packages created `< 72 hours` ago or single-release packages with unverified metadata as `WARNING` / `BLOCK`; established packages are marked `SAFE` / `ALLOW`.

3. **CI/CD PR Diff Gatekeeper (`engine/ci/` & `.github/workflows/guard.yml`)**
   - Runs `git diff origin/main...HEAD -U0` (with `HEAD~1...HEAD` fallback) to inspect only newly added lines.
   - Intersects AST imports with added diff lines, posts a Markdown summary + inline review comments via PyGithub (`GITHUB_TOKEN`), publishes scan telemetry to `/api/scans`, and exits with code `1` on any `CRITICAL` or `WARNING` finding.

4. **Telemetry API & Security Dashboard (`engine/main.py` & `dashboard/`)**
   - FastAPI backend persisting audit history in SQLite (`depshield_audits.db`) with `POST /api/scan`, `POST /api/audits` (and `/api/scans`), `GET /api/audits`, and `GET /api/stats`.
   - Dark-mode React + Tailwind CSS dashboard displaying KPI metrics, searchable/filterable PR audit logs, and an interactive AST Playground.

---

## Local CLI Execution

1. **Install Python dependencies:**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux/macOS:
   # source .venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Scan a local file:**
   ```bash
   python scanner.py --file path/to/storage.py
   ```
   Optional flags:
   - `--dir <path>`: Recursively scan Python and JS/TS files in a directory.
   - `--json`: Emit findings conforming to the shared DepShield JSON contract.
   - `--ignore-config <path>`: Specify a custom `.slopsquattingignore.yml`.
   - `--scan-id <id>`: Custom scan identifier.

3. **Run unit tests:**
   ```bash
   pytest -v
   ```

---

## Running Full Stack with Docker Compose

Start the FastAPI backend (`8000`), Redis (`6379`), and React dashboard (`3000`):

```bash
docker compose up --build
```

- **Dashboard UI:** `http://localhost:3000`
- **FastAPI Docs:** `http://localhost:8000/docs`
- **Health Check:** `http://localhost:8000/health`

---

## GitHub Actions PR Gatekeeper Setup

1. Ensure `.github/workflows/guard.yml` is committed to your repository's default branch.
2. GitHub automatically provides `secrets.GITHUB_TOKEN` with `pull-requests: write` permission (configured in `guard.yml`).
3. *(Optional)* Set a repository variable `DEPSHIELD_API_URL` (e.g., `https://depshield.internal.example.com`) so CI runs stream telemetry directly to your hosted DepShield dashboard.
4. Customize `.slopsquattingignore.yml` with your organization's private PyPI/npm package names and scoped namespaces (e.g., `@internal/`).
