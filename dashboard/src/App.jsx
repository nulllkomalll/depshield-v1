import React, { useCallback, useEffect, useState } from "react";
import { Play, RefreshCw, Shield, Terminal } from "lucide-react";
import AuditTable from "./components/AuditTable.jsx";
import MetricsCards from "./components/MetricsCards.jsx";

const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

const SAMPLE_PYTHON_CODE = `import os
import json
import requests
from fastapi.responses import JSONResponse
import aws_s3_fast_uploader
`;

const SAMPLE_JS_CODE = `import fs from "node:fs";
import express from "express";
const uploader = require("react-ai-turbo-slopsquat-demo");
`;

export default function App() {
  const [stats, setStats] = useState(null);
  const [audits, setAudits] = useState([]);
  const [loading, setLoading] = useState(true);
  const [apiOnline, setApiOnline] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");

  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [ecosystemFilter, setEcosystemFilter] = useState("ALL");

  const [showPlayground, setShowPlayground] = useState(false);
  const [scanFilename, setScanFilename] = useState("src/services/storage.py");
  const [scanCode, setScanCode] = useState(SAMPLE_PYTHON_CODE);
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState(null);

  const fetchTelemetry = useCallback(async () => {
    setLoading(true);
    setErrorMsg("");
    try {
      const params = new URLSearchParams();
      if (statusFilter !== "ALL") params.set("status", statusFilter);
      if (ecosystemFilter !== "ALL") params.set("ecosystem", ecosystemFilter);
      if (searchQuery.trim()) params.set("search", searchQuery.trim());

      const [statsRes, auditsRes] = await Promise.all([
        fetch(`${API_BASE}/api/stats`),
        fetch(`${API_BASE}/api/audits?${params.toString()}`),
      ]);

      if (!statsRes.ok || !auditsRes.ok) {
        throw new Error(`API returned HTTP ${statsRes.status} / ${auditsRes.status}`);
      }

      const [statsJson, auditsJson] = await Promise.all([
        statsRes.json(),
        auditsRes.json(),
      ]);

      setStats(statsJson);
      setAudits(auditsJson.items || []);
      setApiOnline(true);
    } catch (err) {
      setApiOnline(false);
      setErrorMsg(err?.message || "Unable to reach DepShield API");
    } finally {
      setLoading(false);
    }
  }, [statusFilter, ecosystemFilter, searchQuery]);

  useEffect(() => {
    fetchTelemetry();
  }, [fetchTelemetry]);

  const handleRunPlaygroundScan = async (e) => {
    e.preventDefault();
    setScanning(true);
    setScanResult(null);
    setErrorMsg("");

    try {
      const res = await fetch(`${API_BASE}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file: scanFilename,
          code: scanCode,
          repository: "dashboard/playground",
          record_audit: true,
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.detail || `Scan failed with HTTP ${res.status}`);
      }
      setScanResult(data);
      await fetchTelemetry();
    } catch (err) {
      setErrorMsg(err?.message || "On-demand scan failed");
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400 shadow-inner">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="text-lg font-bold tracking-tight text-white">
                  DepShield Security Gatekeeper
                </h1>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium ${
                    apiOnline
                      ? "border border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border border-rose-500/30 bg-rose-500/10 text-rose-300"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      apiOnline ? "bg-emerald-400" : "bg-rose-400"
                    }`}
                  />
                  {apiOnline ? "Engine Online" : "Engine Offline"}
                </span>
              </div>
              <p className="text-xs text-slate-400">
                Zero-ML Deterministic AST Slopsquatting &amp; Dependency Hallucination Defense
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={() => setShowPlayground((prev) => !prev)}
              className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3.5 py-2 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20"
            >
              <Terminal className="h-4 w-4" />
              {showPlayground ? "Hide AST Playground" : "Live AST Scan"}
            </button>
            <button
              type="button"
              onClick={fetchTelemetry}
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        {errorMsg && (
          <div className="rounded-lg border border-rose-500/40 bg-rose-950/50 px-4 py-3 text-xs text-rose-200">
            {errorMsg}
          </div>
        )}

        {showPlayground && (
          <section className="rounded-xl border border-cyan-500/25 bg-slate-900/90 p-5 shadow-lg">
            <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  On-Demand AST &amp; Registry Verification Playground
                </h2>
                <p className="text-xs text-slate-400">
                  Paste Python or JS/TS code to run deterministic Tree-sitter parsing and live
                  PyPI/npm checks.
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setScanFilename("src/services/storage.py");
                    setScanCode(SAMPLE_PYTHON_CODE);
                  }}
                  className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-300 hover:border-cyan-500/50"
                >
                  Load Python Sample
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setScanFilename("src/index.ts");
                    setScanCode(SAMPLE_JS_CODE);
                  }}
                  className="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-300 hover:border-cyan-500/50"
                >
                  Load JS/TS Sample
                </button>
              </div>
            </div>

            <form onSubmit={handleRunPlaygroundScan} className="space-y-3">
              <div className="flex flex-col gap-3 sm:flex-row">
                <input
                  type="text"
                  value={scanFilename}
                  onChange={(e) => setScanFilename(e.target.value)}
                  placeholder="src/services/storage.py"
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={scanning}
                  className="inline-flex items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-60"
                >
                  <Play className="h-3.5 w-3.5" />
                  {scanning ? "Scanning..." : "Scan & Log Audit"}
                </button>
              </div>
              <textarea
                rows={5}
                value={scanCode}
                onChange={(e) => setScanCode(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
              />
            </form>

            {scanResult && (
              <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950 p-3">
                <p className="mb-2 font-mono text-xs text-cyan-300">
                  Scan ID: {scanResult.scan_id} — {scanResult.summary?.critical ?? 0} Critical,{" "}
                  {scanResult.summary?.warning ?? 0} Warning, {scanResult.summary?.safe ?? 0} Safe
                </p>
                <div className="space-y-1 font-mono text-xs">
                  {(scanResult.findings || []).map((f, i) => (
                    <div key={`${f.package}-${f.line}-${i}`} className="text-slate-300">
                      <span className="text-slate-500">
                        {f.file}:{f.line}
                      </span>{" "}
                      -&gt; <span className="font-semibold text-white">{f.package}</span>{" "}
                      <span
                        className={
                          f.status === "CRITICAL"
                            ? "text-rose-400"
                            : f.status === "WARNING"
                            ? "text-amber-400"
                            : "text-emerald-400"
                        }
                      >
                        [{f.status}]
                      </span>{" "}
                      <span className="text-slate-400">— {f.reason}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        )}

        <MetricsCards stats={stats} loading={loading} />

        <AuditTable
          audits={audits}
          loading={loading}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          statusFilter={statusFilter}
          onStatusFilterChange={setStatusFilter}
          ecosystemFilter={ecosystemFilter}
          onEcosystemFilterChange={setEcosystemFilter}
        />
      </main>
    </div>
  );
}
