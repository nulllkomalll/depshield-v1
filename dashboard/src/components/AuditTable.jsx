import React from "react";
import { Filter, Search, ShieldAlert, ShieldCheck, AlertTriangle } from "lucide-react";

const STATUS_STYLES = {
  CRITICAL: {
    badge: "bg-rose-500/15 text-rose-300 border border-rose-500/40",
    dot: "bg-rose-400",
    icon: ShieldAlert,
  },
  WARNING: {
    badge: "bg-amber-500/15 text-amber-300 border border-amber-500/40",
    dot: "bg-amber-400",
    icon: AlertTriangle,
  },
  SAFE: {
    badge: "bg-emerald-500/15 text-emerald-300 border border-emerald-500/40",
    dot: "bg-emerald-400",
    icon: ShieldCheck,
  },
};

const ACTION_STYLES = {
  BLOCK: "bg-rose-950/80 text-rose-300 border border-rose-500/30",
  ALLOW: "bg-emerald-950/80 text-emerald-300 border border-emerald-500/30",
};

function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString();
}

export default function AuditTable({
  audits,
  loading,
  searchQuery,
  onSearchChange,
  statusFilter,
  onStatusFilterChange,
  ecosystemFilter,
  onEcosystemFilterChange,
}) {
  const statuses = ["ALL", "CRITICAL", "WARNING", "SAFE"];

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/80 shadow-xl shadow-slate-950/60">
      <div className="flex flex-col gap-4 border-b border-slate-800 p-5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            PR &amp; CLI Dependency Audit Log
          </h2>
          <p className="text-xs text-slate-400">
            Deterministic AST findings intercepted prior to merge across PyPI and npm.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[220px] flex-1 sm:flex-initial">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search package, file, scan ID..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"
            />
          </div>

          <div className="flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-950 p-1">
            {statuses.map((st) => {
              const active = statusFilter === st;
              return (
                <button
                  key={st}
                  type="button"
                  onClick={() => onStatusFilterChange(st)}
                  className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
                    active
                      ? "bg-slate-800 text-cyan-300 shadow-sm"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {st}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5">
            <Filter className="h-3.5 w-3.5 text-slate-400" />
            <select
              value={ecosystemFilter}
              onChange={(e) => onEcosystemFilterChange(e.target.value)}
              aria-label="Filter by ecosystem"
              className="bg-transparent text-xs font-medium text-slate-200 focus:outline-none"
            >
              <option value="ALL" className="bg-slate-950">
                All Ecosystems
              </option>
              <option value="pypi" className="bg-slate-950">
                PyPI (Python)
              </option>
              <option value="npm" className="bg-slate-950">
                npm (JS/TS)
              </option>
            </select>
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
          <thead className="bg-slate-950/70 text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-5 py-3.5 font-medium">Scan ID</th>
              <th className="px-5 py-3.5 font-medium">File : Line</th>
              <th className="px-5 py-3.5 font-medium">Package</th>
              <th className="px-5 py-3.5 font-medium">Ecosystem</th>
              <th className="px-5 py-3.5 font-medium">Status</th>
              <th className="px-5 py-3.5 font-medium">Action</th>
              <th className="px-5 py-3.5 font-medium">Deterministic Reason</th>
              <th className="px-5 py-3.5 font-medium">Timestamp</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loading ? (
              <tr>
                <td colSpan={8} className="px-5 py-10 text-center text-sm text-slate-400">
                  Loading audit telemetry...
                </td>
              </tr>
            ) : audits.length === 0 ? (
              <tr>
                <td colSpan={8} className="px-5 py-10 text-center text-sm text-slate-400">
                  No audit findings match the current filter. Run a CLI scan, PR check, or use the
                  AST Playground above.
                </td>
              </tr>
            ) : (
              audits.map((row, idx) => {
                const statusStyle = STATUS_STYLES[row.status] || STATUS_STYLES.WARNING;
                const StatusIcon = statusStyle.icon;
                const actionStyle = ACTION_STYLES[row.action] || ACTION_STYLES.BLOCK;

                return (
                  <tr
                    key={row.id ?? `${row.scan_id}-${row.file}-${row.line}-${idx}`}
                    className="transition hover:bg-slate-800/40"
                  >
                    <td className="whitespace-nowrap px-5 py-3.5">
                      <div className="font-mono text-xs font-medium text-cyan-300">
                        {row.scan_id}
                      </div>
                      <div className="text-xs text-slate-500">
                        {row.repository || "local/repository"}
                        {row.pr_number ? ` · PR #${row.pr_number}` : ""}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-5 py-3.5 font-mono text-xs text-slate-300">
                      {row.file}:{row.line}
                    </td>
                    <td className="whitespace-nowrap px-5 py-3.5 font-mono text-xs font-semibold text-slate-100">
                      {row.package}
                    </td>
                    <td className="whitespace-nowrap px-5 py-3.5">
                      <span className="rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 font-mono text-xs text-slate-300">
                        {row.ecosystem}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-5 py-3.5">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold ${statusStyle.badge}`}
                      >
                        <StatusIcon className="h-3.5 w-3.5" />
                        {row.status}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-5 py-3.5">
                      <span
                        className={`inline-flex rounded px-2 py-0.5 font-mono text-xs font-bold ${actionStyle}`}
                      >
                        {row.action}
                      </span>
                    </td>
                    <td className="max-w-md px-5 py-3.5 text-xs text-slate-300">
                      {row.reason}
                    </td>
                    <td className="whitespace-nowrap px-5 py-3.5 text-xs text-slate-500">
                      {formatTimestamp(row.created_at)}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
