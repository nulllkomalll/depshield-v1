import React from "react";
import { AlertTriangle, GitBranch, ShieldAlert, ShieldCheck } from "lucide-react";

export default function MetricsCards({ stats, loading }) {
  const cards = [
    {
      label: "Total Repos Scanned",
      value: stats?.total_repos_scanned ?? 0,
      subtext: `${stats?.total_scans ?? 0} PR & CLI scans recorded`,
      icon: GitBranch,
      accent: "text-cyan-400",
      border: "border-cyan-500/20",
      bg: "bg-cyan-500/10",
    },
    {
      label: "Hallucinations Blocked (404s)",
      value: stats?.hallucinations_blocked ?? 0,
      subtext: `${stats?.blocked_actions ?? 0} total merge blocks enforced`,
      icon: ShieldAlert,
      accent: "text-rose-400",
      border: "border-rose-500/30",
      bg: "bg-rose-500/10",
    },
    {
      label: "Suspicious Warnings",
      value: stats?.suspicious_warnings ?? 0,
      subtext: "Packages < 72h old or single unverified release",
      icon: AlertTriangle,
      accent: "text-amber-400",
      border: "border-amber-500/30",
      bg: "bg-amber-500/10",
    },
    {
      label: "Verified Safe Packages",
      value: stats?.safe_packages ?? 0,
      subtext: "Confirmed against live PyPI / npm metadata",
      icon: ShieldCheck,
      accent: "text-emerald-400",
      border: "border-emerald-500/25",
      bg: "bg-emerald-500/10",
    },
  ];

  return (
    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className={`rounded-xl border ${card.border} bg-slate-900/80 p-5 shadow-lg shadow-slate-950/50 backdrop-blur`}
          >
            <div className="flex items-start justify-between">
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  {card.label}
                </p>
                <p className="mt-2 text-3xl font-bold tracking-tight text-slate-100">
                  {loading ? "—" : card.value.toLocaleString()}
                </p>
              </div>
              <div className={`rounded-lg p-2.5 ${card.bg} ${card.accent}`}>
                <Icon className="h-5 w-5" />
              </div>
            </div>
            <p className="mt-3 text-xs text-slate-400">{card.subtext}</p>
          </div>
        );
      })}
    </div>
  );
}
