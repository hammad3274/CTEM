import React from "react";
import { RiskBreakdown, Ticket } from "../api/client";

export const PriorityBadge: React.FC<{ priority: string }> = ({ priority }) => {
  const styles: Record<string, string> = {
    P1: "bg-red-500/15 text-red-400 border-red-500/40",
    P2: "bg-orange-500/15 text-orange-400 border-orange-500/40",
    P3: "bg-amber-500/15 text-amber-400 border-amber-500/40",
    P4: "bg-blue-500/15 text-blue-400 border-blue-500/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-bold border ${
        styles[priority] || styles.P4
      }`}
    >
      {priority}
    </span>
  );
};

export const SeverityBadge: React.FC<{ severity: string }> = ({ severity }) => {
  const styles: Record<string, string> = {
    Critical: "bg-rose-600/20 text-rose-300 border-rose-500/40",
    High: "bg-orange-500/20 text-orange-300 border-orange-500/40",
    Medium: "bg-yellow-500/20 text-yellow-300 border-yellow-500/40",
    Low: "bg-sky-500/20 text-sky-300 border-sky-500/40",
    Info: "bg-slate-500/20 text-slate-300 border-slate-500/40",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${
        styles[severity] || styles.Info
      }`}
    >
      {severity}
    </span>
  );
};

export const ValidationBadge: React.FC<{ status: string }> = ({ status }) => {
  const map: Record<string, { label: string; cls: string }> = {
    validated: {
      label: "Validated",
      cls: "bg-emerald-500/20 text-emerald-300 border-emerald-500/40",
    },
    false_positive: {
      label: "False Positive",
      cls: "bg-slate-600/25 text-slate-300 border-slate-500/40",
    },
    accepted_risk: {
      label: "Accepted Risk",
      cls: "bg-purple-500/20 text-purple-300 border-purple-500/40",
    },
    unreviewed: {
      label: "Unreviewed",
      cls: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    },
  };
  const info = map[status] || map.unreviewed;
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${info.cls}`}
    >
      {info.label}
    </span>
  );
};

export const TicketBadge: React.FC<{ ticket?: Ticket | null }> = ({
  ticket,
}) => {
  if (!ticket) {
    return (
      <span className="text-xs text-slate-400 dark:text-slate-500">
        No Ticket
      </span>
    );
  }
  const isOpen = ticket.status === "open";
  return (
    <a
      href={ticket.external_url}
      target="_blank"
      rel="noreferrer"
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border transition ${
        isOpen
          ? "bg-cyan-500/15 text-cyan-300 border-cyan-500/40 hover:bg-cyan-500/25"
          : "bg-emerald-500/15 text-emerald-300 border-emerald-500/40 line-through"
      }`}
      title={`${ticket.provider.toUpperCase()} ${ticket.external_id} (${ticket.status})`}
    >
      <span>{ticket.external_id}</span>
      <span className="text-[10px] uppercase opacity-80">
        ({ticket.status})
      </span>
    </a>
  );
};

export const RiskBreakdownPills: React.FC<{
  breakdown: RiskBreakdown;
  isKev?: boolean;
  qod?: number;
}> = ({ breakdown, isKev, qod }) => {
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
      <span
        className="px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-200 font-mono border border-slate-300 dark:border-slate-700"
        title="Base CVSS Score"
      >
        CVSS {breakdown.base_cvss.toFixed(1)}
      </span>
      <span
        className="px-2 py-0.5 rounded bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 font-mono border border-indigo-500/30"
        title="FIRST EPSS Probability Factor (min floor 0.02)"
      >
        EPSS {(breakdown.epss_factor * 100).toFixed(1)}%
      </span>
      <span
        className={`px-2 py-0.5 rounded font-mono border ${
          isKev || breakdown.kev_boost > 1
            ? "bg-red-500/20 text-red-500 dark:text-red-300 border-red-500/40 font-bold"
            : "bg-slate-200/70 dark:bg-slate-800/70 text-slate-600 dark:text-slate-400 border-slate-300 dark:border-slate-700"
        }`}
        title="CISA Known Exploited Vulnerabilities (KEV) Multiplier"
      >
        {isKev || breakdown.kev_boost > 1 ? "CISA KEV 2.0x" : "KEV 1.0x"}
      </span>
      <span
        className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 font-mono border border-cyan-500/30"
        title="Per-Asset Business Context Multiplier"
      >
        Biz {breakdown.business_multiplier.toFixed(1)}x
      </span>
      <span
        className="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-mono border border-emerald-500/30"
        title="Scanner Quality of Detection (QoD) Confidence Weight"
      >
        QoD {qod !== undefined ? `${qod}%` : `${breakdown.qod_weight.toFixed(2)}x`}
      </span>
    </div>
  );
};
