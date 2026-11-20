import React, { useEffect, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Calculator,
  Filter,
  Layers,
  List,
  RefreshCw,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { ctemApi, ExposureGroup, Finding } from "../api/client";
import {
  PriorityBadge,
  RiskBreakdownPills,
  SeverityBadge,
  TicketBadge,
  ValidationBadge,
} from "../components/Badges";

interface RiskQueueProps {
  onSelectFindingForValidation: (findingId: string) => void;
}

export const RiskQueue: React.FC<RiskQueueProps> = ({
  onSelectFindingForValidation,
}) => {
  const [viewMode, setViewMode] = useState<"grouped" | "flat">("grouped");
  const [groups, setGroups] = useState<ExposureGroup[]>([]);
  const [flatFindings, setFlatFindings] = useState<Finding[]>([]);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>(
    {}
  );
  const [loading, setLoading] = useState(true);
  const [syncMessage, setSyncMessage] = useState<string | null>(null);

  // Filters
  const [priorityFilter, setPriorityFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [scannerFilter, setScannerFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("active");
  const [includeFp, setIncludeFp] = useState(false);

  const buildQueryString = () => {
    const params = new URLSearchParams();
    if (priorityFilter) params.set("priority", priorityFilter);
    if (severityFilter) params.set("severity", severityFilter);
    if (scannerFilter) params.set("scanner", scannerFilter);
    if (statusFilter) params.set("status", statusFilter);
    if (includeFp) params.set("include_false_positives", "true");
    return params.toString();
  };

  const loadFindings = async () => {
    setLoading(true);
    try {
      const qs = buildQueryString();
      if (viewMode === "grouped") {
        const g = await ctemApi.listGroupedFindings(qs);
        setGroups(g);
      } else {
        const f = await ctemApi.listFindings(qs);
        setFlatFindings(f);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadFindings();
  }, [
    viewMode,
    priorityFilter,
    severityFilter,
    scannerFilter,
    statusFilter,
    includeFp,
  ]);

  const handleSyncIntel = async () => {
    setSyncMessage("Syncing FIRST EPSS & CISA KEV feeds into PostgreSQL cache...");
    try {
      const res = await ctemApi.syncThreatIntel();
      setSyncMessage(
        `Threat Intel Synced (${res.mode}): ${res.total_cached_cves} CVEs cached, ${res.findings_recalculated} finding(s) recalculated.`
      );
      await loadFindings();
    } catch (err) {
      setSyncMessage(err instanceof Error ? err.message : "Sync failed");
    }
  };

  const handleRecalculate = async () => {
    setSyncMessage("Recalculating Risk Scores across all findings...");
    try {
      const res = await ctemApi.recalculateRisk();
      setSyncMessage(
        `Recalculated ${res.findings_recalculated} finding(s) using CVSS × EPSS × BusinessContext × KEV × QoD.`
      );
      await loadFindings();
    } catch (err) {
      setSyncMessage(err instanceof Error ? err.message : "Recalculation failed");
    }
  };

  const toggleGroupExpand = (key: string) => {
    setExpandedGroups((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Threat-Informed Prioritized Risk Queue
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Formula: min(100, CVSS × max(EPSS, 0.02) × BusinessMultiplier × KEVBoost × QoDWeight × 2.5)
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg p-0.5 bg-slate-200 dark:bg-slate-800 border border-slate-300 dark:border-slate-700">
            <button
              onClick={() => setViewMode("grouped")}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition ${
                viewMode === "grouped"
                  ? "bg-white dark:bg-slate-900 text-cyan-500 shadow-sm"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              CVE / Exposure Grouped
            </button>
            <button
              onClick={() => setViewMode("flat")}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold transition ${
                viewMode === "flat"
                  ? "bg-white dark:bg-slate-900 text-cyan-500 shadow-sm"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              <List className="w-3.5 h-3.5" />
              Flat Findings
            </button>
          </div>

          <button
            onClick={() => void handleSyncIntel()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600/20 text-indigo-300 border border-indigo-500/40 hover:bg-indigo-600/30 transition"
          >
            <Sparkles className="w-3.5 h-3.5" />
            Sync EPSS / KEV
          </button>

          <button
            onClick={() => void handleRecalculate()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600/20 text-cyan-300 border border-cyan-500/40 hover:bg-cyan-600/30 transition"
          >
            <Calculator className="w-3.5 h-3.5" />
            Recalculate Scores
          </button>

          <button
            onClick={() => void loadFindings()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {syncMessage && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-xs flex items-center justify-between">
          <span>{syncMessage}</span>
          <button
            onClick={() => setSyncMessage(null)}
            className="text-slate-400 hover:text-white"
          >
            ✕
          </button>
        </div>
      )}

      {/* Filter Bar */}
      <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center gap-3 text-xs">
        <span className="flex items-center gap-1.5 font-semibold text-slate-500 dark:text-slate-400">
          <Filter className="w-3.5 h-3.5" /> Filters:
        </span>

        <select
          value={priorityFilter}
          onChange={(e) => setPriorityFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
        >
          <option value="">All Priorities (P1–P4)</option>
          <option value="P1">P1 — Immediate (KEV or ≥40)</option>
          <option value="P2">P2 — High (≥20)</option>
          <option value="P3">P3 — Medium (≥8)</option>
          <option value="P4">P4 — Low (&lt;8)</option>
        </select>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Info">Info</option>
        </select>

        <select
          value={scannerFilter}
          onChange={(e) => setScannerFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
        >
          <option value="">All 9 Scanners</option>
          <option value="openvas">OpenVAS (GMP)</option>
          <option value="nuclei">Nuclei</option>
          <option value="nmap">Nmap</option>
          <option value="zap">OWASP ZAP</option>
          <option value="trivy">Trivy</option>
          <option value="subfinder">Subfinder + httpx</option>
          <option value="semgrep">Semgrep</option>
          <option value="gitleaks">Gitleaks</option>
          <option value="testssl">testssl.sh</option>
        </select>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
        >
          <option value="active">Status: Active</option>
          <option value="fixed">Status: Fixed (Remediated)</option>
          <option value="reopened">Status: Reopened (Regression)</option>
          <option value="">Status: All</option>
        </select>

        <label className="flex items-center gap-1.5 cursor-pointer text-slate-600 dark:text-slate-300 ml-auto">
          <input
            type="checkbox"
            checked={includeFp}
            onChange={(e) => setIncludeFp(e.target.checked)}
            className="rounded border-slate-600"
          />
          Show Suppressed False Positives
        </label>
      </div>

      {/* Queue Results */}
      {loading ? (
        <div className="p-8 text-center text-xs text-slate-400">
          Loading Prioritized Risk Queue...
        </div>
      ) : viewMode === "grouped" ? (
        <div className="space-y-3">
          {groups.length === 0 ? (
            <div className="p-8 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-center text-xs text-slate-400">
              No exposures match the selected filters.
            </div>
          ) : (
            groups.map((group) => {
              const isExpanded = !!expandedGroups[group.group_key];
              const topFinding = group.findings[0];
              return (
                <div
                  key={group.group_key}
                  className="rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-hidden"
                >
                  <div
                    onClick={() => toggleGroupExpand(group.group_key)}
                    className="cursor-pointer p-4 hover:bg-slate-50/60 dark:hover:bg-slate-800/40 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4"
                  >
                    <div className="space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        {isExpanded ? (
                          <ChevronDown className="w-4 h-4 text-slate-400" />
                        ) : (
                          <ChevronRight className="w-4 h-4 text-slate-400" />
                        )}
                        <PriorityBadge priority={group.priority} />
                        <SeverityBadge severity={group.severity} />
                        <span className="px-2.5 py-0.5 rounded-md font-mono text-xs font-bold bg-cyan-500/15 text-cyan-400 border border-cyan-500/30">
                          Risk {group.max_risk_score.toFixed(2)} / 100
                        </span>
                        <span className="text-sm font-bold text-slate-900 dark:text-white">
                          {group.title}
                        </span>
                        {group.cves.length > 0 && (
                          <span className="px-2 py-0.5 rounded text-xs font-mono bg-slate-100 dark:bg-slate-800 text-amber-400">
                            {group.cves.join(", ")}
                          </span>
                        )}
                      </div>

                      <div className="pl-6">
                        <RiskBreakdownPills
                          breakdown={group.risk_breakdown}
                          isKev={group.is_kev}
                          qod={topFinding?.qod}
                        />
                      </div>
                    </div>

                    <div className="flex items-center gap-3 pl-6 lg:pl-0">
                      <div className="text-right text-xs">
                        <div className="font-semibold text-slate-700 dark:text-slate-200">
                          {group.affected_asset_count} Asset(s) ·{" "}
                          {group.finding_count} Instance(s)
                        </div>
                        <div className="text-[11px] font-mono uppercase text-slate-400">
                          {group.scanners.join(", ")}
                        </div>
                      </div>
                      {topFinding && (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectFindingForValidation(topFinding.id);
                          }}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white shadow-sm"
                        >
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Validate
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Expanded Child Findings Table */}
                  {isExpanded && (
                    <div className="border-t border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/50 p-4">
                      <table className="w-full text-left text-xs">
                        <thead>
                          <tr className="text-slate-400 border-b border-slate-200 dark:border-slate-800">
                            <th className="py-2 pr-3">Asset</th>
                            <th className="py-2 pr-3">Scanner</th>
                            <th className="py-2 pr-3">Location</th>
                            <th className="py-2 pr-3">Validation Status</th>
                            <th className="py-2 pr-3">Linked Ticket</th>
                            <th className="py-2 text-right">Action</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200 dark:divide-slate-800/60">
                          {group.findings.map((f) => (
                            <tr key={f.id}>
                              <td className="py-2.5 pr-3 font-semibold text-slate-900 dark:text-white">
                                {f.asset_name || f.asset_id.slice(0, 8)}
                              </td>
                              <td className="py-2.5 pr-3 font-mono uppercase text-cyan-400">
                                {f.scanner}
                              </td>
                              <td className="py-2.5 pr-3 font-mono text-slate-600 dark:text-slate-300">
                                {f.location}
                              </td>
                              <td className="py-2.5 pr-3">
                                <ValidationBadge status={f.validation_status} />
                              </td>
                              <td className="py-2.5 pr-3">
                                <TicketBadge ticket={f.latest_ticket} />
                              </td>
                              <td className="py-2.5 text-right">
                                <button
                                  onClick={() =>
                                    onSelectFindingForValidation(f.id)
                                  }
                                  className="px-2.5 py-1 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/25 font-semibold"
                                >
                                  Inspect & Validate →
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      ) : (
        /* Flat Findings Table View */
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-400">
                <th className="py-2.5 pr-3">Priority & Risk</th>
                <th className="py-2.5 pr-3">Finding & Breakdown Pills</th>
                <th className="py-2.5 pr-3">Asset & Location</th>
                <th className="py-2.5 pr-3">Scanner</th>
                <th className="py-2.5 pr-3">Validation</th>
                <th className="py-2.5 pr-3">Ticket</th>
                <th className="py-2.5 text-right">Workbench</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {flatFindings.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50/50 dark:hover:bg-slate-800/30">
                  <td className="py-3 pr-3 whitespace-nowrap">
                    <div className="flex items-center gap-2">
                      <PriorityBadge priority={f.priority} />
                      <span className="font-mono font-bold text-cyan-400">
                        {f.risk_score.toFixed(1)}
                      </span>
                    </div>
                  </td>
                  <td className="py-3 pr-3 space-y-1.5">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-semibold text-slate-900 dark:text-white">
                        {f.title}
                      </span>
                    </div>
                    {f.risk_breakdown && (
                      <RiskBreakdownPills
                        breakdown={f.risk_breakdown}
                        isKev={f.is_kev}
                        qod={f.qod}
                      />
                    )}
                  </td>
                  <td className="py-3 pr-3">
                    <div className="font-semibold text-slate-800 dark:text-slate-200">
                      {f.asset_name || f.asset_id.slice(0, 8)}
                    </div>
                    <div className="font-mono text-[11px] text-slate-400">
                      {f.location}
                    </div>
                  </td>
                  <td className="py-3 pr-3 font-mono uppercase text-cyan-400">
                    {f.scanner}
                  </td>
                  <td className="py-3 pr-3">
                    <ValidationBadge status={f.validation_status} />
                  </td>
                  <td className="py-3 pr-3">
                    <TicketBadge ticket={f.latest_ticket} />
                  </td>
                  <td className="py-3 text-right">
                    <button
                      onClick={() => onSelectFindingForValidation(f.id)}
                      className="px-3 py-1 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"
                    >
                      Validate
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
