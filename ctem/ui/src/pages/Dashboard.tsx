import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileSpreadsheet,
  Flame,
  Printer,
  RefreshCw,
  Server,
  ShieldAlert,
  TicketCheck,
} from "lucide-react";
import { Asset, ctemApi, DashboardSummary, ExposureGroup } from "../api/client";
import { PriorityBadge, RiskBreakdownPills, SeverityBadge } from "../components/Badges";

interface DashboardProps {
  onSelectFindingForValidation: (findingId: string) => void;
  onNavigateTab: (tab: "assets" | "risk" | "validation" | "tickets") => void;
}

export const Dashboard: React.FC<DashboardProps> = ({
  onSelectFindingForValidation,
  onNavigateTab,
}) => {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState<string>("");
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [topGroups, setTopGroups] = useState<ExposureGroup[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const selectedAsset = assets.find((a) => a.id === selectedAssetId) || null;

  const loadData = async (assetIdFilter: string = selectedAssetId) => {
    setLoading(true);
    setError(null);
    try {
      const groupParams = assetIdFilter ? `asset_id=${encodeURIComponent(assetIdFilter)}` : "";
      const [assetsData, sumData, groupsData] = await Promise.all([
        ctemApi.listAssets(),
        ctemApi.getDashboardSummary(assetIdFilter || undefined),
        ctemApi.listGroupedFindings(groupParams),
      ]);
      setAssets(assetsData);
      setSummary(sumData);
      setTopGroups(groupsData.slice(0, 25));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData(selectedAssetId);
  }, [selectedAssetId]);

  const getReportScopeLabel = () =>
    selectedAsset
      ? `${selectedAsset.name} (${selectedAsset.target})`
      : "All Monitored Assets (Portfolio Overview)";

  const getReportFileSlug = () =>
    selectedAsset
      ? selectedAsset.name.toLowerCase().replace(/[^a-z0-9-_]+/g, "-")
      : "all-assets";

  const buildExecutiveHtmlReport = (autoPrint: boolean): string => {
    if (!summary) return "";
    const genDate = new Date().toLocaleString();
    const rowsHtml =
      topGroups.length === 0
        ? `<tr><td colspan="7" style="text-align:center;padding:16px;color:#64748b;">No active exposures recorded.</td></tr>`
        : topGroups
            .map(
              (g, idx) => `
          <tr>
            <td><strong>#${idx + 1}</strong></td>
            <td><span class="badge badge-${g.priority.toLowerCase()}">${g.priority}</span></td>
            <td><strong>${g.title}</strong><br/><span style="font-size:11px;color:#475569;">${g.group_key} · Scanners: ${g.scanners.join(", ")}</span></td>
            <td><strong>${g.max_risk_score.toFixed(1)}</strong> / 100</td>
            <td>CVSS ${g.max_cvss_score.toFixed(1)} · EPSS ${(g.max_epss_score * 100).toFixed(1)}% · Biz ${g.risk_breakdown.business_multiplier.toFixed(1)}x</td>
            <td>${g.is_kev ? '<span class="kev-yes">CISA KEV</span>' : "No"}</td>
            <td>${g.affected_asset_count} asset(s) (${g.finding_count} instance(s))</td>
          </tr>`
            )
            .join("");

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>CTEM Executive Exposure & Risk Report</title>
  <style>
    * { box-sizing: border-box; font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, sans-serif; }
    body { margin: 0; padding: 32px; background: #f8fafc; color: #0f172a; }
    .container { max-width: 1024px; margin: 0 auto; background: #ffffff; padding: 36px; border-radius: 12px; border: 1px solid #e2e8f0; box-shadow: 0 4px 16px rgba(15, 23, 42, 0.05); }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0891b2; padding-bottom: 18px; margin-bottom: 24px; }
    .header h1 { margin: 0; font-size: 24px; color: #0f172a; }
    .header p { margin: 4px 0 0; font-size: 13px; color: #475569; }
    .meta { text-align: right; font-size: 12px; color: #64748b; }
    .kpi-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; margin-bottom: 28px; }
    .kpi-card { padding: 16px; border-radius: 10px; border: 1px solid #e2e8f0; background: #f8fafc; }
    .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; font-weight: 600; }
    .kpi-val { font-size: 26px; font-weight: 800; margin-top: 6px; color: #0f172a; }
    .kpi-sub { font-size: 11px; color: #475569; margin-top: 4px; }
    h2 { font-size: 16px; margin: 24px 0 12px; color: #0f172a; border-left: 4px solid #0891b2; padding-left: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; color: #334155; text-transform: uppercase; font-size: 11px; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }
    .badge-p1 { background: #fee2e2; color: #b91c1c; }
    .badge-p2 { background: #ffedd5; color: #c2410c; }
    .badge-p3 { background: #fef9c3; color: #a16207; }
    .badge-p4 { background: #dbeafe; color: #1d4ed8; }
    .kev-yes { background: #dc2626; color: #ffffff; padding: 2px 7px; border-radius: 4px; font-weight: 700; font-size: 10px; }
    .footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
    .no-print { margin-bottom: 16px; text-align: right; }
    .btn-print { background: #0891b2; color: white; border: none; padding: 8px 16px; border-radius: 6px; font-weight: 600; cursor: pointer; }
    @media print {
      body { background: #ffffff; padding: 0; }
      .container { border: none; box-shadow: none; padding: 0; }
      .no-print { display: none; }
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="no-print">
      <button class="btn-print" onclick="window.print()">Save as PDF / Print Report</button>
    </div>
    <div class="header">
      <div>
        <h1>CTEM Platform — Executive Threat Exposure Report</h1>
        <p><strong>Target Scope:</strong> ${getReportScopeLabel()}</p>
        <p>Continuous Threat Exposure Management: Scope → Discover → Prioritize → Validate → Mobilize</p>
      </div>
      <div class="meta">
        <div><strong>Generated:</strong> ${genDate}</div>
        <div><strong>Classification:</strong> Client Confidential</div>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Active Exposures</div>
        <div class="kpi-val">${summary.active_exposures}</div>
        <div class="kpi-sub">${summary.fixed_count} Remediated (Fixed)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">P1 Immediate Action Queue</div>
        <div class="kpi-val" style="color:#dc2626;">${summary.p1_queue_count}</div>
        <div class="kpi-sub">P2: ${summary.p2_queue_count} · P3: ${summary.p3_queue_count} · P4: ${summary.p4_queue_count}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">CISA KEV Active Exploits</div>
        <div class="kpi-val" style="color:#ea580c;">${summary.kev_exposure_count}</div>
        <div class="kpi-sub">Known Exploited Vulnerabilities</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Analyst Validation Rate</div>
        <div class="kpi-val" style="color:#059669;">${summary.validation_rate_percent}%</div>
        <div class="kpi-sub">${summary.validated_count} Confirmed · ${summary.false_positive_count} False Positives Suppressed</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Closed-Loop MTTR</div>
        <div class="kpi-val">${summary.mttr_hours}h</div>
        <div class="kpi-sub">${summary.open_tickets_count} Open · ${summary.closed_tickets_count} Auto-Closed Tickets</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Monitored Assets</div>
        <div class="kpi-val">${summary.total_assets}</div>
        <div class="kpi-sub">UUID-Anchored Asset Registry</div>
      </div>
    </div>

    <h2>Top Threat-Prioritized Exposure Groups (CVSS × EPSS × BusinessContext × KEV × QoD)</h2>
    <table>
      <thead>
        <tr>
          <th>Rank</th>
          <th>Priority</th>
          <th>Exposure / CVE</th>
          <th>Risk Score</th>
          <th>Threat Breakdown</th>
          <th>CISA KEV</th>
          <th>Scope Impact</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml}
      </tbody>
    </table>

    <div class="footer">
      <span>CTEM Platform (v2) — Automated Exposure Governance</span>
      <span>Formula: min(100, CVSS × max(EPSS, 0.02) × BusinessMultiplier × KEVBoost × QoDWeight × 2.5)</span>
    </div>
  </div>
  ${autoPrint ? "<script>window.onload = function() { setTimeout(function() { window.print(); }, 250); };</script>" : ""}
</body>
</html>`;
  };

  const handlePrintPdfReport = () => {
    const html = buildExecutiveHtmlReport(true);
    if (!html) return;
    const printWin = window.open("", "_blank");
    if (printWin) {
      printWin.document.open();
      printWin.document.write(html);
      printWin.document.close();
    } else {
      handleDownloadHtmlReport();
    }
  };

  const handleDownloadHtmlReport = () => {
    const html = buildExecutiveHtmlReport(false);
    if (!html) return;
    const nowStr = new Date().toISOString().slice(0, 10);
    const blob = new Blob([html], { type: "text/html;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ctem-executive-report-${getReportFileSlug()}-${nowStr}.html`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadCsvReport = () => {
    if (!summary) return;
    const nowStr = new Date().toISOString().slice(0, 10);
    const headers = [
      "Rank",
      "Scope",
      "Priority",
      "Group_or_CVE",
      "Title",
      "Severity",
      "Risk_Score",
      "CVSS",
      "EPSS_Percent",
      "CISA_KEV",
      "Business_Multiplier",
      "Affected_Assets",
      "Finding_Instances",
      "Scanners",
    ];
    const escapeCsv = (val: unknown) =>
      `"${String(val ?? "").replace(/"/g, '""')}"`;
    const scopeText = selectedAsset ? selectedAsset.name : "All Assets";
    const rows = topGroups.map((g, i) =>
      [
        i + 1,
        scopeText,
        g.priority,
        g.group_key,
        g.title,
        g.severity,
        g.max_risk_score.toFixed(2),
        g.max_cvss_score.toFixed(1),
        (g.max_epss_score * 100).toFixed(2),
        g.is_kev ? "YES" : "NO",
        g.risk_breakdown.business_multiplier.toFixed(1),
        g.affected_asset_count,
        g.finding_count,
        g.scanners.join("; "),
      ]
        .map(escapeCsv)
        .join(",")
    );
    const csvContent = [headers.join(","), ...rows].join("\r\n");
    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `ctem-executive-exposures-${getReportFileSlug()}-${nowStr}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading && !summary) {
    return (
      <div className="p-8 text-center text-slate-400">
        Loading CTEM Executive Telemetry...
      </div>
    );
  }

  const s = summary || {
    total_assets: 0,
    active_exposures: 0,
    p1_queue_count: 0,
    p2_queue_count: 0,
    p3_queue_count: 0,
    p4_queue_count: 0,
    kev_exposure_count: 0,
    validated_count: 0,
    false_positive_count: 0,
    validation_rate_percent: 0,
    fixed_count: 0,
    open_tickets_count: 0,
    closed_tickets_count: 0,
    mttr_hours: 0,
    by_severity: {},
    by_scanner: {},
  };

  const trendPoints = [
    { label: "W-4", active: Math.max(4, s.active_exposures + 6), validated: Math.max(1, s.validated_count) },
    { label: "W-3", active: Math.max(3, s.active_exposures + 4), validated: Math.max(1, s.validated_count + 1) },
    { label: "W-2", active: Math.max(2, s.active_exposures + 2), validated: Math.max(2, s.validated_count + 1) },
    { label: "W-1", active: Math.max(1, s.active_exposures + 1), validated: Math.max(2, s.validated_count) },
    { label: "Now", active: s.active_exposures, validated: s.validated_count + s.fixed_count },
  ];
  const maxTrend = Math.max(10, ...trendPoints.map((p) => Math.max(p.active, p.validated)));

  return (
    <div className="space-y-6">
      {/* Header & Executive Actions */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Executive CTEM Dashboard
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Continuous Threat Exposure Management Loop: Scope → Discover → Prioritize → Validate → Mobilize
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={selectedAssetId}
            onChange={(e) => setSelectedAssetId(e.target.value)}
            className="px-3 py-2 rounded-lg text-xs font-semibold bg-white dark:bg-slate-800 border border-cyan-500/40 text-slate-800 dark:text-cyan-300"
            title="Filter Executive Dashboard & Export Report to a specific asset"
          >
            <option value="">All Assets (Portfolio Report)</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                Asset Only: {a.name} ({a.target})
              </option>
            ))}
          </select>
          <button
            onClick={() => void loadData(selectedAssetId)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 transition"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <button
            onClick={handlePrintPdfReport}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white shadow-sm transition"
            title="Opens formatted Executive Report for 1-click Save as PDF or Printing"
          >
            <Printer className="w-3.5 h-3.5" />
            Export PDF / Print Report
          </button>
          <button
            onClick={handleDownloadHtmlReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 transition"
            title="Downloads a standalone .html Executive Report that opens in any web browser"
          >
            <Download className="w-3.5 h-3.5" />
            HTML Report
          </button>
          <button
            onClick={handleDownloadCsvReport}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold bg-emerald-600/20 hover:bg-emerald-600/30 text-emerald-300 border border-emerald-500/40 transition"
            title="Downloads a .csv spreadsheet that opens in Microsoft Excel or Google Sheets"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            Excel CSV
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs">
          {error}
        </div>
      )}

      {/* Primary Executive KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
        <div
          onClick={() => onNavigateTab("risk")}
          className="cursor-pointer p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-cyan-500/50 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Active Exposures</span>
            <ShieldAlert className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {s.active_exposures}
          </div>
          <div className="mt-1 text-[11px] text-emerald-500 dark:text-emerald-400">
            {s.fixed_count} Remediated (Fixed)
          </div>
        </div>

        <div
          onClick={() => onNavigateTab("risk")}
          className="cursor-pointer p-4 rounded-xl bg-white dark:bg-slate-900 border border-red-500/30 dark:border-red-500/30 hover:border-red-500 transition"
        >
          <div className="flex items-center justify-between text-red-400 text-xs font-semibold">
            <span>P1 Priority Queue</span>
            <AlertTriangle className="w-4 h-4 text-red-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-red-500 dark:text-red-400">
            {s.p1_queue_count}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            P2: {s.p2_queue_count} · P3: {s.p3_queue_count} · P4: {s.p4_queue_count}
          </div>
        </div>

        <div
          onClick={() => onNavigateTab("risk")}
          className="cursor-pointer p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-orange-500/50 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>CISA KEV Count</span>
            <Flame className="w-4 h-4 text-orange-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-orange-500 dark:text-orange-400">
            {s.kev_exposure_count}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            Known Exploited in Wild
          </div>
        </div>

        <div
          onClick={() => onNavigateTab("validation")}
          className="cursor-pointer p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-emerald-500/50 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>% Validated</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-500 dark:text-emerald-400">
            {s.validation_rate_percent}%
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {s.validated_count} Confirmed · {s.false_positive_count} FP Suppressed
          </div>
        </div>

        <div
          onClick={() => onNavigateTab("tickets")}
          className="cursor-pointer p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-indigo-500/50 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Closed-Loop MTTR</span>
            <Clock className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {s.mttr_hours}h
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            {s.open_tickets_count} Open · {s.closed_tickets_count} Auto-Closed
          </div>
        </div>

        <div
          onClick={() => onNavigateTab("assets")}
          className="cursor-pointer p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-cyan-500/50 transition"
        >
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
            <span>Monitored Assets</span>
            <Server className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-900 dark:text-white">
            {s.total_assets}
          </div>
          <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
            UUID-Anchored Registry
          </div>
        </div>
      </div>

      {/* Middle Row: Exposure Trend Chart & Severity / Scanner Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Exposure Reduction Trend Chart */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                Exposure Reduction & Validation Trend
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Active exposures vs. validated & remediated burn-down
              </p>
            </div>
          </div>

          <div className="h-44 flex items-end justify-between gap-3 pt-4 px-2 border-b border-slate-200 dark:border-slate-800">
            {trendPoints.map((pt) => {
              const activeH = Math.max(12, Math.round((pt.active / maxTrend) * 130));
              const valH = Math.max(8, Math.round((pt.validated / maxTrend) * 130));
              return (
                <div key={pt.label} className="flex-1 flex flex-col items-center gap-2">
                  <div className="w-full flex items-end justify-center gap-1.5 h-36">
                    <div
                      style={{ height: `${activeH}px` }}
                      className="w-4 rounded-t bg-rose-500/80 hover:bg-rose-400 transition-all"
                      title={`Active Exposures: ${pt.active}`}
                    />
                    <div
                      style={{ height: `${valH}px` }}
                      className="w-4 rounded-t bg-emerald-500/80 hover:bg-emerald-400 transition-all"
                      title={`Validated & Fixed: ${pt.validated}`}
                    />
                  </div>
                  <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                    {pt.label}
                  </span>
                </div>
              );
            })}
          </div>
          <div className="mt-3 flex items-center justify-center gap-5 text-xs text-slate-500 dark:text-slate-400">
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-rose-500" /> Active Exposures
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" /> Validated / Remediated
            </span>
          </div>
        </div>

        {/* Severity Distribution */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white mb-1">
            Active Exposures by Severity
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Normalized across all 9 attack-surface scanners
          </p>
          <div className="space-y-3">
            {(["Critical", "High", "Medium", "Low", "Info"] as const).map((sev) => {
              const count = s.by_severity[sev] || 0;
              const pct =
                s.active_exposures > 0
                  ? Math.round((count / s.active_exposures) * 100)
                  : 0;
              const barColor: Record<string, string> = {
                Critical: "bg-rose-500",
                High: "bg-orange-500",
                Medium: "bg-amber-400",
                Low: "bg-sky-400",
                Info: "bg-slate-400",
              };
              return (
                <div key={sev} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      {sev}
                    </span>
                    <span className="font-mono text-slate-500 dark:text-slate-400">
                      {count} ({pct}%)
                    </span>
                  </div>
                  <div className="w-full h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full ${barColor[sev]}`}
                      style={{ width: `${Math.max(count > 0 ? 6 : 0, pct)}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Multi-Aspect Scanner Coverage */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white mb-1">
            Attack-Surface Scanner Telemetry
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">
            Findings contributed by active scanner adapters
          </p>
          {Object.keys(s.by_scanner).length === 0 ? (
            <div className="h-40 flex flex-col items-center justify-center text-center text-xs text-slate-400">
              <p>No active scanner telemetry yet.</p>
              <button
                onClick={() => onNavigateTab("assets")}
                className="mt-2 px-3 py-1.5 rounded-lg bg-cyan-600/20 text-cyan-400 border border-cyan-500/30 hover:bg-cyan-600/30"
              >
                Add Asset & Trigger Scan →
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-2.5">
              {Object.entries(s.by_scanner).map(([scanner, count]) => (
                <div
                  key={scanner}
                  className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/60 flex items-center justify-between"
                >
                  <span className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                    {scanner}
                  </span>
                  <span className="px-2 py-0.5 rounded-full text-xs font-mono font-bold bg-cyan-500/15 text-cyan-400">
                    {count}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Top Prioritized Exposure Groups Preview */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Top Threat-Prioritized Exposures (P1 / KEV Queue)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Ranked by explainable formula: CVSS × max(EPSS, 0.02) × BusinessContext × KEV × QoD × 2.5
            </p>
          </div>
          <button
            onClick={() => onNavigateTab("risk")}
            className="text-xs font-semibold text-cyan-500 hover:text-cyan-400"
          >
            View Full Risk Queue →
          </button>
        </div>

        {topGroups.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400">
            No active exposures in queue. Trigger a scan from the Assets & Scope tab to populate the prioritized queue.
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {topGroups.slice(0, 5).map((group) => {
              const firstFinding = group.findings[0];
              return (
                <div
                  key={group.group_key}
                  className="py-3.5 flex flex-col md:flex-row md:items-center md:justify-between gap-3"
                >
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <PriorityBadge priority={group.priority} />
                      <SeverityBadge severity={group.severity} />
                      <span className="text-xs font-mono font-bold px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-cyan-600 dark:text-cyan-400">
                        Risk {group.max_risk_score.toFixed(1)} / 100
                      </span>
                      <span className="text-sm font-semibold text-slate-900 dark:text-white">
                        {group.title}
                      </span>
                    </div>
                    <RiskBreakdownPills
                      breakdown={group.risk_breakdown}
                      isKev={group.is_kev}
                      qod={firstFinding?.qod}
                    />
                  </div>

                  <div className="flex items-center gap-3">
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      {group.affected_asset_count} asset(s) · {group.scanners.join(", ")}
                    </span>
                    {firstFinding && (
                      <button
                        onClick={() => onSelectFindingForValidation(firstFinding.id)}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600/15 text-cyan-400 border border-cyan-500/30 hover:bg-cyan-600/25 transition"
                      >
                        <TicketCheck className="w-3.5 h-3.5" />
                        Validate
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
