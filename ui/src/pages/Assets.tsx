import React, { useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  Edit3,
  Play,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  Asset,
  ctemApi,
  ScanJob,
  ScopeAllowlist,
  ScopeCheckResult,
} from "../api/client";

const BUSINESS_TAGS = [
  { id: "internet-facing", label: "internet-facing (2.0x)" },
  { id: "pii", label: "pii (1.8x)" },
  { id: "internal-prod", label: "internal-prod (1.2x)" },
  { id: "internal-dev", label: "internal-dev (0.5x)" },
];

const ALL_SCANNERS = [
  "openvas",
  "nuclei",
  "nmap",
  "zap",
  "trivy",
  "subfinder",
  "semgrep",
  "gitleaks",
  "testssl",
];

export const Assets: React.FC = () => {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [scopeList, setScopeList] = useState<ScopeAllowlist[]>([]);
  const [scanJobs, setScanJobs] = useState<ScanJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // New Asset Form State
  const [name, setName] = useState("");
  const [assetType, setAssetType] = useState<Asset["asset_type"]>("web_url");
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState("");
  const [scheduleCron, setScheduleCron] = useState("");
  const [businessContext, setBusinessContext] = useState<string[]>([
    "internet-facing",
  ]);
  const [enabledScanners, setEnabledScanners] = useState<string[]>([
    "nuclei",
    "openvas",
    "nmap",
    "zap",
  ]);

  // Inline Edit Asset Modal/Row State (for dynamic IP/port/context change)
  const [editingAsset, setEditingAsset] = useState<Asset | null>(null);
  const [editTarget, setEditTarget] = useState("");
  const [editPorts, setEditPorts] = useState("");
  const [editCron, setEditCron] = useState("");
  const [editContext, setEditContext] = useState<string[]>([]);

  // New Scope Allowlist State
  const [scopePattern, setScopePattern] = useState("");
  const [approvedBy, setApprovedBy] = useState("");
  const [authRef, setAuthRef] = useState("");
  const [checkTargetInput, setCheckTargetInput] = useState("");
  const [scopeCheckResult, setScopeCheckResult] =
    useState<ScopeCheckResult | null>(null);

  // Live Scan Log Stream State
  const [activeLogJob, setActiveLogJob] = useState<ScanJob | null>(null);
  const [liveLogs, setLiveLogs] = useState<string[]>([]);
  const [scanningAssetId, setScanningAssetId] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const loadAll = async () => {
    setLoading(true);
    setError(null);
    try {
      const [assetsData, scopeData, jobsData] = await Promise.all([
        ctemApi.listAssets(),
        ctemApi.listScope(),
        ctemApi.listScans(),
      ]);
      setAssets(assetsData);
      setScopeList(scopeData);
      setScanJobs(jobsData.slice(0, 15));
      setActiveLogJob((prev) => {
        if (!prev) return prev;
        const fresh = jobsData.find((j) => j.id === prev.id);
        return fresh || prev;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assets");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
    return () => {
      if (wsRef.current) {
        wsRef.current.close();
      }
    };
  }, []);

  // Auto-refresh Recent Scan Jobs every 4 seconds while any job is queued or running
  useEffect(() => {
    const hasActiveJob = scanJobs.some(
      (j) => j.status === "queued" || j.status === "running"
    );
    if (!hasActiveJob) return;
    const timer = setInterval(() => {
      void ctemApi.listScans().then((jobsData) => {
        setScanJobs(jobsData.slice(0, 15));
        setActiveLogJob((prev) => {
          if (!prev) return prev;
          const updated = jobsData.find((j) => j.id === prev.id);
          return updated || prev;
        });
      });
    }, 4000);
    return () => clearInterval(timer);
  }, [scanJobs]);

  const toggleItem = (
    list: string[],
    setList: (v: string[]) => void,
    item: string
  ) => {
    if (list.includes(item)) {
      setList(list.filter((i) => i !== item));
    } else {
      setList([...list, item]);
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await ctemApi.createAsset({
        name,
        asset_type: assetType,
        target,
        ports: ports || null,
        business_context: businessContext,
        enabled_scanners: enabledScanners,
        schedule_cron: scheduleCron || null,
      });
      setName("");
      setTarget("");
      setPorts("");
      setScheduleCron("");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create asset");
    }
  };

  const startEditingAsset = (asset: Asset) => {
    setEditingAsset(asset);
    setEditTarget(asset.target);
    setEditPorts(asset.ports || "");
    setEditCron(asset.schedule_cron || "");
    setEditContext(asset.business_context);
  };

  const handleSaveAssetEdit = async () => {
    if (!editingAsset) return;
    setError(null);
    try {
      await ctemApi.updateAsset(editingAsset.id, {
        target: editTarget,
        ports: editPorts || null,
        schedule_cron: editCron || null,
        business_context: editContext,
      });
      setEditingAsset(null);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update asset");
    }
  };

  const handleDeleteAsset = async (assetId: string) => {
    try {
      await ctemApi.deleteAsset(assetId);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete asset");
    }
  };

  const openJobLogViewer = async (job: ScanJob) => {
    if (wsRef.current) {
      wsRef.current.close();
    }
    setActiveLogJob(job);
    setLiveLogs(job.summary?.logs || []);

    try {
      const logResp = await ctemApi.getScanLogs(job.id);
      if (logResp.logs && logResp.logs.length > 0) {
        setLiveLogs(logResp.logs);
      }
      if (logResp.status) {
        setActiveLogJob((prev) =>
          prev && prev.id === job.id
            ? { ...prev, status: logResp.status as ScanJob["status"] }
            : prev
        );
      }
    } catch {
      // ignore if WebSocket handles it
    }

    try {
      wsRef.current = ctemApi.connectScanLogWebSocket(job.id, (line, event) => {
        setLiveLogs((prev) =>
          prev.includes(line) ? prev : [...prev, line]
        );
        if (event === "done") {
          void loadAll();
        }
      });
    } catch {
      // fallback already populated from getScanLogs
    }
  };

  const handleTriggerScan = async (asset: Asset) => {
    setScanningAssetId(asset.id);
    setError(null);
    try {
      const jobs = await ctemApi.triggerScans({
        asset_id: asset.id,
        scanners: asset.enabled_scanners,
        run_async: true,
      });
      if (jobs.length > 0) {
        await openJobLogViewer(jobs[0]);
      }
      await loadAll();
      // Poll briefly so the Recent Scan Jobs panel updates as background scanners finish
      setTimeout(() => void loadAll(), 5000);
      setTimeout(() => void loadAll(), 15000);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to trigger scan");
    } finally {
      setScanningAssetId(null);
    }
  };

  const handleCreateScope = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await ctemApi.createScope({
        pattern: scopePattern,
        approved_by: approvedBy,
        authorization_ref: authRef,
        is_active: true,
      });
      setScopePattern("");
      setApprovedBy("");
      setAuthRef("");
      await loadAll();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to add scope allowlist"
      );
    }
  };

  const handleCheckScope = async () => {
    if (!checkTargetInput.trim()) return;
    try {
      const res = await ctemApi.checkScope(checkTargetInput.trim());
      setScopeCheckResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scope check failed");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Dynamic Assets & Scope Guard
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            UUID-anchored Asset Registry (0 duplicates when IP/port changes) & centralized Rules of Engagement
          </p>
        </div>
        <button
          onClick={() => void loadAll()}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 transition"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Registry
        </button>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs">
          {error}
        </div>
      )}

      {/* Top Grid: Register Asset Form & Scope Guard Manager */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Register New Asset */}
        <form
          onSubmit={handleCreateAsset}
          className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4"
        >
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <Plus className="w-4 h-4 text-cyan-400" />
            Register Dynamic Scannable Asset
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                Asset Name (Unique)
              </label>
              <input
                type="text"
                required
                placeholder="e.g. dvwa-app or payment-api"
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                Asset Type
              </label>
              <select
                value={assetType}
                onChange={(e) =>
                  setAssetType(e.target.value as Asset["asset_type"])
                }
                className="w-full px-3 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white"
              >
                <option value="web_url">web_url (HTTP/HTTPS Endpoint)</option>
                <option value="host_ip">host_ip (IPv4 / IPv6 Host)</option>
                <option value="cidr">cidr (Subnet CIDR)</option>
                <option value="domain">domain (Root Domain for EASM)</option>
                <option value="container_image">
                  container_image (Docker / OCI)
                </option>
                <option value="git_repo">git_repo (Source Repository)</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                Dynamic Target (URL / IP / CIDR / Domain / Image)
              </label>
              <input
                type="text"
                required
                placeholder="e.g. http://192.168.1.50:8000"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                Ports / Cron (Optional)
              </label>
              <div className="flex gap-1.5">
                <input
                  type="text"
                  placeholder="22,80,443"
                  value={ports}
                  onChange={(e) => setPorts(e.target.value)}
                  className="w-1/2 px-2 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
                />
                <input
                  type="text"
                  placeholder="0 * * * *"
                  value={scheduleCron}
                  onChange={(e) => setScheduleCron(e.target.value)}
                  className="w-1/2 px-2 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
                />
              </div>
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
              Business Context Tags (Drives Risk Multiplier)
            </label>
            <div className="flex flex-wrap gap-1.5">
              {BUSINESS_TAGS.map((tag) => {
                const active = businessContext.includes(tag.id);
                return (
                  <button
                    type="button"
                    key={tag.id}
                    onClick={() =>
                      toggleItem(businessContext, setBusinessContext, tag.id)
                    }
                    className={`px-2.5 py-1 rounded-full text-xs font-medium border transition ${
                      active
                        ? "bg-cyan-500/20 text-cyan-300 border-cyan-500/50"
                        : "bg-slate-100 dark:bg-slate-800 text-slate-500 border-slate-300 dark:border-slate-700"
                    }`}
                  >
                    {tag.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
              Enabled Security Scanners
            </label>
            <div className="flex flex-wrap gap-1.5">
              {ALL_SCANNERS.map((sc) => {
                const active = enabledScanners.includes(sc);
                return (
                  <button
                    type="button"
                    key={sc}
                    onClick={() =>
                      toggleItem(enabledScanners, setEnabledScanners, sc)
                    }
                    className={`px-2.5 py-1 rounded text-xs font-mono uppercase border transition ${
                      active
                        ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/50"
                        : "bg-slate-100 dark:bg-slate-800 text-slate-500 border-slate-300 dark:border-slate-700"
                    }`}
                  >
                    {sc}
                  </button>
                );
              })}
            </div>
          </div>

          <button
            type="submit"
            className="w-full py-2 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white transition"
          >
            Register Asset in PostgreSQL Registry
          </button>
        </form>

        {/* Centralized Scope Guard & Allowlist */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Centralized Scope Guard (Default-Deny RoE)
            </h2>
            <span className="text-[11px] px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
              RFC1918 Lab Enabled
            </span>
          </div>

          <form onSubmit={handleCreateScope} className="grid grid-cols-1 sm:grid-cols-3 gap-2">
            <input
              type="text"
              required
              placeholder="Pattern (*.client.org or CIDR)"
              value={scopePattern}
              onChange={(e) => setScopePattern(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg text-xs font-mono bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
            />
            <input
              type="text"
              required
              placeholder="Approver (e.g. CISO)"
              value={approvedBy}
              onChange={(e) => setApprovedBy(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
            />
            <div className="flex gap-1.5">
              <input
                type="text"
                required
                placeholder="Ref (ROE-2026-01)"
                value={authRef}
                onChange={(e) => setAuthRef(e.target.value)}
                className="w-full px-2.5 py-1.5 rounded-lg text-xs bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
              />
              <button
                type="submit"
                className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white whitespace-nowrap"
              >
                Authorize
              </button>
            </div>
          </form>

          {/* Dry-Run Scope Guard Verifier */}
          <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/70 space-y-2">
            <div className="text-xs font-medium text-slate-600 dark:text-slate-300">
              Test Target Against Scope Guard
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                placeholder="Enter IP, CIDR, or external URL to verify..."
                value={checkTargetInput}
                onChange={(e) => setCheckTargetInput(e.target.value)}
                className="flex-1 px-2.5 py-1.5 rounded-lg text-xs font-mono bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700"
              />
              <button
                type="button"
                onClick={() => void handleCheckScope()}
                className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-slate-800 dark:bg-slate-700 text-white hover:bg-slate-700"
              >
                Verify Scope
              </button>
            </div>
            {scopeCheckResult && (
              <div
                className={`p-2 rounded text-xs flex items-center gap-2 ${
                  scopeCheckResult.allowed
                    ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                    : "bg-red-500/15 text-red-300 border border-red-500/30"
                }`}
              >
                {scopeCheckResult.allowed ? (
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                ) : (
                  <XCircle className="w-4 h-4 shrink-0" />
                )}
                <span>{scopeCheckResult.reason}</span>
              </div>
            )}
          </div>

          {/* Authorized Allowlist Entries */}
          <div className="space-y-1.5 max-h-40 overflow-y-auto">
            {scopeList.length === 0 ? (
              <div className="text-xs text-slate-400 py-2">
                No external scope rules added yet (only private RFC1918 lab ranges allowed).
              </div>
            ) : (
              scopeList.map((entry) => (
                <div
                  key={entry.id}
                  className="p-2 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs"
                >
                  <div>
                    <span className="font-mono font-bold text-cyan-500 dark:text-cyan-400">
                      {entry.pattern}
                    </span>
                    <span className="ml-2 text-slate-500 dark:text-slate-400">
                      Approved by {entry.approved_by} ({entry.authorization_ref})
                    </span>
                  </div>
                  <button
                    onClick={() =>
                      void ctemApi.deleteScope(entry.id).then(() => loadAll())
                    }
                    className="text-slate-400 hover:text-red-400"
                    title="Revoke scope rule"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Inline IP / Port / Context Editor Modal for US-3 Resilience Demo */}
      {editingAsset && (
        <div className="p-5 rounded-xl bg-cyan-950/30 border-2 border-cyan-500/50 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-cyan-300">
                Edit Asset Target IP/Port or Business Context — {editingAsset.name}
              </h3>
              <p className="text-xs text-slate-400">
                Immutable Asset UUID: <span className="font-mono">{editingAsset.id}</span> (Changing IP/port updates existing findings in-place with 0 duplicates!)
              </p>
            </div>
            <button
              onClick={() => setEditingAsset(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">
                New Target IP / Port / URL
              </label>
              <input
                type="text"
                value={editTarget}
                onChange={(e) => setEditTarget(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-900 border border-slate-700 text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">
                New Ports
              </label>
              <input
                type="text"
                value={editPorts}
                onChange={(e) => setEditPorts(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-900 border border-slate-700 text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">
                Cron Schedule
              </label>
              <input
                type="text"
                placeholder="0 */1 * * *"
                value={editCron}
                onChange={(e) => setEditCron(e.target.value)}
                className="w-full px-3 py-1.5 rounded-lg text-xs font-mono bg-slate-900 border border-slate-700 text-white"
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-1.5">
              {BUSINESS_TAGS.map((tag) => {
                const active = editContext.includes(tag.id);
                return (
                  <button
                    type="button"
                    key={tag.id}
                    onClick={() =>
                      toggleItem(editContext, setEditContext, tag.id)
                    }
                    className={`px-2.5 py-1 rounded-full text-xs font-medium border ${
                      active
                        ? "bg-cyan-500/25 text-cyan-300 border-cyan-500"
                        : "bg-slate-800 text-slate-400 border-slate-700"
                    }`}
                  >
                    {tag.label}
                  </button>
                );
              })}
            </div>
            <button
              onClick={() => void handleSaveAssetEdit()}
              className="px-4 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white"
            >
              Save Target & Recalculate Risk Scores
            </button>
          </div>
        </div>
      )}

      {/* Registered Assets Table */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-white mb-4">
          Registered Assets ({assets.length})
        </h2>

        {loading && assets.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-400">
            Loading Asset Registry...
          </div>
        ) : assets.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400">
            No assets registered yet. Use the form above to add a web URL, IP, domain, container image, or repo.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 pr-4">Name & UUID</th>
                  <th className="py-2.5 pr-4">Type</th>
                  <th className="py-2.5 pr-4">Dynamic Target & Ports</th>
                  <th className="py-2.5 pr-4">Business Context</th>
                  <th className="py-2.5 pr-4">Enabled Scanners</th>
                  <th className="py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {assets.map((asset) => (
                  <tr key={asset.id} className="hover:bg-slate-50/50 dark:hover:bg-slate-800/40">
                    <td className="py-3 pr-4">
                      <div className="font-semibold text-slate-900 dark:text-white">
                        {asset.name}
                      </div>
                      <div className="text-[10px] font-mono text-slate-400">
                        {asset.id.slice(0, 8)}...
                      </div>
                    </td>
                    <td className="py-3 pr-4">
                      <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[11px]">
                        {asset.asset_type}
                      </span>
                    </td>
                    <td className="py-3 pr-4 font-mono">
                      <div className="text-cyan-600 dark:text-cyan-400">
                        {asset.target}
                      </div>
                      {asset.ports && (
                        <div className="text-[10px] text-slate-400">
                          Ports: {asset.ports}
                        </div>
                      )}
                      {asset.schedule_cron && (
                        <div className="mt-0.5 inline-flex items-center px-1.5 py-0.5 rounded text-[10px] bg-indigo-500/15 text-indigo-400 border border-indigo-500/30">
                          Cron: {asset.schedule_cron}
                        </div>
                      )}
                    </td>
                    <td className="py-3 pr-4">
                      <div className="flex flex-wrap gap-1">
                        {asset.business_context.map((tag) => (
                          <span
                            key={tag}
                            className="px-2 py-0.5 rounded-full text-[10px] bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                          >
                            {tag}
                          </span>
                        ))}
                        <span className="text-[10px] font-mono text-slate-400 ml-1">
                          ({asset.business_multiplier}x)
                        </span>
                      </div>
                    </td>
                    <td className="py-3 pr-4">
                      <div className="flex flex-wrap gap-1">
                        {asset.enabled_scanners.map((sc) => (
                          <span
                            key={sc}
                            className="px-1.5 py-0.5 rounded text-[10px] font-mono uppercase bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300"
                          >
                            {sc}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 text-right whitespace-nowrap space-x-1.5">
                      <button
                        onClick={() => startEditingAsset(asset)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200"
                        title="Change IP/Port or Business Context"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                        Edit IP/Port
                      </button>
                      <button
                        disabled={scanningAssetId === asset.id}
                        onClick={() => void handleTriggerScan(asset)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold"
                      >
                        <Play className="w-3.5 h-3.5" />
                        {scanningAssetId === asset.id ? "Scanning..." : "Scan Now"}
                      </button>
                      <button
                        onClick={() => void handleDeleteAsset(asset.id)}
                        className="inline-flex items-center p-1 rounded text-slate-400 hover:text-red-400"
                        title="Delete Asset"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Bottom Grid: Live Scan Log Terminal & Recent Scan Jobs */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Live WebSocket Scan Log Stream */}
        <div className="p-5 rounded-xl bg-slate-950 border border-slate-800 text-slate-200 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              Live Scan Log Stream (WebSocket /ws/scans/
              {activeLogJob ? activeLogJob.id.slice(0, 8) : "..."})
            </h2>
            {activeLogJob && (
              <span className="px-2 py-0.5 rounded text-[11px] font-mono uppercase bg-cyan-500/20 text-cyan-300">
                {activeLogJob.scanner} · {activeLogJob.status}
              </span>
            )}
          </div>
          <div className="h-56 overflow-y-auto p-3 rounded-lg bg-black/60 border border-slate-800/80 font-mono text-xs space-y-1">
            {liveLogs.length === 0 ? (
              <div className="text-slate-500">
                Click "Scan Now" on any asset or select a Scan Job on the right to stream real-time scanner logs...
              </div>
            ) : (
              liveLogs.map((line, idx) => (
                <div key={idx} className="text-emerald-400 leading-relaxed">
                  {line}
                </div>
              ))
            )}
          </div>
        </div>

        {/* Recent Scan Jobs History */}
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Recent Scan Jobs & Reconciliation Summary
          </h2>
          <div className="space-y-2 max-h-56 overflow-y-auto">
            {scanJobs.length === 0 ? (
              <div className="text-xs text-slate-400 py-4 text-center">
                No scan jobs executed yet.
              </div>
            ) : (
              scanJobs.map((job) => (
                <div
                  key={job.id}
                  onClick={() => void openJobLogViewer(job)}
                  className="cursor-pointer p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/70 hover:border-cyan-500/50 flex items-center justify-between text-xs"
                >
                  <div>
                    <div className="font-semibold text-slate-900 dark:text-white">
                      {job.asset_name || job.asset_id.slice(0, 8)} ·{" "}
                      <span className="font-mono uppercase text-cyan-400">
                        {job.scanner}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      New: {job.summary?.new ?? 0} · Updated:{" "}
                      {job.summary?.updated ?? 0} · Fixed:{" "}
                      {job.summary?.fixed ?? 0}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                      job.status === "completed"
                        ? "bg-emerald-500/20 text-emerald-300"
                        : job.status === "blocked_by_scope"
                        ? "bg-red-500/20 text-red-300"
                        : "bg-amber-500/20 text-amber-300"
                    }`}
                  >
                    {job.status}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
