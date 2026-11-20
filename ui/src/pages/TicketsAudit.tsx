import React, { useEffect, useState } from "react";
import {
  CalendarClock,
  CheckCircle2,
  Database,
  ExternalLink,
  FileText,
  Play,
  RefreshCw,
  Ticket as TicketIcon,
  Users,
} from "lucide-react";
import {
  AuditLogEntry,
  ctemApi,
  IntelCacheItem,
  SchedulerStatus,
  Ticket,
  UserRead,
} from "../api/client";
import { PriorityBadge, SeverityBadge } from "../components/Badges";

export const TicketsAudit: React.FC = () => {
  const [subTab, setSubTab] = useState<"tickets" | "audit" | "settings">(
    "tickets"
  );
  const [tickets, setTickets] = useState<Ticket[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [scheduler, setScheduler] = useState<SchedulerStatus | null>(null);
  const [intelCache, setIntelCache] = useState<IntelCacheItem[]>([]);
  const [users, setUsers] = useState<UserRead[]>([]);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);

  // New user form
  const [newEmail, setNewEmail] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState<"admin" | "analyst" | "viewer">(
    "analyst"
  );

  const loadAll = async () => {
    setLoading(true);
    try {
      const [tData, aData, sData, iData] = await Promise.all([
        ctemApi.listTickets(),
        ctemApi.listAuditLogs(100),
        ctemApi.getSchedulerStatus(),
        ctemApi.listIntelCache(),
      ]);
      setTickets(tData);
      setAuditLogs(aData);
      setScheduler(sData);
      setIntelCache(iData.slice(0, 15));

      try {
        const uData = await ctemApi.listUsers();
        setUsers(uData);
      } catch {
        // Non-admin roles cannot list users
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const handleToggleTicket = async (t: Ticket) => {
    const nextStatus = t.status === "open" ? "closed" : "open";
    await ctemApi.updateTicketStatus(
      t.id,
      nextStatus,
      `Manually marked ${nextStatus} from CTEM Tickets view`
    );
    await loadAll();
  };

  const handleRunSchedulerDue = async () => {
    setNotice("Dispatching scheduled asset scans and daily EPSS/KEV sync...");
    try {
      await ctemApi.triggerSchedulerRunDue(true);
      setNotice("Scheduler tick completed successfully.");
      await loadAll();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Scheduler tick failed");
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    try {
      await ctemApi.createUser({
        email: newEmail,
        password: newPassword,
        role: newRole,
      });
      setNewEmail("");
      setNewPassword("");
      setNotice(`Created user '${newEmail}' with role '${newRole}'.`);
      await loadAll();
    } catch (err) {
      setNotice(err instanceof Error ? err.message : "Failed to create user");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Closed-Loop Tickets, Audit Trail & Governance
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            GitHub Issues / Jira lifecycle tracking, immutable structured audit logs, cron scheduler & RBAC
          </p>
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex rounded-lg p-0.5 bg-slate-200 dark:bg-slate-800 border border-slate-300 dark:border-slate-700">
            <button
              onClick={() => setSubTab("tickets")}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold ${
                subTab === "tickets"
                  ? "bg-white dark:bg-slate-900 text-cyan-500 shadow-sm"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              <TicketIcon className="w-3.5 h-3.5" />
              Tickets ({tickets.length})
            </button>
            <button
              onClick={() => setSubTab("audit")}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold ${
                subTab === "audit"
                  ? "bg-white dark:bg-slate-900 text-cyan-500 shadow-sm"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              <FileText className="w-3.5 h-3.5" />
              Audit Trail ({auditLogs.length})
            </button>
            <button
              onClick={() => setSubTab("settings")}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold ${
                subTab === "settings"
                  ? "bg-white dark:bg-slate-900 text-cyan-500 shadow-sm"
                  : "text-slate-500 dark:text-slate-400"
              }`}
            >
              <CalendarClock className="w-3.5 h-3.5" />
              Scheduler, Intel & RBAC
            </button>
          </div>

          <button
            onClick={() => void loadAll()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 text-xs flex items-center justify-between">
          <span>{notice}</span>
          <button onClick={() => setNotice(null)}>✕</button>
        </div>
      )}

      {loading && tickets.length === 0 && auditLogs.length === 0 ? (
        <div className="p-8 text-center text-xs text-slate-400">
          Loading governance & ticketing records...
        </div>
      ) : subTab === "tickets" ? (
        /* TAB 1: Closed-Loop Tickets */
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white mb-4">
            Closed-Loop Remediation Tickets (Auto-Created on Validate · Auto-Closed on Fix)
          </h2>
          {tickets.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-400">
              No remediation tickets created yet. Validate a finding in the Validation Workbench to automatically open a GitHub Issue or Jira ticket.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-400">
                  <th className="py-2.5 pr-3">Ticket ID & Provider</th>
                  <th className="py-2.5 pr-3">Status</th>
                  <th className="py-2.5 pr-3">Priority & Severity</th>
                  <th className="py-2.5 pr-3">Exposure & Asset</th>
                  <th className="py-2.5 pr-3">Created / Closed</th>
                  <th className="py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {tickets.map((t) => (
                  <tr key={t.id}>
                    <td className="py-3 pr-3">
                      <a
                        href={t.external_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 font-mono font-bold text-cyan-400 hover:underline"
                      >
                        {t.external_id}
                        <ExternalLink className="w-3 h-3" />
                      </a>
                      <div className="text-[10px] uppercase text-slate-400">
                        {t.provider}
                      </div>
                    </td>
                    <td className="py-3 pr-3">
                      <span
                        className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
                          t.status === "open"
                            ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
                            : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                        }`}
                      >
                        {t.status === "closed" && (
                          <CheckCircle2 className="w-3 h-3" />
                        )}
                        {t.status.toUpperCase()}
                      </span>
                    </td>
                    <td className="py-3 pr-3 space-x-1.5">
                      {t.priority && <PriorityBadge priority={t.priority} />}
                      {t.severity && <SeverityBadge severity={t.severity} />}
                    </td>
                    <td className="py-3 pr-3">
                      <div className="font-semibold text-slate-900 dark:text-white">
                        {t.finding_title || t.finding_id.slice(0, 8)}
                      </div>
                      <div className="text-[11px] text-slate-400">
                        Asset: {t.asset_name || "N/A"} · Risk:{" "}
                        {t.risk_score?.toFixed(1) ?? "N/A"}
                      </div>
                    </td>
                    <td className="py-3 pr-3 text-[11px] font-mono text-slate-400">
                      <div>
                        Opened: {new Date(t.created_at).toLocaleString()}
                      </div>
                      {t.closed_at && (
                        <div className="text-emerald-400">
                          Closed: {new Date(t.closed_at).toLocaleString()}
                        </div>
                      )}
                    </td>
                    <td className="py-3 text-right">
                      <button
                        onClick={() => void handleToggleTicket(t)}
                        className="px-2.5 py-1 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 font-medium"
                      >
                        {t.status === "open" ? "Close Ticket" : "Reopen"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      ) : subTab === "audit" ? (
        /* TAB 2: Immutable Structured Audit Log */
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white mb-4">
            Immutable Platform Audit Trail
          </h2>
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-400">
                <th className="py-2.5 pr-3">Timestamp</th>
                <th className="py-2.5 pr-3">Action</th>
                <th className="py-2.5 pr-3">Resource</th>
                <th className="py-2.5">Structured Metadata</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
              {auditLogs.map((log) => (
                <tr key={log.id}>
                  <td className="py-2.5 pr-3 whitespace-nowrap text-slate-400">
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                  <td className="py-2.5 pr-3 font-bold text-cyan-400">
                    {log.action}
                  </td>
                  <td className="py-2.5 pr-3 text-slate-300">
                    {log.resource_type}
                    {log.resource_id
                      ? ` (${log.resource_id.slice(0, 8)}...)`
                      : ""}
                  </td>
                  <td className="py-2.5 text-[11px] text-slate-400 break-all">
                    {JSON.stringify(log.metadata)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        /* TAB 3: Scheduler, Threat Intel Cache & RBAC Settings */
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Worker Cron Scheduler & Local Threat-Intel Cache */}
          <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <CalendarClock className="w-4 h-4 text-cyan-400" />
                Built-in Worker Cron Scheduler
              </h2>
              <button
                onClick={() => void handleRunSchedulerDue()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white"
              >
                <Play className="w-3.5 h-3.5" />
                Run Due Jobs Now
              </button>
            </div>

            <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
              <div>
                Daily EPSS & CISA KEV Sync Cron:{" "}
                <span className="font-mono font-bold text-cyan-400">
                  {scheduler?.intel_sync_cron || "0 2 * * *"}
                </span>
              </div>
              <div>
                Scheduled Assets:{" "}
                <span className="font-bold">
                  {scheduler?.scheduled_assets_count ?? 0}
                </span>
              </div>
            </div>

            <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400 flex items-center gap-1.5 pt-2">
              <Database className="w-3.5 h-3.5 text-indigo-400" />
              Local PostgreSQL Threat-Intel Cache (EPSS + CISA KEV)
            </h3>
            <div className="max-h-60 overflow-y-auto">
              <table className="w-full text-left text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-400">
                    <th className="py-1.5">CVE ID</th>
                    <th className="py-1.5">EPSS Score</th>
                    <th className="py-1.5">Percentile</th>
                    <th className="py-1.5">CISA KEV</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {intelCache.map((item) => (
                    <tr key={item.cve_id}>
                      <td className="py-1.5 font-bold text-amber-400">
                        {item.cve_id}
                      </td>
                      <td className="py-1.5">
                        {(item.epss_score * 100).toFixed(2)}%
                      </td>
                      <td className="py-1.5">
                        {(item.epss_percentile * 100).toFixed(1)}%
                      </td>
                      <td className="py-1.5">
                        {item.in_kev ? (
                          <span className="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 font-bold">
                            KEV
                          </span>
                        ) : (
                          <span className="text-slate-500">No</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* RBAC User Management */}
          <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Users className="w-4 h-4 text-emerald-400" />
              Role-Based Access Control (Admin / Analyst / Viewer)
            </h2>

            <form
              onSubmit={handleCreateUser}
              className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs"
            >
              <input
                type="email"
                required
                placeholder="user@ctem.local"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
              />
              <input
                type="password"
                required
                minLength={8}
                placeholder="Password (min 8 chars)"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
              />
              <div className="flex gap-1.5">
                <select
                  value={newRole}
                  onChange={(e) =>
                    setNewRole(
                      e.target.value as "admin" | "analyst" | "viewer"
                    )
                  }
                  className="w-full px-2 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700"
                >
                  <option value="analyst">Analyst</option>
                  <option value="viewer">Viewer</option>
                  <option value="admin">Admin</option>
                </select>
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded-lg font-semibold bg-emerald-600 hover:bg-emerald-500 text-white"
                >
                  Add
                </button>
              </div>
            </form>

            <div className="space-y-2">
              {users.map((u) => (
                <div
                  key={u.id}
                  className="p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs"
                >
                  <div>
                    <span className="font-semibold text-slate-900 dark:text-white">
                      {u.email}
                    </span>
                  </div>
                  <span className="px-2 py-0.5 rounded uppercase font-mono text-[11px] bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                    {u.role}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
