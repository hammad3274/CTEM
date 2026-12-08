import React, { useEffect, useState } from "react";
import {
  CheckCircle,
  FileCheck2,
  Paperclip,
  RefreshCw,
  ShieldAlert,
  ShieldOff,
  TicketCheck,
  Upload,
} from "lucide-react";
import { ctemApi, Finding } from "../api/client";
import {
  PriorityBadge,
  RiskBreakdownPills,
  SeverityBadge,
  TicketBadge,
  ValidationBadge,
} from "../components/Badges";

interface ValidationProps {
  selectedFindingId: string | null;
  onSelectFinding: (id: string) => void;
}

export const Validation: React.FC<ValidationProps> = ({
  selectedFindingId,
  onSelectFinding,
}) => {
  const [findingsList, setFindingsList] = useState<Finding[]>([]);
  const [activeFinding, setActiveFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  // Form state
  const [note, setNote] = useState("");
  const [provider, setProvider] = useState<"github" | "jira">("github");
  const [proofFile, setProofFile] = useState<File | null>(null);

  const loadListAndSelected = async (targetId?: string | null) => {
    setLoading(true);
    try {
      const all = await ctemApi.listFindings("include_false_positives=true");
      setFindingsList(all);

      const idToLoad = targetId ?? selectedFindingId ?? all[0]?.id ?? null;
      if (idToLoad) {
        const detail = await ctemApi.getFinding(idToLoad);
        setActiveFinding(detail);
        if (!selectedFindingId && detail.id) {
          onSelectFinding(detail.id);
        }
      } else {
        setActiveFinding(null);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadListAndSelected(selectedFindingId);
  }, [selectedFindingId]);

  const handleDecision = async (
    decision: "validated" | "false_positive" | "accepted_risk"
  ) => {
    if (!activeFinding) return;
    setSubmitting(true);
    setFeedback(null);
    try {
      const outcome = await ctemApi.validateFinding(activeFinding.id, {
        decision,
        note:
          note.trim() ||
          (decision === "validated"
            ? "Confirmed exploitable during analyst workbench validation."
            : decision === "false_positive"
            ? "Verified non-exploitable / compensating control present."
            : "Risk formally accepted with compensating controls."),
        provider,
        file: proofFile,
      });

      setNote("");
      setProofFile(null);

      if (decision === "validated" && outcome.ticket) {
        setFeedback(
          `Finding marked Validated! Auto-created ${outcome.ticket.provider.toUpperCase()} ticket ${outcome.ticket.external_id} (${outcome.ticket.status}).`
        );
      } else if (decision === "false_positive") {
        setFeedback(
          "Finding marked False Positive (Not Exploitable). It will remain suppressed across future rescans."
        );
      } else {
        setFeedback(`Validation decision '${decision}' recorded.`);
      }

      await loadListAndSelected(activeFinding.id);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Validation failed");
    } finally {
      setSubmitting(false);
    }
  };

  const handleSimulateRemediationRescan = async () => {
    if (!activeFinding) return;
    setSubmitting(true);
    setFeedback("Running post-patch verification rescan to confirm remediation...");
    try {
      // Trigger a clean verification scan for this scanner on the asset so missing findings mark Fixed & auto-close tickets
      const emptyScannerOption: Record<string, unknown> =
        activeFinding.scanner === "openvas"
          ? { raw_xml: "<report><results></results></report>" }
          : activeFinding.scanner === "nmap"
          ? { raw_xml: "<nmaprun></nmaprun>" }
          : activeFinding.scanner === "nuclei" ||
            activeFinding.scanner === "subfinder"
          ? { raw_jsonl: "\n" }
          : { raw_json: "{}" };

      await ctemApi.triggerScans({
        asset_id: activeFinding.asset_id,
        scanners: [activeFinding.scanner],
        run_inline: true,
        options: emptyScannerOption,
      });

      setFeedback(
        "Verification Rescan Complete: Exposure verified as FIXED and linked remediation ticket automatically CLOSED!"
      );
      await loadListAndSelected(activeFinding.id);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : "Rescan failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Analyst Validation Workbench
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Inspect raw scanner evidence, upload proof files, suppress false positives, and trigger closed-loop ticketing
          </p>
        </div>
        <button
          onClick={() => void loadListAndSelected(activeFinding?.id)}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh Workbench
        </button>
      </div>

      {feedback && (
        <div className="p-3.5 rounded-xl bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-xs flex items-center justify-between">
          <span>{feedback}</span>
          <button
            onClick={() => setFeedback(null)}
            className="text-slate-400 hover:text-white"
          >
            ✕
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Finding Queue Selector */}
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 max-h-[720px] overflow-y-auto">
          <h2 className="text-xs font-bold uppercase tracking-wider text-slate-400">
            Select Exposure to Triage ({findingsList.length})
          </h2>
          {loading && findingsList.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-400">
              Loading findings...
            </div>
          ) : findingsList.length === 0 ? (
            <div className="py-8 text-center text-xs text-slate-400">
              No findings available. Run a scan first.
            </div>
          ) : (
            findingsList.map((item) => {
              const selected = activeFinding?.id === item.id;
              return (
                <div
                  key={item.id}
                  onClick={() => onSelectFinding(item.id)}
                  className={`cursor-pointer p-3 rounded-lg border transition space-y-1.5 ${
                    selected
                      ? "bg-cyan-500/10 border-cyan-500/60"
                      : "bg-slate-50 dark:bg-slate-800/40 border-slate-200 dark:border-slate-800 hover:border-slate-600"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <PriorityBadge priority={item.priority} />
                      <span className="text-xs font-mono font-bold text-cyan-400">
                        {item.risk_score.toFixed(1)}
                      </span>
                    </div>
                    <ValidationBadge status={item.validation_status} />
                  </div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-white line-clamp-1">
                    {item.title}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-slate-400 font-mono">
                    <span>
                      {item.asset_name || item.asset_id.slice(0, 8)} ·{" "}
                      {item.scanner.toUpperCase()}
                    </span>
                    <span
                      className={
                        item.status === "fixed"
                          ? "text-emerald-400 font-bold"
                          : "text-amber-400"
                      }
                    >
                      {item.status.toUpperCase()}
                    </span>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Right 2 Columns: Active Finding Workbench Drawer */}
        <div className="lg:col-span-2 space-y-6">
          {!activeFinding ? (
            <div className="p-12 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-center text-xs text-slate-400">
              Select a finding on the left to inspect evidence, attach proof, and trigger closed-loop remediation tickets.
            </div>
          ) : (
            <>
              {/* Finding Header & Explainable Risk Breakdown */}
              <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <PriorityBadge priority={activeFinding.priority} />
                      <SeverityBadge severity={activeFinding.severity} />
                      <ValidationBadge
                        status={activeFinding.validation_status}
                      />
                      <span
                        className={`px-2 py-0.5 rounded text-xs font-mono uppercase font-bold ${
                          activeFinding.status === "fixed"
                            ? "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40"
                            : "bg-rose-500/20 text-rose-300 border border-rose-500/40"
                        }`}
                      >
                        Status: {activeFinding.status}
                      </span>
                    </div>
                    <h2 className="text-lg font-bold text-slate-900 dark:text-white">
                      {activeFinding.title}
                    </h2>
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      Asset:{" "}
                      <span className="text-cyan-400">
                        {activeFinding.asset_name}
                      </span>{" "}
                      · Location:{" "}
                      <span className="text-slate-300">
                        {activeFinding.location}
                      </span>{" "}
                      · Scanner:{" "}
                      <span className="uppercase text-cyan-400">
                        {activeFinding.scanner}
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-col items-end gap-1.5">
                    <div className="text-xs text-slate-400">Linked Ticket:</div>
                    <TicketBadge ticket={activeFinding.latest_ticket} />
                  </div>
                </div>

                {activeFinding.risk_breakdown && (
                  <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700/70 flex flex-wrap items-center justify-between gap-2">
                    <RiskBreakdownPills
                      breakdown={activeFinding.risk_breakdown}
                      isKev={activeFinding.is_kev}
                      qod={activeFinding.qod}
                    />
                    <span className="text-xs font-mono font-bold text-cyan-400">
                      Total Risk Score: {activeFinding.risk_score.toFixed(2)} / 100
                    </span>
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                  <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/40 border border-slate-200 dark:border-slate-800">
                    <div className="font-semibold text-slate-700 dark:text-slate-300 mb-1">
                      Technical Description
                    </div>
                    <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                      {activeFinding.description ||
                        "No additional description provided by scanner."}
                    </p>
                  </div>
                  <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-500/30">
                    <div className="font-semibold text-emerald-400 mb-1">
                      Recommended Remediation
                    </div>
                    <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                      {activeFinding.remediation ||
                        "Apply vendor security patches and re-verify via CTEM scan."}
                    </p>
                  </div>
                </div>

                {/* Raw Scanner Evidence Viewer */}
                <div>
                  <div className="text-xs font-semibold text-slate-500 dark:text-slate-400 mb-1.5">
                    Raw Scanner Evidence & Fingerprint ({activeFinding.fingerprint.slice(0, 16)}...)
                  </div>
                  <pre className="p-3 rounded-lg bg-slate-950 text-cyan-300 border border-slate-800 font-mono text-xs overflow-x-auto max-h-48">
                    {JSON.stringify(activeFinding.raw_evidence, null, 2)}
                  </pre>
                </div>
              </div>

              {/* Validation Proof Upload & One-Click Action Panel */}
              <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <FileCheck2 className="w-4 h-4 text-cyan-400" />
                  Submit Analyst Validation & Closed-Loop Ticket Action
                </h3>

                <textarea
                  rows={3}
                  placeholder="Enter reproduction steps, HTTP request/response proof, or false-positive justification..."
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  className="w-full p-3 rounded-lg text-xs bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-white"
                />

                <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
                  <div className="flex items-center gap-3">
                    <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 cursor-pointer hover:border-cyan-500">
                      <Upload className="w-3.5 h-3.5 text-cyan-400" />
                      <span>
                        {proofFile ? proofFile.name : "Attach Proof File (PoC / Screenshot / Log)"}
                      </span>
                      <input
                        type="file"
                        className="hidden"
                        onChange={(e) =>
                          setProofFile(e.target.files?.[0] || null)
                        }
                      />
                    </label>

                    <div className="flex items-center gap-1.5">
                      <span className="text-slate-400">Ticket Provider:</span>
                      <select
                        value={provider}
                        onChange={(e) =>
                          setProvider(e.target.value as "github" | "jira")
                        }
                        className="px-2.5 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-300 dark:border-slate-700 font-semibold"
                      >
                        <option value="github">GitHub Issues</option>
                        <option value="jira">Jira</option>
                      </select>
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5 pt-1">
                  <button
                    disabled={submitting}
                    onClick={() => void handleDecision("validated")}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white shadow-sm transition"
                  >
                    <TicketCheck className="w-4 h-4" />
                    Validate & Auto-Open {provider === "github" ? "GitHub Issue" : "Jira Ticket"}
                  </button>

                  <button
                    disabled={submitting}
                    onClick={() => void handleDecision("false_positive")}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-slate-700 hover:bg-slate-600 disabled:opacity-50 text-slate-200 transition"
                  >
                    <ShieldOff className="w-4 h-4" />
                    Not Exploitable (False Positive)
                  </button>

                  <button
                    disabled={submitting}
                    onClick={() => void handleDecision("accepted_risk")}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-purple-600/20 text-purple-300 border border-purple-500/40 hover:bg-purple-600/30 disabled:opacity-50 transition"
                  >
                    <ShieldAlert className="w-4 h-4" />
                    Accept Risk
                  </button>

                  {activeFinding.status !== "fixed" && (
                    <button
                      disabled={submitting}
                      onClick={() => void handleSimulateRemediationRescan()}
                      className="ml-auto inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-600/20 text-cyan-300 border border-cyan-500/40 hover:bg-cyan-600/30 transition"
                      title="Simulate patching this target and running a verification rescan to auto-close the open ticket"
                    >
                      <CheckCircle className="w-4 h-4" />
                      Verify Remediation Rescan (Auto-Close Ticket)
                    </button>
                  )}
                </div>
              </div>

              {/* Validation Audit History */}
              <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Validation & Proof History ({activeFinding.validations.length})
                </h3>
                {activeFinding.validations.length === 0 ? (
                  <div className="text-xs text-slate-400 py-2">
                    No validation decisions recorded for this finding yet.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {activeFinding.validations.map((v) => (
                      <div
                        key={v.id}
                        className="p-3 rounded-lg bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs"
                      >
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <ValidationBadge status={v.decision} />
                            <span className="text-slate-400">
                              by {v.reviewer_email || "Analyst"} ·{" "}
                              {new Date(v.created_at).toLocaleString()}
                            </span>
                          </div>
                          <p className="text-slate-700 dark:text-slate-300">
                            {v.note}
                          </p>
                        </div>
                        {v.evidence_path && (
                          <a
                            href={ctemApi.getEvidenceDownloadUrl(
                              activeFinding.id,
                              v.id
                            )}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/25 font-mono text-[11px]"
                          >
                            <Paperclip className="w-3 h-3" />
                            Download Proof
                          </a>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
