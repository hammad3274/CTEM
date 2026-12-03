export interface UserRead {
  id: string;
  email: string;
  role: "admin" | "analyst" | "viewer";
  is_active: boolean;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  user: UserRead;
}

export interface DashboardSummary {
  total_assets: number;
  active_exposures: number;
  p1_queue_count: number;
  p2_queue_count: number;
  p3_queue_count: number;
  p4_queue_count: number;
  kev_exposure_count: number;
  validated_count: number;
  false_positive_count: number;
  validation_rate_percent: number;
  fixed_count: number;
  open_tickets_count: number;
  closed_tickets_count: number;
  mttr_hours: number;
  by_severity: Record<string, number>;
  by_scanner: Record<string, number>;
}

export interface Asset {
  id: string;
  name: string;
  asset_type:
    | "web_url"
    | "host_ip"
    | "cidr"
    | "domain"
    | "container_image"
    | "git_repo";
  target: string;
  ports?: string | null;
  business_context: string[];
  enabled_scanners: string[];
  schedule_cron?: string | null;
  business_multiplier: number;
  created_at: string;
  updated_at: string;
}

export interface ScopeAllowlist {
  id: string;
  pattern: string;
  approved_by: string;
  authorization_ref: string;
  expires_at?: string | null;
  is_active: boolean;
  created_at: string;
}

export interface ScopeCheckResult {
  allowed: boolean;
  target: string;
  extracted_host: string;
  reason: string;
  matched_allowlist_id?: string | null;
  matched_pattern?: string | null;
}

export interface ScanJob {
  id: string;
  asset_id: string;
  asset_name?: string | null;
  asset_target?: string | null;
  scanner: string;
  status: "queued" | "running" | "completed" | "failed" | "blocked_by_scope";
  external_task_id?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  summary: {
    new?: number;
    updated?: number;
    reopened?: number;
    fixed?: number;
    discovered_assets?: number;
    logs?: string[];
  };
  error_message?: string | null;
  created_at: string;
}

export interface RiskBreakdown {
  base_cvss: number;
  epss_factor: number;
  business_multiplier: number;
  kev_boost: number;
  qod_weight: number;
  risk_score: number;
  priority: "P1" | "P2" | "P3" | "P4";
}

export interface Ticket {
  id: string;
  finding_id: string;
  finding_title?: string | null;
  asset_id?: string | null;
  asset_name?: string | null;
  severity?: "Critical" | "High" | "Medium" | "Low" | "Info" | null;
  priority?: "P1" | "P2" | "P3" | "P4" | null;
  risk_score?: number | null;
  provider: "github" | "jira";
  external_id: string;
  external_url: string;
  status: "open" | "closed";
  created_at: string;
  closed_at?: string | null;
}

export interface ValidationRecord {
  id: string;
  finding_id: string;
  reviewer_id?: string | null;
  reviewer_email?: string | null;
  decision: "validated" | "false_positive" | "accepted_risk";
  note: string;
  evidence_path?: string | null;
  created_at: string;
}

export interface Finding {
  id: string;
  asset_id: string;
  asset_name?: string | null;
  asset_target?: string | null;
  business_context: string[];
  scanner: string;
  fingerprint: string;
  title: string;
  description: string;
  remediation: string;
  severity: "Critical" | "High" | "Medium" | "Low" | "Info";
  cvss_score: number;
  cves: string[];
  qod: number;
  epss_score: number;
  is_kev: boolean;
  risk_score: number;
  priority: "P1" | "P2" | "P3" | "P4";
  status: "active" | "fixed" | "reopened";
  validation_status:
    | "unreviewed"
    | "validated"
    | "false_positive"
    | "accepted_risk";
  location: string;
  raw_evidence: Record<string, unknown>;
  risk_breakdown?: RiskBreakdown | null;
  latest_ticket?: Ticket | null;
  validations: ValidationRecord[];
  first_seen: string;
  last_seen: string;
}

export interface ExposureGroup {
  group_key: string;
  title: string;
  cves: string[];
  severity: "Critical" | "High" | "Medium" | "Low" | "Info";
  priority: "P1" | "P2" | "P3" | "P4";
  max_risk_score: number;
  max_cvss_score: number;
  max_epss_score: number;
  is_kev: boolean;
  affected_asset_count: number;
  finding_count: number;
  scanners: string[];
  risk_breakdown: RiskBreakdown;
  findings: Finding[];
}

export interface AuditLogEntry {
  id: string;
  actor_id?: string | null;
  action: string;
  resource_type: string;
  resource_id?: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface IntelCacheItem {
  cve_id: string;
  epss_score: number;
  epss_percentile: number;
  in_kev: boolean;
  kev_due_date?: string | null;
  updated_at: string;
}

export interface SchedulerStatus {
  status: string;
  intel_sync_cron: string;
  last_tick_at?: string | null;
  last_intel_sync_at?: string | null;
  scheduled_assets_count: number;
  scheduled_assets: Array<{
    asset_id: string;
    name: string;
    target: string;
    schedule_cron: string;
    enabled_scanners: string[];
  }>;
}

const API_BASE = import.meta.env.VITE_API_BASE_URL || "/api/v1";
const TOKEN_KEY = "ctem_jwt_token";

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function apiRequest<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (
    options.body &&
    !(options.body instanceof FormData) &&
    !headers.has("Content-Type")
  ) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 204) {
    return undefined as unknown as T;
  }

  if (!response.ok) {
    let errText = response.statusText;
    try {
      const errJson = await response.json();
      if (Array.isArray(errJson.detail)) {
        errText = errJson.detail
          .map((item: { msg?: string; loc?: string[] }) =>
            item.msg
              ? `${(item.loc || []).slice(-1)[0] || "input"}: ${item.msg}`
              : JSON.stringify(item)
          )
          .join("; ");
      } else if (typeof errJson.detail === "string") {
        errText = errJson.detail;
      } else {
        errText = JSON.stringify(errJson);
      }
    } catch {
      // ignore json parse failure
    }
    throw new Error(errText || `HTTP ${response.status}`);
  }

  return (await response.json()) as T;
}

export const ctemApi = {
  // Authentication & Users
  login: (email: string, password: string) =>
    apiRequest<TokenResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),
  getMe: () => apiRequest<UserRead>("/auth/me"),
  listUsers: () => apiRequest<UserRead[]>("/auth/users"),
  createUser: (payload: {
    email: string;
    password: string;
    role: string;
  }) =>
    apiRequest<UserRead>("/auth/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listAuditLogs: (limit = 100) =>
    apiRequest<AuditLogEntry[]>(`/auth/audit-logs?limit=${limit}`),

  // Dashboard
  getDashboardSummary: (assetId?: string) =>
    apiRequest<DashboardSummary>(
      assetId
        ? `/dashboard/summary?asset_id=${encodeURIComponent(assetId)}`
        : "/dashboard/summary"
    ),

  // Assets & Scope Guard
  listAssets: () => apiRequest<Asset[]>("/assets"),
  createAsset: (payload: {
    name: string;
    asset_type: string;
    target: string;
    ports?: string | null;
    business_context: string[];
    enabled_scanners: string[];
    schedule_cron?: string | null;
  }) =>
    apiRequest<Asset>("/assets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateAsset: (
    assetId: string,
    payload: Partial<{
      name: string;
      asset_type: string;
      target: string;
      ports: string | null;
      business_context: string[];
      enabled_scanners: string[];
      schedule_cron: string | null;
    }>
  ) =>
    apiRequest<Asset>(`/assets/${assetId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteAsset: (assetId: string) =>
    apiRequest<void>(`/assets/${assetId}`, { method: "DELETE" }),

  listScope: () => apiRequest<ScopeAllowlist[]>("/scope"),
  createScope: (payload: {
    pattern: string;
    approved_by: string;
    authorization_ref: string;
    expires_at?: string | null;
    is_active?: boolean;
  }) =>
    apiRequest<ScopeAllowlist>("/scope", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteScope: (scopeId: string) =>
    apiRequest<void>(`/scope/${scopeId}`, { method: "DELETE" }),
  checkScope: (target: string, asset_type?: string) =>
    apiRequest<ScopeCheckResult>("/scope/check", {
      method: "POST",
      body: JSON.stringify({ target, asset_type }),
    }),

  // Scans & Live WebSocket Streaming
  listScans: (assetId?: string) =>
    apiRequest<ScanJob[]>(
      assetId ? `/scans?asset_id=${assetId}` : "/scans"
    ),
  triggerScans: (payload: {
    asset_id: string;
    scanners?: string[];
    run_inline?: boolean;
    run_async?: boolean;
    options?: Record<string, unknown>;
  }) =>
    apiRequest<ScanJob[]>("/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getScanLogs: (jobId: string) =>
    apiRequest<{ job_id: string; status: string; logs: string[] }>(
      `/scans/${jobId}/logs`
    ),
  connectScanLogWebSocket: (
    jobId: string,
    onLine: (line: string, event: string) => void
  ): WebSocket => {
    const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsBase = import.meta.env.VITE_WS_BASE_URL || "/ws";
    const wsUrl = `${wsProto}//${window.location.host}${wsBase}/scans/${jobId}`;
    const ws = new WebSocket(wsUrl);
    ws.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (data.message && data.event !== "heartbeat") {
          onLine(String(data.message), String(data.event || "log"));
        }
      } catch {
        onLine(String(ev.data), "log");
      }
    };
    return ws;
  },

  // Findings, Risk Queue & Threat Intel
  listFindings: (params = "") =>
    apiRequest<Finding[]>(`/findings${params ? `?${params}` : ""}`),
  listGroupedFindings: (params = "") =>
    apiRequest<ExposureGroup[]>(
      `/findings/grouped${params ? `?${params}` : ""}`
    ),
  getFinding: (findingId: string) =>
    apiRequest<Finding>(`/findings/${findingId}`),
  validateFinding: async (
    findingId: string,
    payload: {
      decision: "validated" | "false_positive" | "accepted_risk";
      note: string;
      provider?: "github" | "jira";
      file?: File | null;
    }
  ) => {
    if (payload.file) {
      const formData = new FormData();
      formData.append("decision", payload.decision);
      formData.append("note", payload.note);
      if (payload.provider) {
        formData.append("provider", payload.provider);
      }
      formData.append("evidence", payload.file);
      return apiRequest<{
        finding_id: string;
        validation_status: string;
        validation: ValidationRecord;
        ticket?: Ticket | null;
      }>(`/findings/${findingId}/validate`, {
        method: "POST",
        body: formData,
      });
    }
    return apiRequest<{
      finding_id: string;
      validation_status: string;
      validation: ValidationRecord;
      ticket?: Ticket | null;
    }>(`/findings/${findingId}/validate`, {
      method: "POST",
      body: JSON.stringify({
        decision: payload.decision,
        note: payload.note,
        provider: payload.provider,
      }),
    });
  },
  getEvidenceDownloadUrl: (findingId: string, validationId: string) =>
    `${API_BASE}/findings/${findingId}/validations/${validationId}/evidence`,

  listIntelCache: () => apiRequest<IntelCacheItem[]>("/findings/intel/cache"),
  syncThreatIntel: () =>
    apiRequest<Record<string, unknown>>("/findings/intel/sync", {
      method: "POST",
    }),
  recalculateRisk: () =>
    apiRequest<{ status: string; findings_recalculated: number }>(
      "/findings/recalculate",
      { method: "POST" }
    ),

  // Closed-Loop Tickets & Scheduler
  listTickets: (status?: string) =>
    apiRequest<Ticket[]>(
      status ? `/tickets?status=${status}` : "/tickets"
    ),
  updateTicketStatus: (
    ticketId: string,
    status: "open" | "closed",
    comment?: string
  ) =>
    apiRequest<Ticket>(`/tickets/${ticketId}`, {
      method: "PATCH",
      body: JSON.stringify({ status, comment }),
    }),
  getSchedulerStatus: () =>
    apiRequest<SchedulerStatus>("/scheduler/status"),
  triggerSchedulerRunDue: (forceAll = true) =>
    apiRequest<Record<string, unknown>>(
      `/scheduler/run-due?force_all=${forceAll}&include_intel_sync=true`,
      { method: "POST" }
    ),
};
