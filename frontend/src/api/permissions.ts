export type ApprovalAction = "approve_once" | "always_allow" | "deny";

export interface DiscoverCandidate {
  package_id: string;
  title: string;
  developer: string;
  store_url: string;
}

export interface DiscoverResponse {
  status: string;
  query: string;
  candidates: DiscoverCandidate[];
}

export interface EvidenceAppMetadata {
  package_id: string;
  name: string;
  developer: string;
  store_url: string;
  version: string | null;
  last_updated: string | null;
  privacy_policy_url: string | null;
}

export interface EvidenceSourceRecord {
  id: string;
  name: string;
  url: string;
  retrieved_at: string;
  status: string;
  app_version: string | null;
  version_code: string | null;
  report_id: string | null;
  report_date: string | null;
  sha256: string | null;
  detail: string | null;
}

export interface EvidenceItem {
  type: string;
  value: string;
  evidence_class: string;
  verified: boolean;
  source_id: string;
  source_url: string;
  retrieved_at: string;
  app_version: string | null;
  caveat: string;
}

export interface MissingEvidenceItem {
  topic: string;
  reason: string;
  effect: string;
}

export interface EvidenceResponse {
  contract_version: string;
  app: EvidenceAppMetadata;
  sources: EvidenceSourceRecord[];
  evidence: EvidenceItem[];
  missing_evidence: MissingEvidenceItem[];
  warnings: string[];
  collected_at: string;
}

export interface AssessScanDecision {
  permission: string;
  decision: "ALLOW" | "DENY" | "REVIEW";
  reason: string;
  evidence_ids: string[];
  confidence: string;
  requires_user_approval: boolean;
  evidence_verified: boolean;
  enforcement_mode: string;
  android_os_enforced: boolean;
}

export interface ManifestObservation {
  android_permission: string;
  policy_category: string;
  evidence_id: string;
  observed_in_report: boolean;
  purpose_verified: boolean;
}

export interface AssessScanResponse {
  app_name?: string;
  package_name: string;
  decisions: AssessScanDecision[];
  summary: {
    ALLOW: number;
    REVIEW: number;
    DENY: number;
  };
  manifest_observations: ManifestObservation[];
  evidence_source: string;
  scan_authenticity_verified: boolean;
}

export interface ResolvePermissionRequest {
  app_id: string;
  app_name: string;
  permission: string;
  action: ApprovalAction;
  evidence_ids: string[];
  persist_policy: boolean;
  enforce_on_device: boolean;
  user_confirmed_permanent: boolean;
}

export interface ResolvePermissionResponse {
  status: "recorded" | "pending_backend";
  app_id: string;
  permission: string;
  action: ApprovalAction;
  updated_decision: "ALLOW" | "DENY" | "REVIEW";
  policy_persisted: boolean;
  android_os_enforced: boolean;
  enforcement_mode: "advisory_recommendation" | "os_enforced";
  reason: string;
  audit_event_id: string;
  timestamp: string;
}

const API_BASE_URL = "http://127.0.0.1:8000";

export async function discoverApps(query: string): Promise<DiscoverResponse> {
  const response = await fetch(`${API_BASE_URL}/api/discover`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(
      `App discovery failed (HTTP ${response.status})${detail ? `: ${detail}` : ""}`
    );
  }

  return (await response.json()) as DiscoverResponse;
}

export async function collectConfirmedEvidence(
  packageId: string,
  confirmed: boolean
): Promise<EvidenceResponse> {
  const response = await fetch(`${API_BASE_URL}/api/evidence`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package_id: packageId, confirmed }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(
      `Evidence collection failed (HTTP ${response.status})${detail ? `: ${detail}` : ""}`
    );
  }

  return (await response.json()) as EvidenceResponse;
}

export async function assessScan(
  packageId: string
): Promise<AssessScanResponse> {
  const response = await fetch(`${API_BASE_URL}/api/assess-scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ package_id: packageId }),
  });

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(
      `Scan assessment failed (HTTP ${response.status})${detail ? `: ${detail}` : ""}`
    );
  }

  return (await response.json()) as AssessScanResponse;
}

export async function resolvePermissionReview(
  payload: ResolvePermissionRequest
): Promise<ResolvePermissionResponse> {
  const response = await fetch(`${API_BASE_URL}/api/permissions/resolve`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (response.status === 404 || response.status === 405) {
    return {
      status: "pending_backend",
      app_id: payload.app_id,
      permission: payload.permission,
      action: payload.action,
      updated_decision: payload.action === "deny" ? "DENY" : "ALLOW",
      policy_persisted: false,
      android_os_enforced: false,
      enforcement_mode: "advisory_recommendation",
      reason:
        "Session-only UI selection recorded. Backend persistence endpoint (/api/permissions/resolve) is not active yet, so this choice is NOT saved across reloads.",
      audit_event_id: `session-unpersisted-${Date.now()}`,
      timestamp: new Date().toISOString(),
    };
  }

  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(
      `Failed to record permission decision (HTTP ${response.status})${
        detail ? `: ${detail}` : ""
      }`
    );
  }

  return (await response.json()) as ResolvePermissionResponse;
}