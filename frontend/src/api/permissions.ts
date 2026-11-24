export type ApprovalAction = "approve_once" | "always_allow" | "deny";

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
      policy_persisted: payload.persist_policy,
      android_os_enforced: false,
      enforcement_mode: "advisory_recommendation",
      reason:
        payload.action === "approve_once"
          ? "One-time access recorded locally in UI (awaiting POST /api/permissions/resolve endpoint)."
          : payload.action === "always_allow"
          ? "Permanent allow policy preference updated locally in UI (awaiting POST /api/permissions/resolve endpoint)."
          : "Permission denied locally in UI (awaiting POST /api/permissions/resolve endpoint).",
      audit_event_id: `local-preview-${Date.now()}`,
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