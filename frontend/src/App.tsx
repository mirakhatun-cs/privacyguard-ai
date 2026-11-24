import { useState } from "react";
import { runAuthorizedHybridInference, type HybridAuditResult } from "./firebase/hybridAI";
import {
  resolvePermissionReview,
  type ApprovalAction,
  type ResolvePermissionResponse,
} from "./api/permissions";

interface PolicyDecision {
  permission: string;
  decision: "ALLOW" | "DENY" | "REVIEW";
  reason: string;
  evidence_ids: string[];
  confidence: string;
  requires_user_approval: boolean;
  resolutionMeta?: {
    action: ApprovalAction;
    policyPersisted: boolean;
    androidOsEnforced: boolean;
    enforcementMode: "advisory_recommendation" | "os_enforced";
    auditEventId: string;
  };
}

interface EvaluationResponse {
  app_name: string;
  app_category: string;
  cloud_processing_allowed: boolean;
  protection_level: string;
  decisions: PolicyDecision[];
}

interface SampleApp {
  id: string;
  name: string;
  category: string;
  permissions: string[];
  justified_map: Record<string, boolean | null>;
  evidence_map: Record<string, string[]>;
  staticFindings: string;
}

interface PendingPermanentModal {
  permission: string;
  evidenceIds: string[];
}

interface StatusBanner {
  type: "success" | "warning" | "error";
  title: string;
  message: string;
}

const SAMPLE_APPS: SampleApp[] = [
  {
    id: "mindful-pulse",
    name: "MindfulPulse - CBT & Mood Tracker",
    category: "Mental Health & Therapy",
    permissions: ["health_data", "location", "contacts", "notifications"],
    justified_map: {
      health_data: true,
      location: false,
      contacts: false,
      notifications: true,
    },
    evidence_map: {
      health_data: ["mobsf-manifest-01"],
      location: ["tracker-sdk-branch-04"],
      contacts: ["ad-network-leak-07"],
      notifications: ["reminder-service-02"],
    },
    staticFindings:
      "APK uses third-party analytics SDKs transmitting fine GPS coordinates and contact hashes alongside encrypted PHQ-9 mood logs.",
  },
  {
    id: "telecare-rx",
    name: "TeleCare Rx - Virtual Clinic",
    category: "Telehealth & Prescription",
    permissions: ["camera", "microphone", "health_data", "storage"],
    justified_map: {
      camera: true,
      microphone: true,
      health_data: true,
      storage: null,
    },
    evidence_map: {
      camera: ["webrtc-video-visit-01"],
      microphone: ["webrtc-audio-visit-02"],
      health_data: ["fhir-chart-sync-03"],
      storage: [],
    },
    staticFindings:
      "WebRTC video consultation modules verified; requests broad external storage read/write without scoped media justification.",
  },
  {
    id: "cycle-sync",
    name: "CycleSync - Reproductive Health Log",
    category: "Reproductive & Wellness",
    permissions: ["health_data", "location", "camera"],
    justified_map: {
      health_data: true,
      location: false,
      camera: false,
    },
    evidence_map: {
      health_data: ["local-room-db-01"],
      location: ["bg-geofence-09"],
      camera: [],
    },
    staticFindings:
      "Background geofencing service active even when app is closed; menstrual cycle logs stored locally unless cloud sync is toggled.",
  },
];

const DEFAULT_PREFERENCES: Record<string, string> = {
  camera: "allow_when_necessary",
  microphone: "allow_when_necessary",
  location: "always_deny",
  contacts: "always_deny",
  health_data: "ask_first",
  storage: "ask_first",
  notifications: "allow_when_necessary",
};

export default function App() {
  const [selectedAppId, setSelectedAppId] = useState<string>(SAMPLE_APPS[0].id);
  const [cloudAuthorized, setCloudAuthorized] = useState<boolean>(false);
  const [preferences, setPreferences] = useState<Record<string, string>>(DEFAULT_PREFERENCES);
  const [evaluation, setEvaluation] = useState<EvaluationResponse | null>(null);
  const [aiAudit, setAiAudit] = useState<HybridAuditResult | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [resolvingPermission, setResolvingPermission] = useState<string | null>(null);
  const [permanentModal, setPermanentModal] = useState<PendingPermanentModal | null>(null);
  const [banner, setBanner] = useState<StatusBanner | null>(null);

  const selectedApp = SAMPLE_APPS.find((a) => a.id === selectedAppId) || SAMPLE_APPS[0];

  const handleRunAudit = async () => {
    setLoading(true);
    setBanner(null);
    setAiAudit(null);

    try {
      const response = await fetch("http://127.0.0.1:8000/api/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          app_name: selectedApp.name,
          app_category: selectedApp.category,
          permissions: selectedApp.permissions,
          justified_map: selectedApp.justified_map,
          evidence_map: selectedApp.evidence_map,
          user_policy: {
            protection_level: "balanced",
            cloud_processing_allowed: cloudAuthorized,
            permission_preferences: preferences,
          },
        }),
      });

      if (!response.ok) {
        throw new Error(`Policy Engine API error (HTTP ${response.status})`);
      }

      const policyData: EvaluationResponse = await response.json();
      setEvaluation(policyData);

      const summaryPrompt = [
        `You are PrivacyGuard AI, an autonomous Android mobile health privacy auditor.`,
        `App: ${policyData.app_name} (${policyData.app_category}).`,
        `Static Audit Context: ${selectedApp.staticFindings}`,
        `Policy Engine Decisions:`,
        ...policyData.decisions.map(
          (d) => `- ${d.permission.toUpperCase()}: ${d.decision} (${d.reason})`
        ),
        `Provide a concise 3-sentence patient-friendly risk briefing explaining what was blocked, what requires approval, and why.`,
      ].join("\n");

      const hybridResult = await runAuthorizedHybridInference(
        summaryPrompt,
        policyData.cloud_processing_allowed
      );
      setAiAudit(hybridResult);
    } catch (err) {
      setBanner({
        type: "error",
        title: "Audit Execution Failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setLoading(false);
    }
  };

  const executeApprovalAction = async (
    permission: string,
    action: ApprovalAction,
    evidenceIds: string[],
    userConfirmedPermanent: boolean
  ) => {
    setResolvingPermission(permission);
    setBanner(null);

    const persistPolicy = action === "always_allow";

    try {
      const res: ResolvePermissionResponse = await resolvePermissionReview({
        app_id: selectedApp.id,
        app_name: selectedApp.name,
        permission,
        action,
        evidence_ids: evidenceIds,
        persist_policy: persistPolicy,
        enforce_on_device: false,
        user_confirmed_permanent: userConfirmedPermanent,
      });

      if (action === "always_allow") {
        setPreferences((prev) => ({
          ...prev,
          [permission]: "always_allow",
        }));
      }

      setEvaluation((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          decisions: prev.decisions.map((item) =>
            item.permission === permission
              ? {
                  ...item,
                  decision: res.updated_decision,
                  reason: res.reason,
                  requires_user_approval: res.updated_decision === "REVIEW",
                  resolutionMeta: {
                    action: res.action,
                    policyPersisted: res.policy_persisted,
                    androidOsEnforced: res.android_os_enforced,
                    enforcementMode: res.enforcement_mode,
                    auditEventId: res.audit_event_id,
                  },
                }
              : item
          ),
        };
      });

      const actionLabel =
        action === "approve_once"
          ? "Approved Once"
          : action === "always_allow"
          ? "Always Allow Saved"
          : "Denied";

      const enforcementNote = res.android_os_enforced
        ? "Android OS permission state was updated."
        : "Recorded as an agent policy recommendation only - Android OS runtime permissions were NOT modified on a physical device.";

      if (res.status === "pending_backend") {
        setBanner({
          type: "warning",
          title: `${actionLabel}: ${permission} (UI Preview Mode)`,
          message: `${res.reason} ${enforcementNote}`,
        });
      } else {
        setBanner({
          type: "success",
          title: `${actionLabel}: ${permission} (Event ${res.audit_event_id})`,
          message: `${res.reason} ${enforcementNote}`,
        });
      }
    } catch (err) {
      setBanner({
        type: "error",
        title: `Could Not Update "${permission}"`,
        message:
          err instanceof Error
            ? err.message
            : "An unexpected error occurred while saving your decision.",
      });
    } finally {
      setResolvingPermission(null);
    }
  };

  const handleReviewButtonClick = (
    item: PolicyDecision,
    action: ApprovalAction
  ) => {
    if (action === "always_allow") {
      setPermanentModal({
        permission: item.permission,
        evidenceIds: item.evidence_ids,
      });
      return;
    }
    void executeApprovalAction(item.permission, action, item.evidence_ids, false);
  };

  const handleConfirmPermanentAllow = () => {
    if (!permanentModal) return;
    const { permission, evidenceIds } = permanentModal;
    setPermanentModal(null);
    void executeApprovalAction(permission, "always_allow", evidenceIds, true);
  };

  const badgeStyle = (decision: string): React.CSSProperties => {
    if (decision === "ALLOW")
      return {
        background: "#dcfce7",
        color: "#166534",
        padding: "2px 8px",
        borderRadius: "6px",
        fontWeight: 700,
        fontSize: "0.75rem",
      };
    if (decision === "DENY")
      return {
        background: "#fee2e2",
        color: "#991b1b",
        padding: "2px 8px",
        borderRadius: "6px",
        fontWeight: 700,
        fontSize: "0.75rem",
      };
    return {
      background: "#fef3c7",
      color: "#92400e",
      padding: "2px 8px",
      borderRadius: "6px",
      fontWeight: 700,
      fontSize: "0.75rem",
    };
  };

  const bannerColors = (type: StatusBanner["type"]): React.CSSProperties => {
    if (type === "success") {
      return {
        background: "#f0fdf4",
        border: "1px solid #22c55e",
        color: "#14532d",
      };
    }
    if (type === "warning") {
      return {
        background: "#fffbeb",
        border: "1px solid #f59e0b",
        color: "#78350f",
      };
    }
    return {
      background: "#fef2f2",
      border: "1px solid #ef4444",
      color: "#991b1b",
    };
  };

  return (
    <div
      style={{
        maxWidth: "1020px",
        margin: "0 auto",
        padding: "2rem 1.25rem",
        fontFamily: "system-ui, -apple-system, sans-serif",
        color: "#0f172a",
      }}
    >
      {/* Header */}
      <header
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderBottom: "1px solid #e2e8f0",
          paddingBottom: "1rem",
          marginBottom: "1.25rem",
          flexWrap: "wrap",
          gap: "0.75rem",
        }}
      >
        <div>
          <h1 style={{ margin: 0, fontSize: "1.6rem", fontWeight: 800 }}>
            PrivacyGuard AI
          </h1>
          <p style={{ margin: "0.25rem 0 0", color: "#475569", fontSize: "0.9rem" }}>
            Autonomous Health-App Privacy Agent - Policy Engine + Firebase Hybrid AI
          </p>
        </div>
        <span
          style={{
            padding: "0.35rem 0.75rem",
            borderRadius: "999px",
            fontSize: "0.8rem",
            fontWeight: 700,
            background: cloudAuthorized ? "#fef3c7" : "#dcfce7",
            color: cloudAuthorized ? "#92400e" : "#166534",
            border: `1px solid ${cloudAuthorized ? "#f59e0b" : "#22c55e"}`,
          }}
        >
          {cloudAuthorized
            ? "Hybrid Mode: Cloud Fallback Authorized"
            : "Zero-Leak Mode: Strict On-Device Gemini Nano"}
        </span>
      </header>

      {/* Advisory vs OS Enforcement Boundary Notice */}
      <div
        style={{
          padding: "0.75rem 1rem",
          borderRadius: "8px",
          background: "#f8fafc",
          border: "1px solid #cbd5e1",
          marginBottom: "1.25rem",
          fontSize: "0.84rem",
          color: "#334155",
          display: "flex",
          alignItems: "center",
          gap: "0.6rem",
        }}
      >
        <span
          style={{
            background: "#e2e8f0",
            color: "#1e293b",
            fontWeight: 700,
            fontSize: "0.72rem",
            padding: "2px 8px",
            borderRadius: "4px",
            whiteSpace: "nowrap",
          }}
        >
          ADVISORY POLICY LAYER
        </span>
        <span>
          Decisions made in this console update your <strong>PrivacyGuard AI policy recommendations</strong>. Actual Android OS permission toggles are only changed when synced with an enrolled Android device enforcer.
        </span>
      </div>

      {/* Controls Grid */}
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))",
          gap: "1.25rem",
          marginBottom: "1.5rem",
        }}
      >
        {/* Target App Card */}
        <section
          style={{
            border: "1px solid #cbd5e1",
            borderRadius: "10px",
            padding: "1.15rem",
            background: "#ffffff",
          }}
        >
          <h2 style={{ margin: "0 0 0.75rem", fontSize: "1.05rem" }}>
            1. Target Android Health App
          </h2>
          <select
            value={selectedAppId}
            onChange={(e) => setSelectedAppId(e.target.value)}
            style={{
              width: "100%",
              padding: "0.5rem",
              borderRadius: "6px",
              border: "1px solid #94a3b8",
              marginBottom: "0.75rem",
              fontSize: "0.9rem",
            }}
          >
            {SAMPLE_APPS.map((app) => (
              <option key={app.id} value={app.id}>
                {app.name}
              </option>
            ))}
          </select>
          <p style={{ margin: "0 0 0.5rem", fontSize: "0.82rem", color: "#334155" }}>
            <strong>Category:</strong> {selectedApp.category}
          </p>
          <p style={{ margin: "0 0 0.75rem", fontSize: "0.82rem", color: "#334155" }}>
            <strong>Static Scan Note:</strong> {selectedApp.staticFindings}
          </p>
          <div style={{ fontSize: "0.8rem", color: "#475569" }}>
            <strong>Requested Permissions:</strong>{" "}
            {selectedApp.permissions.join(", ")}
          </div>
        </section>

        {/* User Privacy Policy Card */}
        <section
          style={{
            border: "1px solid #cbd5e1",
            borderRadius: "10px",
            padding: "1.15rem",
            background: "#ffffff",
          }}
        >
          <h2 style={{ margin: "0 0 0.75rem", fontSize: "1.05rem" }}>
            2. User Privacy Policy & Routing
          </h2>

          <label
            style={{
              display: "flex",
              alignItems: "flex-start",
              gap: "0.5rem",
              padding: "0.6rem",
              borderRadius: "8px",
              background: "#f8fafc",
              border: "1px solid #e2e8f0",
              cursor: "pointer",
              marginBottom: "0.85rem",
            }}
          >
            <input
              type="checkbox"
              checked={cloudAuthorized}
              onChange={(e) => setCloudAuthorized(e.target.checked)}
              style={{ marginTop: "0.2rem" }}
            />
            <span style={{ fontSize: "0.84rem", lineHeight: 1.35 }}>
              <strong>Authorize Cloud Fallback (cloud_processing_allowed)</strong>
              <br />
              <span style={{ color: "#64748b" }}>
                Off by default. Sensitive health logs stay 100% on-device via Gemini Nano unless checked.
              </span>
            </span>
          </label>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: "0.45rem",
              fontSize: "0.8rem",
            }}
          >
            {["location", "contacts", "health_data", "camera"].map((perm) => (
              <div key={perm} style={{ display: "flex", flexDirection: "column" }}>
                <label
                  style={{
                    fontWeight: 600,
                    marginBottom: "2px",
                    textTransform: "capitalize",
                  }}
                >
                  {perm.replace("_", " ")}
                </label>
                <select
                  value={preferences[perm]}
                  onChange={(e) =>
                    setPreferences({ ...preferences, [perm]: e.target.value })
                  }
                  style={{
                    padding: "0.3rem",
                    borderRadius: "4px",
                    border: "1px solid #cbd5e1",
                    fontSize: "0.78rem",
                  }}
                >
                  <option value="always_deny">Always Deny</option>
                  <option value="ask_first">Ask First</option>
                  <option value="allow_when_necessary">Allow When Necessary</option>
                  <option value="always_allow">Always Allow</option>
                </select>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Run Audit CTA */}
      <button
        onClick={handleRunAudit}
        disabled={loading}
        style={{
          width: "100%",
          padding: "0.85rem",
          borderRadius: "8px",
          border: "none",
          background: loading ? "#94a3b8" : "#0f172a",
          color: "#ffffff",
          fontWeight: 700,
          fontSize: "1rem",
          cursor: loading ? "not-allowed" : "pointer",
          marginBottom: "1.25rem",
        }}
      >
        {loading
          ? "Running Deterministic Policy Engine + Hybrid AI Briefing..."
          : "Run PrivacyGuard Autonomous Audit"}
      </button>

      {/* User-Friendly Feedback Banner */}
      {banner && (
        <div
          role="status"
          style={{
            ...bannerColors(banner.type),
            padding: "0.85rem 1rem",
            borderRadius: "8px",
            marginBottom: "1.25rem",
            fontSize: "0.88rem",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "flex-start",
            gap: "1rem",
          }}
        >
          <div>
            <div style={{ fontWeight: 700, marginBottom: "0.2rem" }}>
              {banner.title}
            </div>
            <div>{banner.message}</div>
          </div>
          <button
            onClick={() => setBanner(null)}
            aria-label="Dismiss notification"
            style={{
              background: "transparent",
              border: "none",
              fontWeight: 700,
              cursor: "pointer",
              color: "inherit",
              fontSize: "1rem",
              lineHeight: 1,
            }}
          >
            x
          </button>
        </div>
      )}

      {/* Results Section */}
      {evaluation && (
        <div style={{ display: "grid", gap: "1.25rem" }}>
          {/* Hybrid AI Briefing */}
          <section
            style={{
              border: "1px solid #93c5fd",
              borderRadius: "10px",
              padding: "1.15rem",
              background: "#eff6ff",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "0.5rem",
                marginBottom: "0.5rem",
              }}
            >
              <h3 style={{ margin: 0, fontSize: "1rem", color: "#1e3a8a" }}>
                3. Hybrid AI Privacy Briefing
              </h3>
              {aiAudit && (
                <span
                  style={{
                    fontSize: "0.78rem",
                    fontWeight: 700,
                    padding: "3px 10px",
                    borderRadius: "999px",
                    background: "#dbeafe",
                    color: "#1e40af",
                  }}
                >
                  Source: {aiAudit.inferenceSource.toUpperCase()} -{" "}
                  {aiAudit.latencyMs} ms
                </span>
              )}
            </div>
            {aiAudit ? (
              <p
                style={{
                  margin: 0,
                  fontSize: "0.92rem",
                  lineHeight: 1.55,
                  color: "#1e293b",
                }}
              >
                {aiAudit.text}
              </p>
            ) : (
              <p style={{ margin: 0, fontSize: "0.88rem", color: "#475569" }}>
                Generating on-device privacy explanation via Gemini Nano...
              </p>
            )}
          </section>

          {/* Deterministic Policy Engine Table */}
          <section
            style={{
              border: "1px solid #cbd5e1",
              borderRadius: "10px",
              padding: "1.15rem",
              background: "#ffffff",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "0.5rem",
                marginBottom: "0.75rem",
              }}
            >
              <h3 style={{ margin: 0, fontSize: "1rem" }}>
                4. Deterministic Policy Engine Audit ({evaluation.app_name})
              </h3>
              <span style={{ fontSize: "0.78rem", color: "#64748b" }}>
                Approve/Deny actions record policy decisions (no direct OS mutation)
              </span>
            </div>

            <div style={{ overflowX: "auto" }}>
              <table
                style={{
                  width: "100%",
                  borderCollapse: "collapse",
                  fontSize: "0.86rem",
                }}
              >
                <thead>
                  <tr
                    style={{
                      borderBottom: "2px solid #e2e8f0",
                      textAlign: "left",
                    }}
                  >
                    <th style={{ padding: "0.5rem" }}>Permission</th>
                    <th style={{ padding: "0.5rem" }}>Decision</th>
                    <th style={{ padding: "0.5rem" }}>Enforcement State</th>
                    <th style={{ padding: "0.5rem" }}>Evidence</th>
                    <th style={{ padding: "0.5rem" }}>Policy Rationale & User Action</th>
                  </tr>
                </thead>
                <tbody>
                  {evaluation.decisions.map((item) => {
                    const isBusy = resolvingPermission === item.permission;
                    return (
                      <tr
                        key={item.permission}
                        style={{ borderBottom: "1px solid #f1f5f9" }}
                      >
                        <td style={{ padding: "0.65rem 0.5rem", fontWeight: 600 }}>
                          {item.permission}
                        </td>
                        <td style={{ padding: "0.65rem 0.5rem" }}>
                          <span style={badgeStyle(item.decision)}>
                            {item.decision}
                          </span>
                        </td>
                        <td style={{ padding: "0.65rem 0.5rem" }}>
                          {item.resolutionMeta ? (
                            <span
                              style={{
                                display: "inline-block",
                                fontSize: "0.72rem",
                                fontWeight: 600,
                                padding: "2px 7px",
                                borderRadius: "4px",
                                background: item.resolutionMeta.androidOsEnforced
                                  ? "#dbeafe"
                                  : "#f1f5f9",
                                color: item.resolutionMeta.androidOsEnforced
                                  ? "#1e40af"
                                  : "#475569",
                                border: "1px solid #cbd5e1",
                              }}
                            >
                              {item.resolutionMeta.androidOsEnforced
                                ? "Android OS Enforced"
                                : item.resolutionMeta.policyPersisted
                                ? "Policy Recommendation (Saved)"
                                : "Policy Recommendation (One-Time)"}
                            </span>
                          ) : (
                            <span
                              style={{
                                fontSize: "0.74rem",
                                color: "#64748b",
                              }}
                            >
                              {item.decision === "REVIEW"
                                ? "Awaiting User Input"
                                : "Policy Recommendation"}
                            </span>
                          )}
                        </td>
                        <td
                          style={{
                            padding: "0.65rem 0.5rem",
                            color: "#64748b",
                            fontFamily: "monospace",
                            fontSize: "0.78rem",
                          }}
                        >
                          {item.evidence_ids.length > 0
                            ? item.evidence_ids.join(", ")
                            : "none"}
                        </td>
                        <td
                          style={{
                            padding: "0.65rem 0.5rem",
                            color: "#334155",
                          }}
                        >
                          <div>{item.reason}</div>

                          {item.decision === "REVIEW" && (
                            <div
                              style={{
                                display: "flex",
                                flexWrap: "wrap",
                                gap: "0.45rem",
                                marginTop: "0.55rem",
                              }}
                            >
                              <button
                                onClick={() =>
                                  handleReviewButtonClick(item, "approve_once")
                                }
                                disabled={isBusy}
                                style={{
                                  padding: "0.32rem 0.65rem",
                                  borderRadius: "6px",
                                  border: "1px solid #16a34a",
                                  background: "#f0fdf4",
                                  color: "#166534",
                                  fontWeight: 600,
                                  fontSize: "0.78rem",
                                  cursor: isBusy ? "not-allowed" : "pointer",
                                }}
                              >
                                Approve Once
                              </button>
                              <button
                                onClick={() =>
                                  handleReviewButtonClick(item, "always_allow")
                                }
                                disabled={isBusy}
                                style={{
                                  padding: "0.32rem 0.65rem",
                                  borderRadius: "6px",
                                  border: "1px solid #1d4ed8",
                                  background: "#eff6ff",
                                  color: "#1e40af",
                                  fontWeight: 600,
                                  fontSize: "0.78rem",
                                  cursor: isBusy ? "not-allowed" : "pointer",
                                }}
                              >
                                Always Allow
                              </button>
                              <button
                                onClick={() =>
                                  handleReviewButtonClick(item, "deny")
                                }
                                disabled={isBusy}
                                style={{
                                  padding: "0.32rem 0.65rem",
                                  borderRadius: "6px",
                                  border: "1px solid #dc2626",
                                  background: "#fef2f2",
                                  color: "#991b1b",
                                  fontWeight: 600,
                                  fontSize: "0.78rem",
                                  cursor: isBusy ? "not-allowed" : "pointer",
                                }}
                              >
                                Deny
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* Permanent Allow Confirmation Dialog */}
      {permanentModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="permanent-allow-title"
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(15, 23, 42, 0.55)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "1rem",
            zIndex: 50,
          }}
        >
          <div
            style={{
              background: "#ffffff",
              borderRadius: "12px",
              maxWidth: "460px",
              width: "100%",
              padding: "1.4rem",
              boxShadow: "0 20px 25px -5px rgba(0, 0, 0, 0.2)",
              border: "1px solid #cbd5e1",
            }}
          >
            <h3
              id="permanent-allow-title"
              style={{ margin: "0 0 0.6rem", fontSize: "1.1rem", color: "#0f172a" }}
            >
              Permanently Allow "{permanentModal.permission}"?
            </h3>
            <p
              style={{
                margin: "0 0 0.75rem",
                fontSize: "0.88rem",
                lineHeight: 1.5,
                color: "#334155",
              }}
            >
              Setting <strong>{permanentModal.permission}</strong> to{" "}
              <strong>Always Allow</strong> updates your persistent privacy policy
              so future scans automatically authorize this permission without
              prompting you first.
            </p>
            <div
              style={{
                padding: "0.65rem 0.8rem",
                borderRadius: "6px",
                background: "#fffbeb",
                border: "1px solid #f59e0b",
                color: "#78350f",
                fontSize: "0.8rem",
                marginBottom: "1.1rem",
              }}
            >
              <strong>Note:</strong> This saves a permanent policy recommendation in
              PrivacyGuard AI. It does not automatically grant Android system
              permissions on your phone unless an Android device enforcer is active.
            </div>
            <div
              style={{
                display: "flex",
                justifyContent: "flex-end",
                gap: "0.6rem",
              }}
            >
              <button
                onClick={() => setPermanentModal(null)}
                style={{
                  padding: "0.5rem 0.9rem",
                  borderRadius: "6px",
                  border: "1px solid #cbd5e1",
                  background: "#ffffff",
                  color: "#334155",
                  fontWeight: 600,
                  fontSize: "0.85rem",
                  cursor: "pointer",
                }}
              >
                Cancel
              </button>
              <button
                onClick={handleConfirmPermanentAllow}
                style={{
                  padding: "0.5rem 0.95rem",
                  borderRadius: "6px",
                  border: "none",
                  background: "#1d4ed8",
                  color: "#ffffff",
                  fontWeight: 700,
                  fontSize: "0.85rem",
                  cursor: "pointer",
                }}
              >
                Confirm Always Allow
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}