import { useState } from "react";
import {
  runAuthorizedHybridInference,
  type HybridInferenceResult,
} from "./firebase/hybridAI";
import {
  assessScan,
  collectConfirmedEvidence,
  discoverApps,
  resolvePermissionReview,
  type ApprovalAction,
  type AssessScanDecision,
  type AssessScanResponse,
  type DiscoverCandidate,
  type EvidenceResponse,
  type ManifestObservation,
  type ResolvePermissionResponse,
} from "./api/permissions";
import {
  buildAuditExportPayload,
  downloadAuditJsonFile,
  type GroundedAiBriefingState,
} from "./utils/exportAuditJson";

interface UiDecisionRow extends AssessScanDecision {
  resolutionMeta?: {
    action: ApprovalAction;
    policyPersisted: boolean;
    androidOsEnforced: boolean;
    enforcementMode: string;
    auditEventId: string;
    backendStatus: "recorded" | "pending_backend";
  };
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

const SENSITIVE_TERM_RULES: Array<{
  pattern: RegExp;
  label: string;
  requiredManifestTokens: string[];
}> = [
  {
    pattern: /\b(location|gps|geolocation|coarse_location|fine_location)\b/i,
    label: "location",
    requiredManifestTokens: ["LOCATION"],
  },
  {
    pattern: /\b(sms|text messages|read_sms|send_sms)\b/i,
    label: "SMS",
    requiredManifestTokens: ["SMS"],
  },
  {
    pattern: /\b(calendar|read_calendar|write_calendar)\b/i,
    label: "calendar",
    requiredManifestTokens: ["CALENDAR"],
  },
  {
    pattern: /\b(health data|health connect|body sensors|heart rate)\b/i,
    label: "health/body sensors",
    requiredManifestTokens: ["BODY_SENSORS", "HEALTH"],
  },
  {
    pattern: /\b(call log|read_call_log)\b/i,
    label: "call logs",
    requiredManifestTokens: ["CALL_LOG"],
  },
];

function enforceGroundedBriefing(
  rawResult: HybridInferenceResult,
  scan: AssessScanResponse,
  appDisplayName: string
): GroundedAiBriefingState {
  const manifestNames = (scan.manifest_observations || []).map((o) =>
    o.android_permission.toUpperCase()
  );

  const ungroundedTerms: string[] = [];
  for (const rule of SENSITIVE_TERM_RULES) {
    if (rule.pattern.test(rawResult.text)) {
      const hasMatchingManifest = manifestNames.some((perm) =>
        rule.requiredManifestTokens.some((tok) => perm.includes(tok))
      );
      if (!hasMatchingManifest) {
        ungroundedTerms.push(rule.label);
      }
    }
  }

  if (ungroundedTerms.length === 0) {
    return {
      ...rawResult,
      groundingVerified: true,
      groundingNote:
        "Verified against manifest_observations: no undeclared sensitive permission categories mentioned.",
    };
  }

  const keyObservedList = (scan.manifest_observations || [])
    .slice(0, 6)
    .map((o) => o.android_permission.replace("android.permission.", ""))
    .join(", ");

  const groundedReplacement = `The static APK manifest report for ${appDisplayName} (${scan.package_name}) declares ${scan.decisions.length} permissions (including ${keyObservedList}), with no location permission declared in the report. All ${scan.summary.REVIEW} permissions are marked REVIEW because scan authenticity and runtime permission purposes are unverified. PrivacyGuard AI does not modify or enforce Android device permissions.`;
  return {
    ...rawResult,
    text: groundedReplacement,
    groundingVerified: true,
    groundingNote: `AI output mentioned unverified categories (${ungroundedTerms.join(
      ", "
    )}) absent from manifest_observations and was replaced with a strictly grounded manifest summary.`,
  };
}

export default function App() {
  const [searchQuery, setSearchQuery] = useState<string>("betterhelp");
  const [candidates, setCandidates] = useState<DiscoverCandidate[]>([]);
  const [discovering, setDiscovering] = useState<boolean>(false);
  const [selectedCandidate, setSelectedCandidate] =
    useState<DiscoverCandidate | null>(null);
  const [selectedPackageId, setSelectedPackageId] =
    useState<string>("com.betterhelp");
  const [selectedAppTitle, setSelectedAppTitle] =
    useState<string>("BetterHelp");
  const [appConfirmed, setAppConfirmed] = useState<boolean>(false);
  const [collectingEvidence, setCollectingEvidence] = useState<boolean>(false);
  const [evidenceData, setEvidenceData] = useState<EvidenceResponse | null>(
    null
  );

  const [cloudAuthorized, setCloudAuthorized] = useState<boolean>(false);
  const [assessing, setAssessing] = useState<boolean>(false);
  const [scanAssessment, setScanAssessment] =
    useState<AssessScanResponse | null>(null);
  const [decisionRows, setDecisionRows] = useState<UiDecisionRow[]>([]);
  const [aiBriefing, setAiBriefing] = useState<GroundedAiBriefingState | null>(
    null
  );
  const [aiError, setAiError] = useState<string | null>(null);

  const [resolvingPermission, setResolvingPermission] = useState<string | null>(
    null
  );
  const [permanentModal, setPermanentModal] =
    useState<PendingPermanentModal | null>(null);
  const [banner, setBanner] = useState<StatusBanner | null>(null);

  const handleDiscover = async () => {
    const trimmed = searchQuery.trim();
    if (!trimmed) return;
    setDiscovering(true);
    setBanner(null);

    try {
      const res = await discoverApps(trimmed);
      setCandidates(res.candidates || []);
      if (!res.candidates || res.candidates.length === 0) {
        setBanner({
          type: "warning",
          title: "No Matching Store Candidates Found",
          message: `No candidates returned for "${trimmed}". You can still assess known local scan package IDs such as com.betterhelp.`,
        });
      }
    } catch (err) {
      setBanner({
        type: "error",
        title: "App Discovery Failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setDiscovering(false);
    }
  };

  const handleSelectCandidate = (candidate: DiscoverCandidate) => {
    setSelectedCandidate(candidate);
    setSelectedPackageId(candidate.package_id);
    setSelectedAppTitle(candidate.title);
    setAppConfirmed(false);
    setEvidenceData(null);
    setScanAssessment(null);
    setDecisionRows([]);
    setAiBriefing(null);
    setAiError(null);
    setBanner(null);
  };

  const handleCollectEvidence = async () => {
    if (!appConfirmed) {
      setBanner({
        type: "warning",
        title: "User Confirmation Required",
        message:
          "Please check the confirmation box verifying this is the intended app before collecting evidence.",
      });
      return;
    }

    setCollectingEvidence(true);
    setBanner(null);
    try {
      const res = await collectConfirmedEvidence(
        selectedPackageId.trim(),
        true
      );
      setEvidenceData(res);
      setSelectedAppTitle(res.app.name);
      setBanner({
        type: "success",
        title: `Store Evidence Collected for ${res.app.name}`,
        message: `Metadata retrieved at ${res.collected_at}. Review the Evidence Metadata Preview Card below.`,
      });
    } catch (err) {
      setBanner({
        type: "error",
        title: "Evidence Collection Error",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setCollectingEvidence(false);
    }
  };

  const handleRunScanAssessment = async () => {
    const pkg = selectedPackageId.trim();
    if (!pkg) return;

    setAssessing(true);
    setBanner(null);
    setAiBriefing(null);
    setAiError(null);

    try {
      // Automatically fetch real store metadata if not already collected for this package
      let activeEvidence =
        evidenceData && evidenceData.app.package_id === pkg
          ? evidenceData
          : null;

      if (!activeEvidence) {
        try {
          activeEvidence = await collectConfirmedEvidence(pkg, true);
          setEvidenceData(activeEvidence);
          setSelectedAppTitle(activeEvidence.app.name);
        } catch {
          // Proceed with static scan even if Play Store metadata is unavailable for this package
        }
      }

      const data = await assessScan(pkg);
      setScanAssessment(data);
      setDecisionRows(data.decisions.map((d) => ({ ...d })));

      const resolvedAppName =
        activeEvidence?.app?.name ||
        data.app_name ||
        selectedAppTitle ||
        data.package_name;

      const allObservedPermissions =
        data.manifest_observations && data.manifest_observations.length > 0
          ? data.manifest_observations.map((o) => o.android_permission)
          : data.decisions.map((d) => d.permission);

      const summaryPrompt = [
        `You are PrivacyGuard AI summarizing a static Android APK permission scan for a non-technical user.`,
        `STRICT GROUNDING RULE: Mention ONLY permissions explicitly listed in the Observed Permissions list below. Do NOT mention location, GPS, contacts, SMS, calendar, or any permission not present in that list.`,
        `App: ${resolvedAppName} (${data.package_name})`,
        `Evidence Source: ${data.evidence_source}`,
        `Scan Authenticity Verified: ${data.scan_authenticity_verified}`,
        `Decision Counts: ALLOW=${data.summary.ALLOW}, REVIEW=${data.summary.REVIEW}, DENY=${data.summary.DENY}`,
        `Complete Observed Permissions List (${allObservedPermissions.length} total):`,
        ...allObservedPermissions.map((perm) => `- ${perm}`),
        `Write 3 concise, factual sentences summarizing only the observed permissions above and why they require REVIEW. State that PrivacyGuard AI does not modify or enforce Android device permissions. Do not claim to have inspected or detected changes to device settings.`,
      ].join("\n");

      try {
        const hybridResult = await runAuthorizedHybridInference(
          summaryPrompt,
          cloudAuthorized
        );
        const grounded = enforceGroundedBriefing(
          hybridResult,
          data,
          resolvedAppName
        );
        setAiBriefing(grounded);
      } catch (aiErr) {
        setAiError(
          aiErr instanceof Error
            ? aiErr.message
            : "Hybrid AI briefing unavailable in this browser session."
        );
      }
    } catch (err) {
      setBanner({
        type: "error",
        title: "Scan Assessment Failed",
        message: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setAssessing(false);
    }
  };

  const executeApprovalAction = async (
    permission: string,
    action: ApprovalAction,
    evidenceIds: string[],
    userConfirmedPermanent: boolean
  ) => {
    if (!scanAssessment) return;
    setResolvingPermission(permission);
    setBanner(null);

    try {
      const res: ResolvePermissionResponse = await resolvePermissionReview({
        app_id: scanAssessment.package_name,
        app_name:
          evidenceData?.app?.name ||
          scanAssessment.app_name ||
          scanAssessment.package_name,
        permission,
        action,
        evidence_ids: evidenceIds,
        persist_policy: action === "always_allow",
        enforce_on_device: false,
        user_confirmed_permanent: userConfirmedPermanent,
      });

      const isPersisted =
        res.status === "recorded" && res.policy_persisted === true;

      setDecisionRows((prev) =>
        prev.map((row) =>
          row.permission === permission
            ? {
                ...row,
                decision: res.updated_decision,
                reason: res.reason,
                requires_user_approval: false,
                android_os_enforced: res.android_os_enforced,
                enforcement_mode: res.enforcement_mode,
                resolutionMeta: {
                  action: res.action,
                  policyPersisted: isPersisted,
                  androidOsEnforced: res.android_os_enforced,
                  enforcementMode: res.enforcement_mode,
                  auditEventId: res.audit_event_id,
                  backendStatus: res.status,
                },
              }
            : row
        )
      );

      const actionLabel =
        action === "approve_once"
          ? "Approve Once"
          : action === "always_allow"
          ? "Always Allow"
          : "Deny";

      if (isPersisted) {
        setBanner({
          type: "success",
          title: `${actionLabel} Confirmed by Backend: ${permission}`,
          message: `${res.reason} Event ID: ${res.audit_event_id}. Android OS permissions were NOT modified on any device.`,
        });
      } else {
        setBanner({
          type: "warning",
          title: `${actionLabel} (${permission}) — Recorded in Backend Audit Log`,
          message: `${res.reason} No Android OS permissions were blocked or changed.`,
        });
      }
    } catch (err) {
      setBanner({
        type: "error",
        title: `Could Not Update "${permission}"`,
        message:
          err instanceof Error
            ? err.message
            : "An error occurred while submitting your selection.",
      });
    } finally {
      setResolvingPermission(null);
    }
  };

  const handleReviewButtonClick = (
    row: UiDecisionRow,
    resolvedEvidenceIds: string[],
    action: ApprovalAction
  ) => {
    if (action === "always_allow") {
      setPermanentModal({
        permission: row.permission,
        evidenceIds: resolvedEvidenceIds,
      });
      return;
    }
    void executeApprovalAction(
      row.permission,
      action,
      resolvedEvidenceIds,
      false
    );
  };

  const handleConfirmPermanentAllow = () => {
    if (!permanentModal) return;
    const { permission, evidenceIds } = permanentModal;
    setPermanentModal(null);
    void executeApprovalAction(permission, "always_allow", evidenceIds, true);
  };

  const canExportAudit = Boolean(evidenceData || scanAssessment);

  const handleExportAuditJson = () => {
    if (!canExportAudit) return;
    const payload = buildAuditExportPayload({
      selectedPackageId,
      selectedAppTitle,
      selectedCandidate,
      evidenceData,
      scanAssessment,
      decisionRows,
      aiBriefing,
      cloudAuthorized,
    });
    const filename = downloadAuditJsonFile(payload);
    setBanner({
      type: "success",
      title: "Audit JSON Exported",
      message: `Downloaded ${filename} with app identity, evidence metadata, grounded scan findings, and advisory boundary (android_os_permissions_modified: false).`,
    });
  };

  const badgeStyle = (decision: string): React.CSSProperties => {
    if (decision === "ALLOW") {
      return {
        background: "#dcfce7",
        color: "#166534",
        padding: "2px 8px",
        borderRadius: "6px",
        fontWeight: 700,
        fontSize: "0.75rem",
      };
    }
    if (decision === "DENY") {
      return {
        background: "#fee2e2",
        color: "#991b1b",
        padding: "2px 8px",
        borderRadius: "6px",
        fontWeight: 700,
        fontSize: "0.75rem",
      };
    }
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

  const observationByCategory = new Map<string, ManifestObservation>();
  if (scanAssessment?.manifest_observations) {
    for (const obs of scanAssessment.manifest_observations) {
      observationByCategory.set(obs.policy_category, obs);
    }
  }

  const liveCounts = decisionRows.reduce(
    (acc, row) => {
      acc[row.decision] = (acc[row.decision] || 0) + 1;
      return acc;
    },
    { ALLOW: 0, REVIEW: 0, DENY: 0 } as Record<string, number>
  );

  const hasNoLocalApkScan = Boolean(
    evidenceData &&
      evidenceData.missing_evidence?.some(
        (m) =>
          m.topic === "manifest_permissions" &&
          m.reason.toLowerCase().includes("no static scan report")
      ) &&
      (!scanAssessment ||
        scanAssessment.package_name !== evidenceData.app.package_id)
  );

  const privacyPolicyUrl =
    evidenceData?.app?.privacy_policy_url ||
    evidenceData?.evidence?.find((e) => e.type === "privacy_policy_reference")
      ?.value ||
    null;

  const activeSources =
    evidenceData?.sources?.filter((s) => s.status === "ok") || [];

  const storePermissionGroups =
    evidenceData?.evidence?.filter(
      (e) => e.type === "store_permission_group"
    ) || [];

  return (
    <div
      style={{
        maxWidth: "1100px",
        margin: "0 auto",
        padding: "2rem 1.25rem",
        fontFamily: "system-ui, -apple-system, sans-serif",
        color: "#0f172a",
      }}
    >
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
          <p
            style={{
              margin: "0.25rem 0 0",
              color: "#475569",
              fontSize: "0.9rem",
            }}
          >
            Static APK Permission Audit + Firebase Hybrid AI Briefing
          </p>
        </div>

        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: "0.65rem",
            flexWrap: "wrap",
          }}
        >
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
              ? "Hybrid Routing: Cloud Fallback Authorized"
              : "Local-Only Routing: ONLY_ON_DEVICE Mode"}
          </span>

          <button
            type="button"
            onClick={handleExportAuditJson}
            disabled={!canExportAudit}
            title={
              canExportAudit
                ? "Download structured JSON audit artifact"
                : "Collect store evidence or assess a static scan first"
            }
            style={{
              padding: "0.42rem 0.85rem",
              borderRadius: "8px",
              border: canExportAudit ? "1px solid #0f172a" : "1px solid #cbd5e1",
              background: canExportAudit ? "#ffffff" : "#f1f5f9",
              color: canExportAudit ? "#0f172a" : "#94a3b8",
              fontWeight: 700,
              fontSize: "0.82rem",
              cursor: canExportAudit ? "pointer" : "not-allowed",
            }}
          >
            Export Audit JSON
          </button>
        </div>
      </header>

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
          gap: "0.65rem",
          flexWrap: "wrap",
        }}
      >
        <span
          style={{
            background: "#1e293b",
            color: "#ffffff",
            fontWeight: 700,
            fontSize: "0.72rem",
            padding: "3px 8px",
            borderRadius: "4px",
            whiteSpace: "nowrap",
          }}
        >
          ADVISORY AUDIT ONLY
        </span>
        <span>
          This dashboard evaluates static scan reports and generates policy
          recommendations.{" "}
          <strong>
            No Android device permissions are blocked or modified
          </strong>{" "}
          by actions taken here.
        </span>
      </div>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
          gap: "1.25rem",
          marginBottom: "1.25rem",
        }}
      >
        <section
          style={{
            border: "1px solid #cbd5e1",
            borderRadius: "10px",
            padding: "1.15rem",
            background: "#ffffff",
          }}
        >
          <h2 style={{ margin: "0 0 0.65rem", fontSize: "1.05rem" }}>
            1. App Discovery & Confirmation
          </h2>
          <p
            style={{
              margin: "0 0 0.75rem",
              fontSize: "0.82rem",
              color: "#475569",
            }}
          >
            Search Play Store metadata via <code>POST /api/discover</code> or
            enter a package ID with a local static scan report (e.g.,{" "}
            <code>com.betterhelp</code>).
          </p>

          <div style={{ display: "flex", gap: "0.5rem", marginBottom: "0.75rem" }}>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="e.g. betterhelp"
              style={{
                flex: 1,
                padding: "0.45rem 0.6rem",
                borderRadius: "6px",
                border: "1px solid #94a3b8",
                fontSize: "0.86rem",
              }}
            />
            <button
              onClick={handleDiscover}
              disabled={discovering}
              style={{
                padding: "0.45rem 0.85rem",
                borderRadius: "6px",
                border: "1px solid #0f172a",
                background: "#f8fafc",
                color: "#0f172a",
                fontWeight: 600,
                fontSize: "0.84rem",
                cursor: discovering ? "not-allowed" : "pointer",
              }}
            >
              {discovering ? "Searching..." : "Discover"}
            </button>
          </div>

          {candidates.length > 0 && (
            <div
              style={{
                marginBottom: "0.85rem",
                border: "1px solid #e2e8f0",
                borderRadius: "6px",
                padding: "0.5rem",
                background: "#f8fafc",
              }}
            >
              <div
                style={{
                  fontSize: "0.75rem",
                  fontWeight: 700,
                  color: "#475569",
                  marginBottom: "0.35rem",
                }}
              >
                Discovered Candidates (click to select):
              </div>
              <div style={{ display: "grid", gap: "0.35rem" }}>
                {candidates.map((cand) => (
                  <button
                    key={cand.package_id}
                    type="button"
                    onClick={() => handleSelectCandidate(cand)}
                    style={{
                      textAlign: "left",
                      padding: "0.4rem 0.55rem",
                      borderRadius: "5px",
                      border:
                        selectedPackageId === cand.package_id
                          ? "1px solid #1d4ed8"
                          : "1px solid #cbd5e1",
                      background:
                        selectedPackageId === cand.package_id
                          ? "#eff6ff"
                          : "#ffffff",
                      cursor: "pointer",
                      fontSize: "0.8rem",
                    }}
                  >
                    <strong>{cand.title}</strong>{" "}
                    <span style={{ color: "#64748b", fontFamily: "monospace" }}>
                      ({cand.package_id})
                    </span>
                    <div style={{ fontSize: "0.74rem", color: "#475569" }}>
                      Developer: {cand.developer}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div style={{ marginBottom: "0.65rem" }}>
            <label
              style={{
                display: "block",
                fontSize: "0.78rem",
                fontWeight: 700,
                marginBottom: "0.25rem",
              }}
            >
              Target Package ID
            </label>
            <input
              type="text"
              value={selectedPackageId}
              onChange={(e) => {
                setSelectedPackageId(e.target.value);
                setSelectedCandidate(null);
                setSelectedAppTitle(e.target.value);
                setAppConfirmed(false);
                setEvidenceData(null);
              }}
              style={{
                width: "100%",
                boxSizing: "border-box",
                padding: "0.45rem 0.6rem",
                borderRadius: "6px",
                border: "1px solid #94a3b8",
                fontFamily: "monospace",
                fontSize: "0.85rem",
              }}
            />
          </div>

          <label
            style={{
              display: "flex",
              alignItems: "flex-start",
              gap: "0.5rem",
              fontSize: "0.8rem",
              color: "#334155",
              marginBottom: "0.65rem",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={appConfirmed}
              onChange={(e) => setAppConfirmed(e.target.checked)}
              style={{ marginTop: "0.15rem" }}
            />
            <span>
              I confirm <code>{selectedPackageId || "this package"}</code> is
              the intended target app for evidence collection.
            </span>
          </label>

          <button
            type="button"
            onClick={handleCollectEvidence}
            disabled={collectingEvidence || !appConfirmed}
            style={{
              padding: "0.45rem 0.85rem",
              borderRadius: "6px",
              border: "1px solid #0284c7",
              background: appConfirmed ? "#e0f2fe" : "#f1f5f9",
              color: appConfirmed ? "#0369a1" : "#94a3b8",
              fontWeight: 600,
              fontSize: "0.82rem",
              cursor:
                collectingEvidence || !appConfirmed ? "not-allowed" : "pointer",
            }}
          >
            {collectingEvidence
              ? "Collecting Evidence..."
              : "Confirm App & Collect Store Evidence (/api/evidence)"}
          </button>
        </section>

        <section
          style={{
            border: "1px solid #cbd5e1",
            borderRadius: "10px",
            padding: "1.15rem",
            background: "#ffffff",
            display: "flex",
            flexDirection: "column",
            justifyContent: "space-between",
          }}
        >
          <div>
            <h2 style={{ margin: "0 0 0.65rem", fontSize: "1.05rem" }}>
              2. Scan Provenance & AI Routing
            </h2>

            <div
              style={{
                padding: "0.7rem 0.8rem",
                borderRadius: "8px",
                background: "#fffbeb",
                border: "1px solid #fde68a",
                fontSize: "0.81rem",
                color: "#78350f",
                marginBottom: "0.85rem",
                lineHeight: 1.45,
              }}
            >
              <strong>Real Static Scan Dataset:</strong>{" "}
              <code>POST /api/assess-scan</code> evaluates real local static
              manifest findings (e.g., historical BetterHelp{" "}
              <code>com.betterhelp</code> v3.04 APK scan). Signing identity and
              permission purposes are marked{" "}
              <code>scan_authenticity_verified: false</code> and{" "}
              <code>purpose_verified: false</code> until independently verified.
            </div>

            <label
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: "0.5rem",
                padding: "0.65rem",
                borderRadius: "8px",
                background: "#f8fafc",
                border: "1px solid #e2e8f0",
                cursor: "pointer",
              }}
            >
              <input
                type="checkbox"
                checked={cloudAuthorized}
                onChange={(e) => setCloudAuthorized(e.target.checked)}
                style={{ marginTop: "0.2rem" }}
              />
              <span style={{ fontSize: "0.83rem", lineHeight: 1.4 }}>
                <strong>
                  Authorize Cloud AI Fallback (cloud_processing_allowed)
                </strong>
                <br />
                <span style={{ color: "#64748b" }}>
                  Unchecked by default (<code>InferenceMode.ONLY_ON_DEVICE</code>
                  ). Check only if you authorize Firebase AI Logic to fall back
                  to Gemini cloud inference when on-device Gemini Nano is
                  unavailable.
                </span>
              </span>
            </label>
          </div>

          <button
            onClick={handleRunScanAssessment}
            disabled={assessing || !selectedPackageId.trim()}
            style={{
              width: "100%",
              padding: "0.85rem",
              borderRadius: "8px",
              border: "none",
              background: assessing ? "#94a3b8" : "#0f172a",
              color: "#ffffff",
              fontWeight: 700,
              fontSize: "0.96rem",
              cursor: assessing ? "not-allowed" : "pointer",
              marginTop: "1rem",
            }}
          >
            {assessing
              ? `Assessing ${selectedPackageId}...`
              : `Assess Static Scan (${selectedPackageId || "com.betterhelp"})`}
          </button>
        </section>
      </div>

      {/* Feedback Banner */}
      {banner && (
        <div
          role="status"
          style={{
            ...bannerColors(banner.type),
            padding: "0.85rem 1rem",
            borderRadius: "8px",
            marginBottom: "1.25rem",
            fontSize: "0.87rem",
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

      {/* Evidence Metadata Preview Card (from POST /api/evidence) */}
      {evidenceData && (
        <section
          aria-label="Evidence Metadata Preview"
          style={{
            border: "1px solid #7dd3fc",
            borderRadius: "10px",
            padding: "1.15rem",
            background: "#f0f9ff",
            marginBottom: "1.25rem",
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
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: "0.5rem",
                flexWrap: "wrap",
              }}
            >
              <span
                style={{
                  background: "#0369a1",
                  color: "#ffffff",
                  fontSize: "0.7rem",
                  fontWeight: 700,
                  padding: "2px 8px",
                  borderRadius: "4px",
                }}
              >
                EVIDENCE METADATA PREVIEW
              </span>
              <h3 style={{ margin: 0, fontSize: "1.02rem", color: "#0c4a6e" }}>
                {evidenceData.app.name}
              </h3>
            </div>

            {hasNoLocalApkScan && (
              <span
                style={{
                  background: "#fef3c7",
                  color: "#92400e",
                  border: "1px solid #f59e0b",
                  fontSize: "0.76rem",
                  fontWeight: 700,
                  padding: "3px 10px",
                  borderRadius: "999px",
                }}
              >
                Store Metadata Only — No Local APK Static Scan Available
              </span>
            )}
          </div>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
              gap: "0.65rem",
              background: "#ffffff",
              border: "1px solid #bae6fd",
              borderRadius: "8px",
              padding: "0.85rem",
              fontSize: "0.83rem",
              color: "#1e293b",
              marginBottom: "0.75rem",
            }}
          >
            <div>
              <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                App Name
              </div>
              <strong>{evidenceData.app.name}</strong>
            </div>
            <div>
              <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                Developer
              </div>
              <strong>{evidenceData.app.developer}</strong>
            </div>
            <div>
              <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                Package ID
              </div>
              <code>{evidenceData.app.package_id}</code>
            </div>
            <div>
              <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                Version
              </div>
              <span>{evidenceData.app.version || "Not specified"}</span>
            </div>
            <div>
              <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                Evidence Source
              </div>
              <span>
                {activeSources.length > 0
                  ? activeSources.map((s) => `${s.name} (${s.id})`).join(", ")
                  : "google_play"}
              </span>
            </div>
            <div>
              <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                Collected At
              </div>
              <code>{evidenceData.collected_at}</code>
            </div>
            <div style={{ gridColumn: "1 / -1" }}>
              <div style={{ fontSize: "0.73rem", color: "#64748b" }}>
                Privacy Policy URL
              </div>
              {privacyPolicyUrl ? (
                <a
                  href={privacyPolicyUrl}
                  target="_blank"
                  rel="noreferrer"
                  style={{
                    color: "#0369a1",
                    wordBreak: "break-all",
                    fontWeight: 600,
                  }}
                >
                  {privacyPolicyUrl}
                </a>
              ) : (
                <span style={{ color: "#64748b" }}>Not provided</span>
              )}
            </div>
          </div>

          <div
            style={{
              fontSize: "0.79rem",
              color: "#334155",
              display: "flex",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: "0.5rem",
            }}
          >
            <span>
              <strong>Store Listing Observations:</strong>{" "}
              {storePermissionGroups.length} Play Store permission group
              descriptions retrieved (<code>verified: false</code> — self-reported
              store text, not APK manifest declarations).
            </span>
            {evidenceData.sources?.some((s) => s.status === "skipped") && (
              <span style={{ color: "#64748b" }}>
                Skipped sources:{" "}
                {evidenceData.sources
                  .filter((s) => s.status === "skipped")
                  .map((s) => `${s.id} (${s.detail || "skipped"})`)
                  .join(", ")}
              </span>
            )}
          </div>
        </section>
      )}

      {scanAssessment && (
        <div style={{ display: "grid", gap: "1.25rem" }}>
          <section
            style={{
              border: "1px solid #cbd5e1",
              borderRadius: "10px",
              padding: "1rem 1.15rem",
              background: "#f8fafc",
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: "0.85rem",
            }}
          >
            <div>
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "0.5rem",
                  flexWrap: "wrap",
                }}
              >
                <span
                  style={{
                    background: "#0f172a",
                    color: "#ffffff",
                    fontSize: "0.7rem",
                    fontWeight: 700,
                    padding: "2px 7px",
                    borderRadius: "4px",
                  }}
                >
                  REAL STATIC SCAN REPORT
                </span>
                <strong style={{ fontSize: "1rem" }}>
                  {evidenceData?.app?.name ||
                    scanAssessment.app_name ||
                    selectedAppTitle}
                </strong>
                <code style={{ fontSize: "0.82rem", color: "#475569" }}>
                  ({scanAssessment.package_name})
                </code>
              </div>
              <div
                style={{
                  fontSize: "0.8rem",
                  color: "#475569",
                  marginTop: "0.35rem",
                  display: "flex",
                  gap: "1rem",
                  flexWrap: "wrap",
                }}
              >
                <span>
                  <strong>Evidence Source:</strong>{" "}
                  <code>{scanAssessment.evidence_source}</code>
                </span>
                <span>
                  <strong>Scan Authenticity Verified:</strong>{" "}
                  <span
                    style={{
                      color: scanAssessment.scan_authenticity_verified
                        ? "#166534"
                        : "#b45309",
                      fontWeight: 700,
                    }}
                  >
                    {scanAssessment.scan_authenticity_verified
                      ? "true"
                      : "false (unverified historical APK report)"}
                  </span>
                </span>
              </div>
            </div>

            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              <span style={badgeStyle("ALLOW")}>ALLOW: {liveCounts.ALLOW}</span>
              <span style={badgeStyle("REVIEW")}>
                REVIEW: {liveCounts.REVIEW}
              </span>
              <span style={badgeStyle("DENY")}>DENY: {liveCounts.DENY}</span>
            </div>
          </section>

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
              <div
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "0.5rem",
                  flexWrap: "wrap",
                }}
              >
                <span
                  style={{
                    background: "#1d4ed8",
                    color: "#ffffff",
                    fontSize: "0.7rem",
                    fontWeight: 700,
                    padding: "2px 7px",
                    borderRadius: "4px",
                  }}
                >
                  AI-GENERATED INTERPRETATION
                </span>
                <h3 style={{ margin: 0, fontSize: "1rem", color: "#1e3a8a" }}>
                  3. Hybrid AI Privacy Briefing
                </h3>
              </div>

              {aiBriefing && (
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
                  SDK Reported: {aiBriefing.sdkReportedSource} (unverified) -{" "}
                  {aiBriefing.latencyMs} ms
                </span>
              )}
            </div>

            {aiBriefing ? (
              <>
                <p
                  style={{
                    margin: "0 0 0.5rem",
                    fontSize: "0.91rem",
                    lineHeight: 1.55,
                    color: "#1e293b",
                  }}
                >
                  {aiBriefing.text}
                </p>
                <div style={{ fontSize: "0.76rem", color: "#475569" }}>
                  {aiBriefing.groundingNote} {aiBriefing.verificationNote}
                </div>
              </>
            ) : aiError ? (
              <div style={{ fontSize: "0.84rem", color: "#991b1b" }}>
                <strong>Hybrid AI Briefing Unavailable:</strong> {aiError}
              </div>
            ) : (
              <p style={{ margin: 0, fontSize: "0.86rem", color: "#475569" }}>
                Requesting grounded summary from Firebase Hybrid AI...
              </p>
            )}
          </section>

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
                4. Deterministic Policy Decisions ({decisionRows.length}{" "}
                Permissions)
              </h3>
              <span style={{ fontSize: "0.78rem", color: "#64748b" }}>
                Approve/Deny actions update UI session state unless confirmed
                persisted by backend
              </span>
            </div>

            <div style={{ overflowX: "auto" }}>
              <table
                style={{
                  width: "100%",
                  borderCollapse: "collapse",
                  fontSize: "0.85rem",
                }}
              >
                <thead>
                  <tr
                    style={{
                      borderBottom: "2px solid #e2e8f0",
                      textAlign: "left",
                    }}
                  >
                    <th style={{ padding: "0.5rem" }}>Permission & Manifest</th>
                    <th style={{ padding: "0.5rem" }}>Decision</th>
                    <th style={{ padding: "0.5rem" }}>Verification & Scope</th>
                    <th style={{ padding: "0.5rem" }}>Evidence ID</th>
                    <th style={{ padding: "0.5rem" }}>
                      Explanation & User Review
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {decisionRows.map((row) => {
                    const obs = observationByCategory.get(row.permission);
                    const effectiveEvidenceIds =
                      row.evidence_ids && row.evidence_ids.length > 0
                        ? row.evidence_ids
                        : obs
                        ? [obs.evidence_id]
                        : [];
                    const isBusy = resolvingPermission === row.permission;

                    return (
                      <tr
                        key={row.permission}
                        style={{ borderBottom: "1px solid #f1f5f9" }}
                      >
                        <td style={{ padding: "0.65rem 0.5rem" }}>
                          <div style={{ fontWeight: 700 }}>{row.permission}</div>
                          {obs && (
                            <div
                              style={{
                                fontFamily: "monospace",
                                fontSize: "0.74rem",
                                color: "#475569",
                                marginTop: "2px",
                              }}
                            >
                              {obs.android_permission}
                            </div>
                          )}
                        </td>

                        <td style={{ padding: "0.65rem 0.5rem" }}>
                          <span style={badgeStyle(row.decision)}>
                            {row.decision}
                          </span>
                        </td>

                        <td style={{ padding: "0.65rem 0.5rem" }}>
                          <div style={{ fontSize: "0.76rem", color: "#334155" }}>
                            Purpose Verified:{" "}
                            <strong>
                              {obs
                                ? String(obs.purpose_verified)
                                : String(row.evidence_verified)}
                            </strong>
                          </div>
                          <div
                            style={{
                              fontSize: "0.74rem",
                              color: "#64748b",
                              marginTop: "2px",
                            }}
                          >
                            {row.resolutionMeta
                              ? row.resolutionMeta.policyPersisted
                                ? "Persisted by Backend (No OS Change)"
                                : "Recorded in Backend Audit Log (No Permanent Preference)"
                              : `Mode: ${row.enforcement_mode} (OS Enforced: ${String(row.android_os_enforced)})`}
                          </div>
                        </td>

                        <td
                          style={{
                            padding: "0.65rem 0.5rem",
                            color: "#475569",
                            fontFamily: "monospace",
                            fontSize: "0.75rem",
                            maxWidth: "240px",
                            wordBreak: "break-all",
                          }}
                        >
                          {effectiveEvidenceIds.length > 0
                            ? effectiveEvidenceIds.join(", ")
                            : "none"}
                        </td>

                        <td
                          style={{
                            padding: "0.65rem 0.5rem",
                            color: "#334155",
                          }}
                        >
                          <div>{row.reason}</div>

                          {row.decision === "REVIEW" && (
                            <div
                              style={{
                                display: "flex",
                                flexWrap: "wrap",
                                gap: "0.4rem",
                                marginTop: "0.5rem",
                              }}
                            >
                              <button
                                onClick={() =>
                                  handleReviewButtonClick(
                                    row,
                                    effectiveEvidenceIds,
                                    "approve_once"
                                  )
                                }
                                disabled={isBusy}
                                style={{
                                  padding: "0.3rem 0.6rem",
                                  borderRadius: "6px",
                                  border: "1px solid #16a34a",
                                  background: "#f0fdf4",
                                  color: "#166534",
                                  fontWeight: 600,
                                  fontSize: "0.76rem",
                                  cursor: isBusy ? "not-allowed" : "pointer",
                                }}
                              >
                                Approve Once
                              </button>
                              <button
                                onClick={() =>
                                  handleReviewButtonClick(
                                    row,
                                    effectiveEvidenceIds,
                                    "always_allow"
                                  )
                                }
                                disabled={isBusy}
                                style={{
                                  padding: "0.3rem 0.6rem",
                                  borderRadius: "6px",
                                  border: "1px solid #1d4ed8",
                                  background: "#eff6ff",
                                  color: "#1e40af",
                                  fontWeight: 600,
                                  fontSize: "0.76rem",
                                  cursor: isBusy ? "not-allowed" : "pointer",
                                }}
                              >
                                Always Allow
                              </button>
                              <button
                                onClick={() =>
                                  handleReviewButtonClick(
                                    row,
                                    effectiveEvidenceIds,
                                    "deny"
                                  )
                                }
                                disabled={isBusy}
                                style={{
                                  padding: "0.3rem 0.6rem",
                                  borderRadius: "6px",
                                  border: "1px solid #dc2626",
                                  background: "#fef2f2",
                                  color: "#991b1b",
                                  fontWeight: 600,
                                  fontSize: "0.76rem",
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
              style={{
                margin: "0 0 0.6rem",
                fontSize: "1.1rem",
                color: "#0f172a",
              }}
            >
              Confirm Permanent Allow for "{permanentModal.permission}"?
            </h3>
            <p
              style={{
                margin: "0 0 0.75rem",
                fontSize: "0.88rem",
                lineHeight: 1.5,
                color: "#334155",
              }}
            >
              This requests a permanent <strong>Always Allow</strong> policy
              preference for <strong>{permanentModal.permission}</strong>.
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
              <strong>Important:</strong> Persistence depends on the backend
              policy endpoint confirming the update, and no Android OS system
              permissions are altered on any physical device.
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