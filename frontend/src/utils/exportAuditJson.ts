import type {
  ApprovalAction,
  AssessScanDecision,
  AssessScanResponse,
  DiscoverCandidate,
  EvidenceResponse,
  ManifestObservation,
} from "../api/permissions";
import type { HybridInferenceResult } from "../firebase/hybridAI";

export interface ExportableDecisionRow extends AssessScanDecision {
  resolutionMeta?: {
    action: ApprovalAction;
    policyPersisted: boolean;
    androidOsEnforced: boolean;
    enforcementMode: string;
    auditEventId: string;
    backendStatus: "recorded" | "pending_backend";
  };
}

export interface GroundedAiBriefingState extends HybridInferenceResult {
  groundingVerified: boolean;
  groundingNote: string;
}

export interface BuildAuditExportParams {
  selectedPackageId: string;
  selectedAppTitle: string;
  selectedCandidate: DiscoverCandidate | null;
  evidenceData: EvidenceResponse | null;
  scanAssessment: AssessScanResponse | null;
  decisionRows: ExportableDecisionRow[];
  aiBriefing: GroundedAiBriefingState | null;
  cloudAuthorized: boolean;
}

export function buildAuditExportPayload(params: BuildAuditExportParams) {
  const {
    selectedPackageId,
    selectedAppTitle,
    selectedCandidate,
    evidenceData,
    scanAssessment,
    decisionRows,
    aiBriefing,
    cloudAuthorized,
  } = params;

  const targetPkg =
    scanAssessment?.package_name ||
    evidenceData?.app?.package_id ||
    selectedPackageId;

  const matchingEvidence =
    evidenceData && evidenceData.app.package_id === targetPkg
      ? evidenceData
      : null;

  const matchingCandidate =
    selectedCandidate && selectedCandidate.package_id === targetPkg
      ? selectedCandidate
      : null;

  const observationByCategory = new Map<string, ManifestObservation>();
  if (scanAssessment?.manifest_observations) {
    for (const obs of scanAssessment.manifest_observations) {
      observationByCategory.set(obs.policy_category, obs);
    }
  }

  const liveSummary = decisionRows.reduce(
    (acc, row) => {
      acc[row.decision] = (acc[row.decision] || 0) + 1;
      return acc;
    },
    { ALLOW: 0, REVIEW: 0, DENY: 0 } as Record<string, number>
  );

  const privacyPolicyUrl =
    matchingEvidence?.app?.privacy_policy_url ??
    matchingEvidence?.evidence?.find(
      (e) => e.type === "privacy_policy_reference"
    )?.value ??
    null;

  return {
    export_schema_version: "1.1.0",
    exported_at: new Date().toISOString(),
    enforcement_boundary: {
      advisory_audit_only: true,
      android_os_permissions_modified: false,
      note: "This audit export documents static scan assessments, store metadata, and user policy review selections. No Android device OS permissions were blocked or altered.",
    },
    app_identity: {
      package_id: targetPkg,
      app_name:
        matchingEvidence?.app?.name ||
        matchingCandidate?.title ||
        scanAssessment?.app_name ||
        selectedAppTitle ||
        null,
      developer:
        matchingEvidence?.app?.developer ??
        matchingCandidate?.developer ??
        null,
      version: matchingEvidence?.app?.version ?? null,
      store_url:
        matchingEvidence?.app?.store_url ??
        matchingCandidate?.store_url ??
        null,
      privacy_policy_url: privacyPolicyUrl,
    },
    evidence_metadata: matchingEvidence
      ? {
          contract_version: matchingEvidence.contract_version,
          collected_at: matchingEvidence.collected_at,
          sources: matchingEvidence.sources,
          store_observations_count: matchingEvidence.evidence.length,
          store_observations: matchingEvidence.evidence,
          missing_evidence: matchingEvidence.missing_evidence,
          warnings: matchingEvidence.warnings,
        }
      : {
          status: "store_evidence_not_collected",
          missing_evidence: [
            {
              topic: "store_metadata",
              reason:
                "Google Play store metadata was not retrieved or unavailable for this package ID.",
            },
          ],
        },
    scan_provenance: scanAssessment
      ? {
          evidence_source: scanAssessment.evidence_source,
          scan_authenticity_verified: scanAssessment.scan_authenticity_verified,
          initial_summary: scanAssessment.summary,
          current_summary: liveSummary,
          manifest_observations_count:
            scanAssessment.manifest_observations.length,
        }
      : {
          evidence_source: null,
          scan_authenticity_verified: false,
          status: "no_local_apk_static_scan_assessed",
        },
    permission_decisions: decisionRows.map((row) => {
      const obs = observationByCategory.get(row.permission);
      const effectiveEvidenceIds =
        row.evidence_ids && row.evidence_ids.length > 0
          ? row.evidence_ids
          : obs
          ? [obs.evidence_id]
          : [];

      return {
        permission: row.permission,
        android_permission: obs?.android_permission ?? null,
        decision: row.decision,
        reason: row.reason,
        evidence_ids: effectiveEvidenceIds,
        purpose_verified: obs ? obs.purpose_verified : row.evidence_verified,
        enforcement_mode: row.enforcement_mode,
        android_os_enforced: row.android_os_enforced,
        user_review_resolution: row.resolutionMeta
          ? {
              action: row.resolutionMeta.action,
              persistence_scope: row.resolutionMeta.policyPersisted
              ? "backend_persisted"
              : row.resolutionMeta.backendStatus === "recorded"
              ? "audit_only"
              : "session_only_unpersisted",
              policy_persisted: row.resolutionMeta.policyPersisted,
              backend_status: row.resolutionMeta.backendStatus,
              audit_event_id: row.resolutionMeta.auditEventId,
              android_os_modified: false,
            }
          : null,
      };
    }),
    hybrid_ai_briefing: aiBriefing
      ? {
          ai_generated: true,
          text: aiBriefing.text,
          grounding_verified: aiBriefing.groundingVerified,
          grounding_note: aiBriefing.groundingNote,
          requested_routing_mode: aiBriefing.requestedMode,
          sdk_reported_source: aiBriefing.sdkReportedSource,
          actual_inference_source: aiBriefing.actualInferenceSource,
          inference_source_verified: aiBriefing.inferenceSourceVerified,
          verification_note: aiBriefing.verificationNote,
          latency_ms: aiBriefing.latencyMs,
          cloud_processing_authorized: cloudAuthorized,
        }
      : null,
  };
}

export function downloadAuditJsonFile(
  payload: ReturnType<typeof buildAuditExportPayload>
): string {
  const safePkg = (payload.app_identity.package_id || "unknown-app").replace(
    /[^a-zA-Z0-9._-]/g,
    "_"
  );
  const stamp = payload.exported_at.replace(/[:.]/g, "-");
  const filename = `privacyguard-audit-${safePkg}-${stamp}.json`;

  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: "application/json;charset=utf-8",
  });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);

  return filename;
}