import { initializeApp } from "firebase/app";
import { initializeAppCheck, ReCaptchaEnterpriseProvider } from "firebase/app-check";
import {
  getAI,
  getGenerativeModel,
  GoogleAIBackend,
  InferenceMode,
} from "firebase/ai";

const firebaseConfig = {
  apiKey: import.meta.env.VITE_FIREBASE_API_KEY,
  authDomain: import.meta.env.VITE_FIREBASE_AUTH_DOMAIN,
  projectId: import.meta.env.VITE_FIREBASE_PROJECT_ID,
  storageBucket: import.meta.env.VITE_FIREBASE_STORAGE_BUCKET,
  messagingSenderId: import.meta.env.VITE_FIREBASE_MESSAGING_SENDER_ID,
  appId: import.meta.env.VITE_FIREBASE_APP_ID,
};

const isLocalDevHost =
  typeof window !== "undefined" &&
  (window.location.hostname === "localhost" ||
    window.location.hostname === "127.0.0.1");

if (
  import.meta.env.DEV &&
  import.meta.env.MODE !== "production" &&
  isLocalDevHost &&
  import.meta.env.VITE_APPCHECK_DEBUG_TOKEN
) {
  (
    self as unknown as { FIREBASE_APPCHECK_DEBUG_TOKEN?: string }
  ).FIREBASE_APPCHECK_DEBUG_TOKEN = import.meta.env.VITE_APPCHECK_DEBUG_TOKEN;
}

const recaptchaSiteKey = import.meta.env.VITE_RECAPTCHA_SITE_KEY;
if (!recaptchaSiteKey && !import.meta.env.DEV) {
  throw new Error(
    "Missing VITE_RECAPTCHA_SITE_KEY in production environment. App Check cannot initialize."
  );
}

const app = initializeApp(firebaseConfig);

if (recaptchaSiteKey) {
  initializeAppCheck(app, {
    provider: new ReCaptchaEnterpriseProvider(recaptchaSiteKey),
    isTokenAutoRefreshEnabled: true,
  });
}

const ai = getAI(app, { backend: new GoogleAIBackend() });

const localOnlyModel = getGenerativeModel(ai, {
  mode: InferenceMode.ONLY_ON_DEVICE,
});

const hybridAuthorizedModel = getGenerativeModel(ai, {
  mode: InferenceMode.PREFER_ON_DEVICE,
});

export type NormalizedSdkSource = "ON_DEVICE" | "IN_CLOUD" | "UNKNOWN";

export interface HybridInferenceResult {
  text: string;
  inferenceSource: NormalizedSdkSource;
  requestedMode: "ONLY_ON_DEVICE" | "PREFER_ON_DEVICE";
  sdkReportedSource: NormalizedSdkSource;
  actualInferenceSource:
    | "unverified_on_device_sdk_report"
    | "in_cloud_sdk_report"
    | "unknown";
  inferenceSourceVerified: boolean;
  verificationNote: string;
  cloudAuthorized: boolean;
  latencyMs: number;
}

function normalizeInferenceSource(rawSource: unknown): {
  inferenceSource: NormalizedSdkSource;
  sdkReportedSource: NormalizedSdkSource;
  actualInferenceSource: HybridInferenceResult["actualInferenceSource"];
  inferenceSourceVerified: boolean;
  verificationNote: string;
} {
  const normalized =
    typeof rawSource === "string" ? rawSource.trim().toUpperCase() : "";

  if (normalized === "ON_DEVICE") {
    return {
      inferenceSource: "ON_DEVICE",
      sdkReportedSource: "ON_DEVICE",
      actualInferenceSource: "unverified_on_device_sdk_report",
      inferenceSourceVerified: false,
      verificationNote:
        "Firebase AI SDK reported inferenceSource='on_device', but browser runtime cannot cryptographically attest hardware-local execution.",
    };
  }

  if (normalized === "IN_CLOUD") {
    return {
      inferenceSource: "IN_CLOUD",
      sdkReportedSource: "IN_CLOUD",
      actualInferenceSource: "in_cloud_sdk_report",
      inferenceSourceVerified: false,
      verificationNote:
        "Firebase AI SDK reported inferenceSource='in_cloud' (cloud fallback used).",
    };
  }

  return {
    inferenceSource: "UNKNOWN",
    sdkReportedSource: "UNKNOWN",
    actualInferenceSource: "unknown",
    inferenceSourceVerified: false,
    verificationNote:
      "Firebase AI response did not expose a verifiable inferenceSource attribute.",
  };
}

export async function runStrictLocalInference(
  prompt: string
): Promise<HybridInferenceResult> {
  const start = performance.now();
  const result = await localOnlyModel.generateContent(prompt);
  const latencyMs = Math.round(performance.now() - start);
  const response = result.response as unknown as {
    text: () => string;
    inferenceSource?: string;
  };

  const sourceMeta = normalizeInferenceSource(response.inferenceSource);

  return {
    text: response.text(),
    requestedMode: "ONLY_ON_DEVICE",
    ...sourceMeta,
    cloudAuthorized: false,
    latencyMs,
  };
}

export async function runAuthorizedHybridInference(
  prompt: string,
  userAuthorizedCloud: boolean
): Promise<HybridInferenceResult> {
  if (!userAuthorizedCloud) {
    return runStrictLocalInference(prompt);
  }

  const start = performance.now();
  const result = await hybridAuthorizedModel.generateContent(prompt);
  const latencyMs = Math.round(performance.now() - start);
  const response = result.response as unknown as {
    text: () => string;
    inferenceSource?: string;
  };

  const sourceMeta = normalizeInferenceSource(response.inferenceSource);

  return {
    text: response.text(),
    requestedMode: "PREFER_ON_DEVICE",
    ...sourceMeta,
    cloudAuthorized: true,
    latencyMs,
  };
}