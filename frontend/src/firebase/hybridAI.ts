import { initializeApp } from "firebase/app";
import { initializeAppCheck, ReCaptchaV3Provider } from "firebase/app-check";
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

if (import.meta.env.DEV) {
  (self as unknown as { FIREBASE_APPCHECK_DEBUG_TOKEN?: boolean | string }).FIREBASE_APPCHECK_DEBUG_TOKEN =
    import.meta.env.VITE_APPCHECK_DEBUG_TOKEN || true;
}

const app = initializeApp(firebaseConfig);

initializeAppCheck(app, {
  provider: new ReCaptchaV3Provider(
    import.meta.env.VITE_RECAPTCHA_SITE_KEY || "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"
  ),
  isTokenAutoRefreshEnabled: true,
});

const ai = getAI(app, { backend: new GoogleAIBackend() });

const localOnlyModel = getGenerativeModel(ai, {
  mode: InferenceMode.ONLY_ON_DEVICE,
});

const hybridAuthorizedModel = getGenerativeModel(ai, {
  mode: InferenceMode.PREFER_ON_DEVICE,
});

export interface HybridInferenceResult {
  text: string;
  inferenceSource: "ON_DEVICE" | "IN_CLOUD" | "UNKNOWN";
  cloudAuthorized: boolean;
  latencyMs: number;
}

export async function runStrictLocalInference(
  prompt: string
): Promise<HybridInferenceResult> {
  const start = performance.now();
  const result = await localOnlyModel.generateContent(prompt);
  const latencyMs = Math.round(performance.now() - start);
  const response = result.response as unknown as {
    text: () => string;
    inferenceSource?: "ON_DEVICE" | "IN_CLOUD";
  };

  return {
    text: response.text(),
    inferenceSource: response.inferenceSource ?? "ON_DEVICE",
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
    inferenceSource?: "ON_DEVICE" | "IN_CLOUD";
  };

  return {
    text: response.text(),
    inferenceSource: response.inferenceSource ?? "UNKNOWN",
    cloudAuthorized: true,
    latencyMs,
  };
}
