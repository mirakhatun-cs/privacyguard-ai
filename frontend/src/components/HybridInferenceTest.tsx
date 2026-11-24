import { useState } from "react";
import {
  runAuthorizedHybridInference,
  type HybridInferenceResult,
} from "../firebase/hybridAI";

export function HybridInferenceTest() {
  const [allowCloud, setAllowCloud] = useState(false);
  const [loading, setLoading] = useState(false);
  const [output, setOutput] = useState<HybridInferenceResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleRunTest = async () => {
    setLoading(true);
    setError(null);
    try {
      const prompt =
        "Summarize in 2 short sentences why an Android mental health app requesting ACCESS_FINE_LOCATION and READ_CONTACTS poses a privacy risk.";
      const res = await runAuthorizedHybridInference(prompt, allowCloud);
      setOutput(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ padding: "1rem", border: "1px solid #ccc", borderRadius: "8px", maxWidth: "600px" }}>
      <h3>PrivacyGuard AI — Hybrid Inference Verification</h3>
      <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.75rem" }}>
        <input
          type="checkbox"
          checked={allowCloud}
          onChange={(e) => setAllowCloud(e.target.checked)}
        />
        Explicitly authorize cloud fallback (Default: OFF / Local Gemini Nano Only)
      </label>

      <button onClick={handleRunTest} disabled={loading}>
        {loading ? "Running Inference..." : "Test Hybrid AI"}
      </button>

      {error && (
        <pre style={{ color: "crimson", whiteSpace: "pre-wrap", marginTop: "0.75rem" }}>
          Error: {error}
        </pre>
      )}

      {output && (
        <div style={{ marginTop: "0.75rem", background: "#f8fafc", padding: "0.75rem", borderRadius: "6px" }}>
          <div>
            <strong>Execution Source:</strong>{" "}
            {output.inferenceSource.toUpperCase() === "ON_DEVICE"
              ? "ON_DEVICE (Gemini Nano — 0 bytes sent to cloud)"
              : `${output.inferenceSource} (Cloud Authorized)`}{" "}
            • <strong>Latency:</strong> {output.latencyMs} ms
          </div>
          <p style={{ marginTop: "0.5rem" }}>{output.text}</p>
        </div>
      )}
    </div>
  );
}
