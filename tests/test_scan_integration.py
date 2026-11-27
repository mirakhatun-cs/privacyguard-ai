
import json
import tempfile
import unittest
from pathlib import Path

from agent.orchestrator import PrivacyGuardOrchestrator


class TestScanIntegration(unittest.TestCase):

    def test_manifest_observation_does_not_authorize(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "scan.json"

            report_path.write_text(
                json.dumps({
                    "package_name": "com.example.health",
                    "uses_permission": [
                        {"name": "android.permission.CAMERA"},
                        {"name": "android.permission.RECORD_AUDIO"},
                    ],
                }),
                encoding="utf-8",
            )

            agent = PrivacyGuardOrchestrator(
                audit_path=Path(directory) / "audit.jsonl"
            )

            result = agent.evaluate_scan_report(
                report_path,
                "com.example.health",
            )

            self.assertEqual(len(result["manifest_observations"]), 2)
            self.assertEqual(result["summary"]["REVIEW"], 2)
            self.assertEqual(result["summary"]["ALLOW"], 0)
            self.assertFalse(result["scan_authenticity_verified"])

            for decision in result["decisions"]:
                self.assertFalse(decision["evidence_verified"])
                self.assertFalse(decision["android_os_enforced"])

    def test_mismatched_app_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "scan.json"

            report_path.write_text(
                json.dumps({
                    "package_name": "com.unexpected.app",
                    "uses_permission": [],
                }),
                encoding="utf-8",
            )

            agent = PrivacyGuardOrchestrator(
                audit_path=Path(directory) / "audit.jsonl"
            )

            with self.assertRaises(ValueError):
                agent.evaluate_scan_report(
                    report_path,
                    "com.example.health",
                )


if __name__ == "__main__":
    unittest.main()
