
import json
import tempfile
import unittest
from pathlib import Path

from agent.evidence_validator import load_manifest_findings


class TestEvidenceValidator(unittest.TestCase):

    def write_report(self, directory, report):
        path = Path(directory) / "scan.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def test_valid_manifest_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_report(directory, {
                "package_name": "com.example.health",
                "uses_permission": [
                    {"name": "android.permission.CAMERA"}
                ],
            })

            findings = load_manifest_findings(
                path, "com.example.health"
            )

            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].observed_in_manifest)
            self.assertFalse(findings[0].purpose_verified)

    def test_mismatched_package_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_report(directory, {
                "package_name": "com.untrusted.app",
                "uses_permission": [],
            })

            with self.assertRaises(ValueError):
                load_manifest_findings(
                    path, "com.example.health"
                )

    def test_invalid_permission_list_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_report(directory, {
                "package_name": "com.example.health",
                "uses_permission": "CAMERA",
            })

            with self.assertRaises(ValueError):
                load_manifest_findings(
                    path, "com.example.health"
                )

    def test_duplicate_permissions_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_report(directory, {
                "package_name": "com.example.health",
                "uses_permission": [
                    {"name": "android.permission.CAMERA"},
                    {"name": "android.permission.CAMERA"},
                ],
            })

            findings = load_manifest_findings(
                path, "com.example.health"
            )

            self.assertEqual(len(findings), 1)

    def test_custom_permissions_excluded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_report(directory, {
                "package_name": "com.example.health",
                "uses_permission": [
                    {"name": "com.example.CUSTOM_PERMISSION"}
                ],
            })

            findings = load_manifest_findings(
                path, "com.example.health"
            )

            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
