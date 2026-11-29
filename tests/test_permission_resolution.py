
import unittest

from fastapi.testclient import TestClient
from backend.main import app


class TestPermissionResolution(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_valid_camera_deny(self):
        response = self.client.post(
            "/api/permissions/resolve",
            json={
                "app_id": "com.betterhelp",
                "permission": "camera",
                "action": "deny",
                "evidence_ids": [
                    "manifest:com.betterhelp:android.permission.CAMERA"
                ],
            },
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], "recorded")
        self.assertEqual(data["updated_decision"], "DENY")
        self.assertFalse(data["policy_persisted"])
        self.assertFalse(data["android_os_enforced"])
        self.assertTrue(data["audit_event_id"])

    def test_fake_evidence_rejected(self):
        response = self.client.post(
            "/api/permissions/resolve",
            json={
                "app_id": "com.betterhelp",
                "permission": "camera",
                "action": "deny",
                "evidence_ids": ["manifest:fake-evidence"],
            },
        )

        self.assertEqual(response.status_code, 400)

    def test_unknown_permission_rejected(self):
        response = self.client.post(
            "/api/permissions/resolve",
            json={
                "app_id": "com.betterhelp",
                "permission": "unknown_permission",
                "action": "deny",
                "evidence_ids": ["manifest:fake-evidence"],
            },
        )

        self.assertEqual(response.status_code, 400)

    def test_permanent_approval_not_falsely_saved(self):
        response = self.client.post(
            "/api/permissions/resolve",
            json={
                "app_id": "com.betterhelp",
                "permission": "camera",
                "action": "always_allow",
                "evidence_ids": [
                    "manifest:com.betterhelp:android.permission.CAMERA"
                ],
            },
        )

        self.assertEqual(response.status_code, 409)

    def test_wrong_app_rejected(self):
        response = self.client.post(
            "/api/permissions/resolve",
            json={
                "app_id": "com.unknown.app",
                "permission": "camera",
                "action": "deny",
                "evidence_ids": [
                    "manifest:com.betterhelp:android.permission.CAMERA"
                ],
            },
        )

        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
