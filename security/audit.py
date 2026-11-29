
import json
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


class AuditLogger:
    def __init__(self, log_path=None):
        self.log_path = (
            Path(log_path)
            if log_path is not None
            else Path("data/audit_events.jsonl")
        )

    def record(self, tool_name, authorized, reason):
        event = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),
            "tool_name": tool_name,
            "authorized": bool(authorized),
            "reason": reason,
        }

        self.log_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with self.log_path.open(
            "a", encoding="utf-8"
        ) as file:
            file.write(json.dumps(event) + "\n")

        return event


    def record_permission_resolution(
        self,
        app_id,
        permission,
        action,
        evidence_ids,
        policy_persisted=False,
    ):
        """Record a user-confirmed permission review action."""

        event = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "permission_resolution",
            "app_id": app_id,
            "permission": permission,
            "action": action,
            "evidence_ids": list(evidence_ids),
            "policy_persisted": bool(policy_persisted),
            "android_os_enforced": False,
        }

        self.log_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        with self.log_path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event) + "\n")

        return event


if __name__ == "__main__":
    logger = AuditLogger()

    logger.record(
        "discover_app",
        True,
        "Approved app discovery request.",
    )

    logger.record(
        "delete_private_files",
        False,
        "Tool is not allowlisted.",
    )

    print("Audit events saved successfully.")
