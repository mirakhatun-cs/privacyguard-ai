from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional, Dict, Any
from agent.policy_engine import PolicyEngine, DEFAULT_POLICY

app = FastAPI(title="PrivacyGuard AI Policy & Hybrid Engine")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class PermissionRequest(BaseModel):
    app_name: str
    app_category: str = "Mental Health & Wellness"
    permissions: List[str]
    justified_map: Optional[Dict[str, Optional[bool]]] = None
    evidence_map: Optional[Dict[str, List[str]]] = None
    user_policy: Optional[Dict[str, Any]] = None

@app.get("/api/policy")
def get_default_policy():
    return DEFAULT_POLICY

@app.post("/api/evaluate")
def evaluate_app_permissions(req: PermissionRequest):
    policy = req.user_policy or DEFAULT_POLICY
    engine = PolicyEngine(user_policy=policy)
    justified_map = req.justified_map or {}
    evidence_map = req.evidence_map or {}

    results = []
    for perm in req.permissions:
        res = engine.evaluate_permission(
            permission=perm,
            justified=justified_map.get(perm),
            evidence_ids=evidence_map.get(perm, []),
        )
        results.append(res)

    return {
        "app_name": req.app_name,
        "app_category": req.app_category,
        "cloud_processing_allowed": engine.is_cloud_processing_allowed(),
        "protection_level": policy.get("protection_level", "balanced"),
        "decisions": results,
    }
