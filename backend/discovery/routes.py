"""FastAPI routes for discovery and evidence. Mount with app.include_router(router)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from .collector import collect_evidence, discover
from .contract_adapter import to_contract
from .input_parser import InputError, is_package_id

router = APIRouter(prefix="/api", tags=["discovery"])


class DiscoverRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=300,
                       description="App name, package ID, or https://play.google.com link")


class EvidenceRequest(BaseModel):
    package_id: str = Field(..., min_length=3, max_length=255)
    confirmed: bool = Field(False, description="User confirmed this is the intended app")


@router.post("/discover")
def api_discover(req: DiscoverRequest):
    try:
        return discover(req.query)
    except InputError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/evidence")
def api_evidence(req: EvidenceRequest):
    if not is_package_id(req.package_id):
        raise HTTPException(status_code=400, detail="invalid package ID")
    if not req.confirmed:
        raise HTTPException(status_code=409, detail="user must confirm the app before evidence collection")
    bundle = collect_evidence(req.package_id)
    return to_contract(bundle)
