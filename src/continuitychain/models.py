"""
ContinuityChain Data Models & Manifest Schema
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class AssetType(str, Enum):
    IMAGE = "image"
    VIDEO = "video"
    AUDIO = "audio"
    PROJECT = "project"
    OTHER = "other"


class RightsStatus(str, Enum):
    DECLARED = "declared"
    VERIFIED = "verified"
    LICENSED = "licensed"
    DISPUTED = "disputed"
    UNKNOWN = "unknown"


class LicenseType(str, Enum):
    ALL_RIGHTS_RESERVED = "all-rights-reserved"
    CC_BY = "CC-BY-4.0"
    CC_BY_SA = "CC-BY-SA-4.0"
    CC_BY_NC = "CC-BY-NC-4.0"
    CC0 = "CC0-1.0"
    CUSTOM = "custom"
    UNKNOWN = "unknown"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_asset_id() -> str:
    return f"CC-ASSET-{uuid4().hex[:12].upper()}"


class CreatorInfo(BaseModel):
    creator_id: str
    display_name: Optional[str] = None
    contact: Optional[str] = None


class ContributorInfo(BaseModel):
    contributor_id: str
    role: str
    display_name: Optional[str] = None


class AICreationInfo(BaseModel):
    model: str
    model_version: Optional[str] = None
    lora: List[str] = Field(default_factory=list)
    prompt: Optional[str] = None
    negative_prompt: Optional[str] = None
    generation_settings: Dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)
    seed: Optional[int] = None
    sampler: Optional[str] = None
    steps: Optional[int] = None
    cfg_scale: Optional[float] = None


class RightsInfo(BaseModel):
    creator: CreatorInfo
    contributors: List[ContributorInfo] = Field(default_factory=list)
    license: LicenseType = LicenseType.ALL_RIGHTS_RESERVED
    license_url: Optional[str] = None
    ownership_claim: str = "Declared by creator"
    usage_permissions: List[str] = Field(default_factory=list)
    status: RightsStatus = RightsStatus.DECLARED
    notes: Optional[str] = None


class ProvenanceEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: f"EVT-{uuid4().hex[:10].upper()}")
    event_type: str  # creation, modification, transfer, license_change, etc.
    timestamp: str = Field(default_factory=utc_now_iso)
    actor: Optional[str] = None
    description: Optional[str] = None
    related_assets: List[str] = Field(default_factory=list)


class ProvenanceInfo(BaseModel):
    parent_assets: List[str] = Field(default_factory=list)
    derivative_of: Optional[str] = None
    events: List[ProvenanceEvent] = Field(default_factory=list)


class SignatureInfo(BaseModel):
    algorithm: str = "Ed25519"
    public_key_id: str
    value: str  # hex signature
    signed_at: str = Field(default_factory=utc_now_iso)


class AssetInfo(BaseModel):
    asset_id: str = Field(default_factory=generate_asset_id)
    asset_type: AssetType
    file_name: str
    hash_algorithm: str = "SHA-256"
    asset_hash: str
    mime_type: Optional[str] = None
    file_size_bytes: Optional[int] = None
    registered_at: str = Field(default_factory=utc_now_iso)


class ContinuityChainManifest(BaseModel):
    """
    Signed JSON Manifest — ContinuityChain Standard v1.0
    """

    standard: str = "ContinuityChain"
    version: str = "1.0"
    asset: AssetInfo
    creation: Optional[AICreationInfo] = None
    rights: RightsInfo
    provenance: ProvenanceInfo = Field(default_factory=ProvenanceInfo)
    signature: Optional[SignatureInfo] = None
    extra: Dict[str, Any] = Field(default_factory=dict)

    def to_signable_dict(self) -> Dict[str, Any]:
        """Return dict without signature field for canonical signing."""
        data = self.model_dump(mode="json", exclude_none=True)
        data.pop("signature", None)
        return data

    def to_json(self, indent: Optional[int] = 2) -> str:
        return self.model_dump_json(indent=indent, exclude_none=True)


class VerificationResult(BaseModel):
    asset_id: str
    hash_match: bool
    signature_valid: bool
    manifest_valid: bool
    rights_status: str
    verified_at: str = Field(default_factory=utc_now_iso)
    details: Dict[str, Any] = Field(default_factory=dict)
    warnings: List[str] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)

    @property
    def overall_status(self) -> str:
        if not self.manifest_valid:
            return "INVALID"
        if self.errors or (not self.hash_match) or (not self.signature_valid):
            return "FAILED"
        if self.warnings:
            return "VERIFIED_WITH_WARNINGS"
        return "VERIFIED"