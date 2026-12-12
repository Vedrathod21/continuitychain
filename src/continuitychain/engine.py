"""
ContinuityChain Core Engine
Asset registration, manifest generation, verification
"""

from __future__ import annotations

import json
import mimetypes
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from .crypto import (
    generate_keypair,
    key_id_from_public,
    load_private_key,
    load_public_key,
    public_key_fingerprint,
    serialize_private_key,
    serialize_public_key,
    sha256_file,
    sign_manifest,
    verify_signature,
)
from .models import (
    AICreationInfo,
    AssetInfo,
    AssetType,
    ContinuityChainManifest,
    CreatorInfo,
    LicenseType,
    ProvenanceEvent,
    ProvenanceInfo,
    RightsInfo,
    RightsStatus,
    SignatureInfo,
    VerificationResult,
    generate_asset_id,
    utc_now_iso,
)


class ContinuityChainEngine:
    """
    Main engine for ContinuityChain MVP.
    File-based registry + cryptographic manifests.
    """

    def __init__(self, registry_dir: Union[str, Path]):
        self.registry_dir = Path(registry_dir)
        self.registry_dir.mkdir(parents=True, exist_ok=True)
        self.keys_dir = self.registry_dir / "keys"
        self.keys_dir.mkdir(exist_ok=True)
        self.assets_dir = self.registry_dir / "assets"
        self.assets_dir.mkdir(exist_ok=True)
        self.manifests_dir = self.registry_dir / "manifests"
        self.manifests_dir.mkdir(exist_ok=True)
        self.qr_dir = self.registry_dir / "qr"
        self.qr_dir.mkdir(exist_ok=True)

        self._private_key = None
        self._public_key = None
        self._key_id: Optional[str] = None
        self._load_or_create_keys()

    def _load_or_create_keys(self) -> None:
        priv_path = self.keys_dir / "signing_key.pem"
        pub_path = self.keys_dir / "public_key.pem"
        if priv_path.exists() and pub_path.exists():
            self._private_key = load_private_key(priv_path.read_bytes())
            self._public_key = load_public_key(pub_path.read_bytes())
        else:
            self._private_key, self._public_key = generate_keypair()
            priv_path.write_bytes(serialize_private_key(self._private_key))
            pub_path.write_bytes(serialize_public_key(self._public_key))
            # Restrict private key permissions where possible
            try:
                priv_path.chmod(0o600)
            except Exception:
                pass
        self._key_id = key_id_from_public(self._public_key)

    @property
    def public_key_pem(self) -> str:
        return serialize_public_key(self._public_key).decode("utf-8")

    @property
    def key_id(self) -> str:
        return self._key_id or "unknown"

    def detect_asset_type(self, file_path: Path) -> AssetType:
        mime, _ = mimetypes.guess_type(str(file_path))
        if mime:
            if mime.startswith("image/"):
                return AssetType.IMAGE
            if mime.startswith("video/"):
                return AssetType.VIDEO
            if mime.startswith("audio/"):
                return AssetType.AUDIO
        suffix = file_path.suffix.lower()
        if suffix in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff"}:
            return AssetType.IMAGE
        if suffix in {".mp4", ".mov", ".avi", ".mkv", ".webm"}:
            return AssetType.VIDEO
        if suffix in {".mp3", ".wav", ".flac", ".ogg", ".aac"}:
            return AssetType.AUDIO
        if suffix in {".blend", ".aep", ".prproj", ".psd", ".ai"}:
            return AssetType.PROJECT
        return AssetType.OTHER

    def register_asset(
        self,
        file_path: Union[str, Path],
        creator_id: str,
        creator_name: Optional[str] = None,
        model: Optional[str] = None,
        model_version: Optional[str] = None,
        lora: Optional[List[str]] = None,
        prompt: Optional[str] = None,
        generation_settings: Optional[Dict[str, Any]] = None,
        license_type: LicenseType = LicenseType.ALL_RIGHTS_RESERVED,
        usage_permissions: Optional[List[str]] = None,
        parent_assets: Optional[List[str]] = None,
        copy_asset: bool = True,
        extra: Optional[Dict[str, Any]] = None,
    ) -> ContinuityChainManifest:
        """
        Register an AI Cinema asset:
        1. Hash file
        2. Build metadata
        3. Sign manifest
        4. Persist
        """
        src = Path(file_path)
        if not src.is_file():
            raise FileNotFoundError(f"Asset file not found: {src}")

        asset_hash = sha256_file(src)
        asset_type = self.detect_asset_type(src)
        asset_id = generate_asset_id()
        file_size = src.stat().st_size
        mime, _ = mimetypes.guess_type(str(src))

        # Optionally store a copy under assets/
        stored_name = f"{asset_id}_{src.name}"
        if copy_asset:
            dest = self.assets_dir / stored_name
            shutil.copy2(src, dest)
            stored_path = dest
        else:
            stored_path = src

        asset_info = AssetInfo(
            asset_id=asset_id,
            asset_type=asset_type,
            file_name=src.name,
            asset_hash=asset_hash,
            mime_type=mime,
            file_size_bytes=file_size,
        )

        creation = None
        if model or prompt:
            creation = AICreationInfo(
                model=model or "unknown",
                model_version=model_version,
                lora=lora or [],
                prompt=prompt,
                generation_settings=generation_settings or {},
            )

        rights = RightsInfo(
            creator=CreatorInfo(creator_id=creator_id, display_name=creator_name),
            license=license_type,
            usage_permissions=usage_permissions or [],
            status=RightsStatus.DECLARED,
        )

        events = [
            ProvenanceEvent(
                event_type="registration",
                actor=creator_id,
                description=f"Asset registered on ContinuityChain. Hash={asset_hash[:16]}...",
            )
        ]
        if parent_assets:
            events.append(
                ProvenanceEvent(
                    event_type="derivation",
                    actor=creator_id,
                    description="Declared parent assets",
                    related_assets=parent_assets,
                )
            )

        provenance = ProvenanceInfo(
            parent_assets=parent_assets or [],
            events=events,
        )

        manifest = ContinuityChainManifest(
            asset=asset_info,
            creation=creation,
            rights=rights,
            provenance=provenance,
            extra=extra or {},
        )

        # Sign
        signable = manifest.to_signable_dict()
        sig_value = sign_manifest(signable, self._private_key)
        manifest.signature = SignatureInfo(
            algorithm="Ed25519",
            public_key_id=self.key_id,
            value=sig_value,
        )

        # Persist manifest
        manifest_path = self.manifests_dir / f"{asset_id}.json"
        manifest_path.write_text(manifest.to_json(indent=2), encoding="utf-8")

        # Index entry
        index_path = self.registry_dir / "index.json"
        index: Dict[str, Any] = {}
        if index_path.exists():
            index = json.loads(index_path.read_text(encoding="utf-8"))
        index[asset_id] = {
            "file_name": src.name,
            "hash": asset_hash,
            "registered_at": asset_info.registered_at,
            "manifest": str(manifest_path.name),
            "stored_as": stored_name if copy_asset else None,
        }
        index_path.write_text(json.dumps(index, indent=2), encoding="utf-8")

        return manifest

    def load_manifest(self, asset_id: str) -> ContinuityChainManifest:
        path = self.manifests_dir / f"{asset_id}.json"
        if not path.exists():
            raise FileNotFoundError(f"Manifest not found for asset: {asset_id}")
        data = json.loads(path.read_text(encoding="utf-8"))
        return ContinuityChainManifest.model_validate(data)

    def verify_asset(
        self,
        asset_id: str,
        file_path: Optional[Union[str, Path]] = None,
        public_key_pem: Optional[str] = None,
    ) -> VerificationResult:
        """
        Verify:
        - Manifest schema validity
        - Hash match (if file provided or stored)
        - Digital signature
        """
        errors: List[str] = []
        warnings: List[str] = []
        details: Dict[str, Any] = {}

        try:
            manifest = self.load_manifest(asset_id)
        except Exception as e:
            return VerificationResult(
                asset_id=asset_id,
                hash_match=False,
                signature_valid=False,
                manifest_valid=False,
                rights_status="unknown",
                errors=[f"Cannot load manifest: {e}"],
            )

        # Schema already validated by Pydantic
        manifest_valid = True

        # Resolve file for hash check
        hash_match = False
        target_file: Optional[Path] = None
        if file_path:
            target_file = Path(file_path)
        else:
            # Try stored copy
            index_path = self.registry_dir / "index.json"
            if index_path.exists():
                index = json.loads(index_path.read_text(encoding="utf-8"))
                entry = index.get(asset_id)
                if entry and entry.get("stored_as"):
                    candidate = self.assets_dir / entry["stored_as"]
                    if candidate.exists():
                        target_file = candidate

        if target_file and target_file.is_file():
            current_hash = sha256_file(target_file)
            hash_match = current_hash == manifest.asset.asset_hash
            details["computed_hash"] = current_hash
            details["manifest_hash"] = manifest.asset.asset_hash
            if not hash_match:
                errors.append("Asset hash mismatch — file may have been modified.")
        else:
            warnings.append("No file provided or stored; hash verification skipped.")
            hash_match = True  # cannot fail if we cannot check; but note warning
            details["hash_check"] = "skipped"

        # Signature verification
        signature_valid = False
        if not manifest.signature:
            errors.append("Manifest has no signature.")
        else:
            pub_key = self._public_key
            if public_key_pem:
                try:
                    pub_key = load_public_key(public_key_pem.encode("utf-8"))
                except Exception as e:
                    errors.append(f"Invalid public key provided: {e}")
                    pub_key = None

            if pub_key:
                signable = manifest.to_signable_dict()
                signature_valid = verify_signature(
                    signable, manifest.signature.value, pub_key
                )
                details["public_key_id"] = manifest.signature.public_key_id
                details["expected_key_id"] = key_id_from_public(pub_key)
                if not signature_valid:
                    errors.append("Digital signature verification failed.")
                if manifest.signature.public_key_id != key_id_from_public(pub_key):
                    warnings.append(
                        "Manifest public_key_id does not match the key used for verification."
                    )

        rights_status = manifest.rights.status.value if manifest.rights else "unknown"
        details["license"] = manifest.rights.license.value if manifest.rights else None
        details["creator"] = (
            manifest.rights.creator.creator_id if manifest.rights else None
        )
        if manifest.creation:
            details["model"] = manifest.creation.model
            details["model_version"] = manifest.creation.model_version

        # Important honesty principle
        if rights_status == "declared":
            warnings.append(
                "Ownership/license is DECLARED only — not independently verified. "
                "Hash proves integrity, not copyright ownership."
            )

        return VerificationResult(
            asset_id=asset_id,
            hash_match=hash_match,
            signature_valid=signature_valid,
            manifest_valid=manifest_valid,
            rights_status=rights_status,
            details=details,
            warnings=warnings,
            errors=errors,
        )

    def list_assets(self) -> List[Dict[str, Any]]:
        index_path = self.registry_dir / "index.json"
        if not index_path.exists():
            return []
        index = json.loads(index_path.read_text(encoding="utf-8"))
        return [{"asset_id": k, **v} for k, v in index.items()]

    def get_public_verification_payload(self, asset_id: str) -> Dict[str, Any]:
        """Data safe for public verification page / QR payload."""
        manifest = self.load_manifest(asset_id)
        result = self.verify_asset(asset_id)
        return {
            "standard": "ContinuityChain",
            "version": "1.0",
            "asset_id": asset_id,
            "file_name": manifest.asset.file_name,
            "asset_type": manifest.asset.asset_type.value,
            "hash_algorithm": "SHA-256",
            "asset_hash": manifest.asset.asset_hash,
            "hash_match": result.hash_match,
            "signature_valid": result.signature_valid,
            "overall_status": result.overall_status,
            "rights_status": result.rights_status,
            "license": manifest.rights.license.value,
            "creator_id": manifest.rights.creator.creator_id,
            "creator_name": manifest.rights.creator.display_name,
            "model": manifest.creation.model if manifest.creation else None,
            "model_version": manifest.creation.model_version if manifest.creation else None,
            "lora": manifest.creation.lora if manifest.creation else [],
            "registered_at": manifest.asset.registered_at,
            "warnings": result.warnings,
            "verification_note": (
                "Hash proves file integrity. Signature proves manifest authenticity. "
                "Rights are declared by the registrant and are not independent legal proof of ownership."
            ),
        }