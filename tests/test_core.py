"""
ContinuityChain MVP Unit & Integration Tests
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import pytest

# Ensure source is importable
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from continuitychain.crypto import (
    generate_keypair,
    sha256_bytes,
    sha256_file,
    sign_manifest,
    verify_signature,
    key_id_from_public,
)
from continuitychain.engine import ContinuityChainEngine
from continuitychain.models import LicenseType, ContinuityChainManifest


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    f = tmp_path / "scene_001.txt"
    f.write_text("AI Cinema test frame data — ContinuityChain demo content.\n" * 20)
    return f


@pytest.fixture
def registry(tmp_path: Path) -> Path:
    return tmp_path / "registry"


def test_sha256_file(sample_file: Path):
    h1 = sha256_file(sample_file)
    h2 = sha256_file(sample_file)
    assert h1 == h2
    assert len(h1) == 64
    assert all(c in "0123456789abcdef" for c in h1)


def test_ed25519_sign_verify():
    priv, pub = generate_keypair()
    payload = {"hello": "world", "n": 42}
    sig = sign_manifest(payload, priv)
    assert verify_signature(payload, sig, pub) is True
    # Tamper
    payload["n"] = 43
    assert verify_signature(payload, sig, pub) is False


def test_register_and_verify(sample_file: Path, registry: Path):
    engine = ContinuityChainEngine(registry)
    manifest = engine.register_asset(
        file_path=sample_file,
        creator_id="creator-001",
        creator_name="Test Filmmaker",
        model="DemoDiffusion",
        model_version="1.5",
        lora=["cinematic-style-v2"],
        prompt="A wide cinematic shot of a neon city at night",
        generation_settings={"steps": 30, "cfg": 7.5},
        license_type=LicenseType.CC_BY,
        usage_permissions=["display", "non-commercial"],
    )
    assert manifest.asset.asset_id.startswith("CC-ASSET-")
    assert manifest.signature is not None
    assert manifest.signature.algorithm == "Ed25519"
    assert manifest.creation.model == "DemoDiffusion"
    assert "cinematic-style-v2" in manifest.creation.lora

    # Verify with stored copy
    result = engine.verify_asset(manifest.asset.asset_id)
    assert result.manifest_valid is True
    assert result.hash_match is True
    assert result.signature_valid is True
    assert result.overall_status in ("VERIFIED", "VERIFIED_WITH_WARNINGS")
    assert any("DECLARED" in w or "declared" in w.lower() for w in result.warnings)


def test_hash_mismatch_detected(sample_file: Path, registry: Path, tmp_path: Path):
    engine = ContinuityChainEngine(registry)
    manifest = engine.register_asset(
        file_path=sample_file,
        creator_id="creator-001",
        model="TestModel",
    )
    # Modify a copy
    tampered = tmp_path / "tampered.txt"
    tampered.write_text(sample_file.read_text() + "\nTAMPERED")
    result = engine.verify_asset(manifest.asset.asset_id, file_path=tampered)
    assert result.hash_match is False
    assert result.overall_status == "FAILED"
    assert any("hash" in e.lower() for e in result.errors)


def test_signature_tamper_detected(sample_file: Path, registry: Path):
    engine = ContinuityChainEngine(registry)
    manifest = engine.register_asset(
        file_path=sample_file,
        creator_id="creator-001",
        model="TestModel",
    )
    # Tamper manifest on disk
    path = registry / "manifests" / f"{manifest.asset.asset_id}.json"
    data = json.loads(path.read_text())
    data["creation"]["prompt"] = "HACKED PROMPT"
    path.write_text(json.dumps(data, indent=2))

    result = engine.verify_asset(manifest.asset.asset_id)
    assert result.signature_valid is False
    assert result.overall_status == "FAILED"


def test_list_assets(sample_file: Path, registry: Path):
    engine = ContinuityChainEngine(registry)
    m1 = engine.register_asset(sample_file, creator_id="c1", model="M1")
    m2 = engine.register_asset(sample_file, creator_id="c2", model="M2")
    assets = engine.list_assets()
    ids = {a["asset_id"] for a in assets}
    assert m1.asset.asset_id in ids
    assert m2.asset.asset_id in ids


def test_public_payload(sample_file: Path, registry: Path):
    engine = ContinuityChainEngine(registry)
    m = engine.register_asset(
        sample_file,
        creator_id="c1",
        creator_name="Alice",
        model="Flux",
        prompt="test",
    )
    payload = engine.get_public_verification_payload(m.asset.asset_id)
    assert payload["asset_id"] == m.asset.asset_id
    assert payload["signature_valid"] is True
    assert "verification_note" in payload
    assert "Hash proves file integrity" in payload["verification_note"]


def test_manifest_schema_roundtrip(sample_file: Path, registry: Path):
    engine = ContinuityChainEngine(registry)
    m = engine.register_asset(sample_file, creator_id="c1", model="X")
    loaded = engine.load_manifest(m.asset.asset_id)
    assert loaded.asset.asset_id == m.asset.asset_id
    assert ContinuityChainManifest.model_validate(json.loads(loaded.to_json()))


def test_key_id_stable(registry: Path):
    e1 = ContinuityChainEngine(registry)
    kid1 = e1.key_id
    e2 = ContinuityChainEngine(registry)
    assert e2.key_id == kid1
    assert kid1.startswith("key-")