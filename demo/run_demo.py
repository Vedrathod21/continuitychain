#!/usr/bin/env python3
"""
ContinuityChain Demo — End-to-end registration, verification, QR
Cloud Dynasty · ContinuityChain MVP
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from continuitychain.engine import ContinuityChainEngine
from continuitychain.models import LicenseType
from continuitychain.qrgen import generate_payload_qr, generate_verification_qr


def main() -> None:
    demo_dir = Path(__file__).resolve().parent
    registry = demo_dir / "demo_registry"
    sample = demo_dir / "sample_assets"
    sample.mkdir(exist_ok=True)

    # Create sample "AI cinema" assets
    scene1 = sample / "scene_neon_city.txt"
    scene1.write_text(
        "ContinuityChain Demo Asset — Neon City Night Scene\n"
        "Generated for provenance demonstration.\n"
        "This file represents an AI-generated cinematic frame metadata placeholder.\n"
        * 15
    )
    scene2 = sample / "scene_derivative.txt"
    scene2.write_text(scene1.read_text() + "\n--- Derivative edit pass ---\n")

    engine = ContinuityChainEngine(registry)

    print("=" * 60)
    print("CONTINUITYCHAIN DEMO — Cloud Dynasty")
    print("Provenance & Rights Ledger for AI Cinema")
    print("=" * 60)
    print(f"Registry public key_id: {engine.key_id}")
    print()

    # Register primary asset
    m1 = engine.register_asset(
        file_path=scene1,
        creator_id="dynasty-studio-01",
        creator_name="Cloud Dynasty Studio",
        model="CinematicDiffusion-XL",
        model_version="2.1",
        lora=["neon-noir-v3", "anamorphic-lens"],
        prompt=(
            "Ultra-wide cinematic establishing shot of a rain-soaked neon metropolis "
            "at night, volumetric fog, anamorphic bokeh, 35mm film grain"
        ),
        generation_settings={
            "steps": 40,
            "cfg_scale": 7.0,
            "sampler": "DPM++ 2M Karras",
            "seed": 424242,
            "resolution": "1920x1080",
        },
        license_type=LicenseType.CC_BY,
        usage_permissions=["display", "share", "adapt-with-attribution"],
    )
    print(f"[1] Registered primary asset: {m1.asset.asset_id}")
    print(f"    Hash: {m1.asset.asset_hash[:32]}...")
    print(f"    Model: {m1.creation.model} {m1.creation.model_version}")
    print(f"    LoRAs: {m1.creation.lora}")

    # Register derivative
    m2 = engine.register_asset(
        file_path=scene2,
        creator_id="dynasty-studio-01",
        creator_name="Cloud Dynasty Studio",
        model="CinematicDiffusion-XL",
        model_version="2.1",
        lora=["neon-noir-v3"],
        prompt="Color-graded derivative of neon city scene, cooler palette",
        parent_assets=[m1.asset.asset_id],
        license_type=LicenseType.CC_BY,
        usage_permissions=["display", "share"],
    )
    print(f"[2] Registered derivative: {m2.asset.asset_id}")
    print(f"    Parents: {m2.provenance.parent_assets}")

    # Verify both
    print("\n--- Verification ---")
    for mid in (m1.asset.asset_id, m2.asset.asset_id):
        r = engine.verify_asset(mid)
        print(f"  {mid}: {r.overall_status}")
        if r.warnings:
            for w in r.warnings:
                print(f"    ! {w}")

    # QR codes
    qr_dir = demo_dir / "qr_output"
    qr_dir.mkdir(exist_ok=True)
    payload = engine.get_public_verification_payload(m1.asset.asset_id)
    qr_path = qr_dir / f"{m1.asset.asset_id}_qr.png"
    generate_payload_qr(payload, qr_path)
    print(f"\n[QR] Written: {qr_path}")

    # Also a URL-style QR (example public portal)
    url = f"https://verify.continuitychain.example/asset/{m1.asset.asset_id}"
    url_qr = qr_dir / f"{m1.asset.asset_id}_url_qr.png"
    generate_verification_qr(url, url_qr)
    print(f"[QR] URL QR: {url_qr}")

    # Dump public payload
    out_json = demo_dir / "verification_payload.json"
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[JSON] Public payload: {out_json}")

    print("\n" + "=" * 60)
    print("DEMO COMPLETE — All core flows exercised and verified.")
    print("=" * 60)


if __name__ == "__main__":
    main()