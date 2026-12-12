#!/usr/bin/env python3
"""
ContinuityChain CLI — ContinuityChain Provenance & Rights Ledger
Cloud Dynasty Project
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Allow running from source tree
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from continuitychain.engine import ContinuityChainEngine
from continuitychain.models import LicenseType
from continuitychain.qrgen import generate_payload_qr, generate_verification_qr


def cmd_register(args: argparse.Namespace) -> int:
    engine = ContinuityChainEngine(args.registry)
    license_map = {m.value: m for m in LicenseType}
    lic = license_map.get(args.license, LicenseType.ALL_RIGHTS_RESERVED)

    lora_list = [x.strip() for x in (args.lora or "").split(",") if x.strip()] or None
    settings = {}
    if args.settings:
        settings = json.loads(args.settings)

    manifest = engine.register_asset(
        file_path=args.file,
        creator_id=args.creator,
        creator_name=args.creator_name,
        model=args.model,
        model_version=args.model_version,
        lora=lora_list,
        prompt=args.prompt,
        generation_settings=settings,
        license_type=lic,
        usage_permissions=[p.strip() for p in (args.permissions or "").split(",") if p.strip()],
        parent_assets=[p.strip() for p in (args.parents or "").split(",") if p.strip()] or None,
        copy_asset=not args.no_copy,
    )
    print(json.dumps(json.loads(manifest.to_json()), indent=2))
    print(f"\n[OK] Registered asset_id={manifest.asset.asset_id}", file=sys.stderr)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    engine = ContinuityChainEngine(args.registry)
    result = engine.verify_asset(args.asset_id, file_path=args.file)
    print(json.dumps(result.model_dump(mode="json"), indent=2))
    print(f"\n[STATUS] {result.overall_status}", file=sys.stderr)
    return 0 if result.overall_status in ("VERIFIED", "VERIFIED_WITH_WARNINGS") else 1


def cmd_list(args: argparse.Namespace) -> int:
    engine = ContinuityChainEngine(args.registry)
    assets = engine.list_assets()
    print(json.dumps(assets, indent=2))
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    engine = ContinuityChainEngine(args.registry)
    manifest = engine.load_manifest(args.asset_id)
    print(manifest.to_json(indent=2))
    return 0


def cmd_qr(args: argparse.Namespace) -> int:
    engine = ContinuityChainEngine(args.registry)
    payload = engine.get_public_verification_payload(args.asset_id)
    out = Path(args.output)
    if args.url:
        generate_verification_qr(args.url, out)
        print(f"[OK] URL QR written to {out}", file=sys.stderr)
    else:
        generate_payload_qr(payload, out)
        print(f"[OK] Payload QR written to {out}", file=sys.stderr)
    print(json.dumps(payload, indent=2))
    return 0


def cmd_pubkey(args: argparse.Namespace) -> int:
    engine = ContinuityChainEngine(args.registry)
    print(engine.public_key_pem)
    print(f"key_id={engine.key_id}", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="continuitychain",
        description="ContinuityChain — Provenance & Rights Ledger for AI Cinema (Cloud Dynasty)",
    )
    p.add_argument(
        "--registry",
        default="./cc_registry",
        help="Path to registry directory (default: ./cc_registry)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    # register
    r = sub.add_parser("register", help="Register an asset and produce signed manifest")
    r.add_argument("file", help="Path to asset file")
    r.add_argument("--creator", required=True, help="Creator ID")
    r.add_argument("--creator-name", default=None)
    r.add_argument("--model", default=None)
    r.add_argument("--model-version", default=None)
    r.add_argument("--lora", default=None, help="Comma-separated LoRA names")
    r.add_argument("--prompt", default=None)
    r.add_argument("--settings", default=None, help="JSON string of generation settings")
    r.add_argument(
        "--license",
        default="all-rights-reserved",
        help="License type (all-rights-reserved, CC-BY-4.0, CC0-1.0, ...)",
    )
    r.add_argument("--permissions", default=None, help="Comma-separated usage permissions")
    r.add_argument("--parents", default=None, help="Comma-separated parent asset IDs")
    r.add_argument("--no-copy", action="store_true", help="Do not copy file into registry")
    r.set_defaults(func=cmd_register)

    # verify
    v = sub.add_parser("verify", help="Verify asset integrity and signature")
    v.add_argument("asset_id")
    v.add_argument("--file", default=None, help="Path to file to hash-check")
    v.set_defaults(func=cmd_verify)

    # list
    l = sub.add_parser("list", help="List registered assets")
    l.set_defaults(func=cmd_list)

    # show
    s = sub.add_parser("show", help="Show full manifest")
    s.add_argument("asset_id")
    s.set_defaults(func=cmd_show)

    # qr
    q = sub.add_parser("qr", help="Generate verification QR code")
    q.add_argument("asset_id")
    q.add_argument("-o", "--output", default="verification_qr.png")
    q.add_argument("--url", default=None, help="Public verification URL (preferred)")
    q.set_defaults(func=cmd_qr)

    # pubkey
    pk = sub.add_parser("pubkey", help="Print registry public key (PEM)")
    pk.set_defaults(func=cmd_pubkey)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())