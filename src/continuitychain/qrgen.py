"""
QR Code Generation for ContinuityChain public verification
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional, Union

import qrcode
from qrcode.constants import ERROR_CORRECT_M


def generate_verification_qr(
    verification_url: str,
    output_path: Union[str, Path],
    box_size: int = 8,
    border: int = 2,
) -> Path:
    """
    Generate a QR code that points to a public verification URL.
    """
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(verification_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    img.save(str(out))
    return out


def generate_payload_qr(
    payload: dict,
    output_path: Union[str, Path],
    box_size: int = 6,
    border: int = 2,
) -> Path:
    """
    Generate a QR containing a compact JSON payload (for offline-ish demo).
    Prefer URL-based QR for production.
    """
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    # Keep payload reasonably small
    if len(data) > 1200:
        # Minimal payload
        data = json.dumps(
            {
                "s": "CC",
                "id": payload.get("asset_id"),
                "h": payload.get("asset_hash", "")[:32],
                "st": payload.get("overall_status"),
            },
            separators=(",", ":"),
        )
    qr = qrcode.QRCode(
        version=None,
        error_correction=ERROR_CORRECT_M,
        box_size=box_size,
        border=border,
    )
    qr.add_data(data)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#030509", back_color="#F4F3EF")
    img.save(str(out))
    return out