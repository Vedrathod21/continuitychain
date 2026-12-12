import hashlib
import io
import json
import os
import struct
import urllib.error
import urllib.request
import uuid
import zlib
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from PIL import Image, PngImagePlugin


def _build_multipart_body(
    fields: Dict[str, str],
    file_field: str,
    file_name: str,
    file_bytes: bytes,
    content_type: str = "image/png",
) -> Tuple[bytes, str]:
    boundary = f"----ContinuityChainBoundary{uuid.uuid4().hex}"
    chunks: List[bytes] = []

    for key, value in fields.items():
        if value == "":
            continue
        chunks.append(f"--{boundary}\r\n".encode("utf-8"))
        chunks.append(
            f'Content-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode(
                "utf-8"
            )
        )

    chunks.append(f"--{boundary}\r\n".encode("utf-8"))
    chunks.append(
        (
            f'Content-Disposition: form-data; name="{file_field}"; '
            f'filename="{file_name}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n"
        ).encode("utf-8")
    )
    chunks.append(file_bytes)
    chunks.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))

    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def _http_request_json(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    api_key: str = "",
) -> Dict[str, Any]:
    req_headers = dict(headers or {})
    if api_key.strip():
        req_headers["X-API-Key"] = api_key.strip()
    req = urllib.request.Request(url, data=body, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"ContinuityChain HTTP {exc.code}: {err_body}") from exc


def _embed_itxt_chunk_in_png(png_bytes: bytes, keyword: str, text: str) -> bytes:
    png_sig = b"\x89PNG\r\n\x1a\n"
    if not png_bytes.startswith(png_sig):
        raise ValueError("Input bytes are not a valid PNG")

    out = bytearray(png_sig)
    offset = 8
    keyword_bytes = keyword.encode("latin-1")
    text_bytes = text.encode("utf-8")
    itxt_data = keyword_bytes + b"\x00\x00\x00\x00\x00" + text_bytes
    itxt_crc = zlib.crc32(b"iTXt" + itxt_data) & 0xFFFFFFFF
    itxt_chunk = (
        struct.pack(">I", len(itxt_data))
        + b"iTXt"
        + itxt_data
        + struct.pack(">I", itxt_crc)
    )

    inserted = False
    while offset + 8 <= len(png_bytes):
        length = struct.unpack(">I", png_bytes[offset : offset + 4])[0]
        chunk_type = png_bytes[offset + 4 : offset + 8]
        chunk_end = offset + 12 + length
        chunk = png_bytes[offset:chunk_end]
        if chunk_type == b"IEND" and not inserted:
            out.extend(itxt_chunk)
            inserted = True
        out.extend(chunk)
        offset = chunk_end

    if not inserted:
        out.extend(itxt_chunk)
    return bytes(out)


class ContinuityChainRegisterImage:
    """ComfyUI node that signs rendered frames with ContinuityChain and embeds provenance."""

    CATEGORY = "ContinuityChain/Provenance"
    RETURN_TYPES = ("IMAGE", "STRING", "STRING")
    RETURN_NAMES = ("image", "asset_id", "manifest_json")
    FUNCTION = "register_image"
    OUTPUT_NODE = True

    @classmethod
    def INPUT_TYPES(cls) -> Dict[str, Any]:
        return {
            "required": {
                "image": ("IMAGE",),
                "creator_id": ("STRING", {"default": "comfyui-studio"}),
                "registry_url": ("STRING", {"default": "http://127.0.0.1:3000"}),
                "license_type": (
                    [
                        "all-rights-reserved",
                        "CC-BY-4.0",
                        "CC-BY-SA-4.0",
                        "CC-BY-NC-4.0",
                        "CC0-1.0",
                        "custom",
                        "unknown",
                    ],
                    {"default": "all-rights-reserved"},
                ),
                "ai_training_policy": (
                    ["prohibited", "licensed-only", "permitted", "unspecified"],
                    {"default": "prohibited"},
                ),
            },
            "optional": {
                "api_key": ("STRING", {"default": ""}),
                "creator_name": ("STRING", {"default": ""}),
                "model_override": ("STRING", {"default": ""}),
                "redact_prompt": ("BOOLEAN", {"default": False}),
                "parent_assets": ("STRING", {"default": ""}),
                "territory": ("STRING", {"default": ""}),
                "expires_at": ("STRING", {"default": ""}),
                "tsa_url": ("STRING", {"default": ""}),
                "embed_manifest_png": ("BOOLEAN", {"default": True}),
                "output_png_path": ("STRING", {"default": ""}),
            },
            "hidden": {
                "prompt": "PROMPT",
                "extra_pnginfo": "EXTRA_PNGINFO",
            },
        }

    def register_image(
        self,
        image: Any,
        creator_id: str,
        registry_url: str,
        license_type: str,
        ai_training_policy: str,
        api_key: str = "",
        creator_name: str = "",
        model_override: str = "",
        redact_prompt: bool = False,
        parent_assets: str = "",
        territory: str = "",
        expires_at: str = "",
        tsa_url: str = "",
        embed_manifest_png: bool = True,
        output_png_path: str = "",
        prompt: Optional[Dict[str, Any]] = None,
        extra_pnginfo: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Any, str, str]:
        frame_np = image[0].cpu().numpy() if hasattr(image[0], "cpu") else np.asarray(image[0])
        arr = np.clip(frame_np * 255.0, 0, 255).astype(np.uint8)
        pil_img = Image.fromarray(arr)

        png_meta = PngImagePlugin.PngInfo()
        if prompt is not None:
            png_meta.add_text("prompt", json.dumps(prompt))
        if extra_pnginfo:
            for k, v in extra_pnginfo.items():
                png_meta.add_text(str(k), json.dumps(v))

        buf = io.BytesIO()
        pil_img.save(buf, format="PNG", pnginfo=png_meta)
        png_bytes = buf.getvalue()

        base = registry_url.rstrip("/")
        fields: Dict[str, str] = {
            "creatorId": creator_id.strip() or "comfyui-studio",
            "creatorName": creator_name.strip(),
            "model": model_override.strip(),
            "licenseType": license_type,
            "aiTrainingPolicy": ai_training_policy,
            "redactPrompt": "true" if redact_prompt else "false",
            "parentAssets": parent_assets.strip(),
            "territory": territory.strip(),
            "expiresAt": expires_at.strip(),
        }

        body, content_type = _build_multipart_body(
            fields=fields,
            file_field="file",
            file_name=f"comfyui_{uuid.uuid4().hex[:8]}.png",
            file_bytes=png_bytes,
            content_type="image/png",
        )

        manifest = _http_request_json(
            url=f"{base}/api/assets/register/multipart",
            method="POST",
            body=body,
            headers={"Content-Type": content_type},
            api_key=api_key,
        )
        asset_id = str((manifest.get("asset") or {}).get("asset_id") or "")

        if tsa_url.strip() and asset_id:
            tsa_resp = _http_request_json(
                url=f"{base}/api/assets/{asset_id}/timestamp",
                method="POST",
                body=json.dumps({"tsaUrl": tsa_url.strip()}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                api_key=api_key,
            )
            if isinstance(tsa_resp.get("manifest"), dict):
                manifest = tsa_resp["manifest"]

        clean_manifest = {
            k: v for k, v in manifest.items() if not str(k).startswith("_")
        }
        manifest_json = json.dumps(clean_manifest, indent=2)

        if output_png_path.strip():
            out_bytes = (
                _embed_itxt_chunk_in_png(
                    png_bytes, "continuitychain:manifest", manifest_json
                )
                if embed_manifest_png
                else png_bytes
            )
            os.makedirs(os.path.dirname(os.path.abspath(output_png_path)), exist_ok=True)
            with open(output_png_path, "wb") as fh:
                fh.write(out_bytes)

        return (image, asset_id, manifest_json)


class ContinuityChainVerifyFile:
    """ComfyUI node that verifies local media integrity against a ContinuityChain registry."""

    CATEGORY = "ContinuityChain/Provenance"
    RETURN_TYPES = ("BOOLEAN", "STRING", "STRING")
    RETURN_NAMES = ("verified", "overall_status", "report_json")
    FUNCTION = "verify_file"

    @classmethod
    def INPUT_TYPES(cls) -> Dict[str, Any]:
        return {
            "required": {
                "file_path": ("STRING", {"default": ""}),
                "registry_url": ("STRING", {"default": "http://127.0.0.1:3000"}),
            },
            "optional": {
                "asset_id": ("STRING", {"default": ""}),
                "public_key_pem": ("STRING", {"default": ""}),
                "api_key": ("STRING", {"default": ""}),
            },
        }

    def verify_file(
        self,
        file_path: str,
        registry_url: str,
        asset_id: str = "",
        public_key_pem: str = "",
        api_key: str = "",
    ) -> Tuple[bool, str, str]:
        with open(file_path, "rb") as fh:
            raw = fh.read()
        sha256_hex = hashlib.sha256(raw).hexdigest()
        base = registry_url.rstrip("/")

        if asset_id.strip():
            result = _http_request_json(
                url=f"{base}/api/assets/{asset_id.strip()}/verify",
                method="POST",
                body=json.dumps(
                    {
                        "assetHash": sha256_hex,
                        "publicKeyPem": public_key_pem.strip() or None,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                api_key=api_key,
            )
        else:
            body, content_type = _build_multipart_body(
                fields={"publicKeyPem": public_key_pem.strip()},
                file_field="file",
                file_name=os.path.basename(file_path) or "media.png",
                file_bytes=raw,
                content_type="application/octet-stream",
            )
            result = _http_request_json(
                url=f"{base}/api/verify/multipart",
                method="POST",
                body=body,
                headers={"Content-Type": content_type},
                api_key=api_key,
            )

        status = str(result.get("overall_status") or "UNKNOWN")
        ok = status in ("VERIFIED", "VERIFIED_WITH_WARNINGS")
        return (ok, status, json.dumps(result, indent=2))


NODE_CLASS_MAPPINGS = {
    "ContinuityChainRegisterImage": ContinuityChainRegisterImage,
    "ContinuityChainVerifyFile": ContinuityChainVerifyFile,
}

NODE_DISPLAY_NAME_MAPPINGS = {
    "ContinuityChainRegisterImage": "ContinuityChain Register & Sign Image",
    "ContinuityChainVerifyFile": "ContinuityChain Verify Media File",
}
