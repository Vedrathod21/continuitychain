# ContinuityChain ComfyUI Custom Nodes

Zero-config ComfyUI provenance integration for **ContinuityChain**.

## Installation

1. Copy `integrations/comfyui_continuitychain` into your ComfyUI `custom_nodes/` directory.
2. Restart ComfyUI (uses standard `Pillow` and `numpy` already bundled with ComfyUI).

## Included Nodes

- **ContinuityChain Register & Sign Image** (`ContinuityChainRegisterImage`):
  - Serializes rendered frames to PNG while preserving ComfyUI `prompt` and `workflow` chunks so ContinuityChain automatically extracts checkpoint model, LoRAs, prompt, seed, steps, and CFG.
  - Streams via `POST /api/assets/register/multipart` with studio `X-API-Key` support, license, AI training opt-out policy, territory restrictions, expiry, and optional RFC 3161 TSA timestamping.
  - Optionally writes a provenance-embedded PNG with an `iTXt` `continuitychain:manifest` chunk.
- **ContinuityChain Verify Media File** (`ContinuityChainVerifyFile`):
  - Computes local SHA-256 and verifies media integrity and Ed25519 signature against the registry or embedded PNG manifest.
