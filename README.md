# ContinuityChain

**Provenance & Rights Ledger for AI Cinema**  
*Cloud Dynasty — Beyond Boundaries. Beyond Time.*

---

## What it is

ContinuityChain gives every AI-generated cinematic asset a verifiable identity:

- **SHA-256** file integrity
- **Ed25519** signed JSON manifests
- AI **model / version / LoRA / prompt** metadata
- **Creator & contributor** attribution
- **License & usage rights** declarations
- **Parent–child** provenance links
- **QR** public verification

> Hash proves integrity. Signature proves the manifest was not altered.  
> Rights are *declared* by the registrant — they are not independent legal proof of ownership.

---

## Quick start

```bash
# Install
pip install -r requirements.txt

# Run tests
PYTHONPATH=src python -m pytest tests/ -v

# Demo (registers sample assets, verifies, writes QR)
PYTHONPATH=src python demo/run_demo.py

# CLI
PYTHONPATH=src python -m continuitychain.cli register path/to/asset.mp4 \
  --creator studio-01 --creator-name "My Studio" \
  --model "Flux-Cinematic" --model-version "1.0" \
  --lora "film-grain,anamorphic" \
  --prompt "wide night city shot" \
  --license CC-BY-4.0 \
  --registry ./my_registry

PYTHONPATH=src python -m continuitychain.cli verify CC-ASSET-XXXXXXXX --registry ./my_registry
PYTHONPATH=src python -m continuitychain.cli qr CC-ASSET-XXXXXXXX -o verify.png --registry ./my_registry
```

---

## Architecture (MVP)

```
Asset File
    │
    ▼
Asset Identity Engine ──► SHA-256 hash + Asset ID
    │
    ▼
AI Metadata Engine ─────► model, LoRA, prompt, settings
    │
    ▼
Rights Registry ────────► creator, license, permissions
    │
    ▼
Provenance Engine ──────► parents, events, timeline
    │
    ▼
Cryptographic Engine ───► canonical JSON + Ed25519 signature
    │
    ▼
Signed JSON Manifest + QR Verification
```

Registry layout:

```
cc_registry/
  keys/          # Ed25519 signing key (private) + public key
  assets/        # optional stored copies
  manifests/     # signed JSON manifests
  qr/            # generated QR codes
  index.json
```

---

## Security principles (non-negotiable)

1. No fake verification — unverified data is never shown as verified.
2. Hash ≠ ownership. Rights status is clearly labelled `declared` / `verified` / `disputed`.
3. Privacy-first: private prompts can be omitted or redacted.
4. Tamper evidence: any change to file or manifest fails verification.
5. Open, documented manifest schema for interoperability.

---

## Brand

Designed under **Cloud Dynasty** architecture:

- Infinite Black / Midnight Navy / Dynasty Gold / Cosmic Blue  
- Typography: Cormorant Garamond · Manrope · IBM Plex Mono  
- Tagline: *Beyond Boundaries. Beyond Time.*

---

## Status

**MVP Phase 1–3 complete** (research blueprint + core engine + verification + QR).  
Production roadmap: public verification portal, C2PA interoperability research, key rotation UI, multi-tenant registry.

---

© Cloud Dynasty — ContinuityChain  
*The Trust Infrastructure for AI Cinema.*
