# 🚀 ContinuityChain

**Provenance & Rights Ledger for AI Cinema**  
*Cloud Dynasty — Beyond Boundaries, Beyond Time.*

---

## 📌 What is this project?

**ContinuityChain** is a cryptographic provenance, rights ledger, and verification platform for AI-generated cinema and digital media. It helps filmmakers, AI studios, creators, and developers establish verifiable asset identity, track parent–child derivative lineage, declare licensing and AI training policies, and verify authenticity offline or across federated registries.

> **Security principle:** SHA-256 proves file integrity, and Ed25519 signatures prove a manifest was not altered. Rights metadata is *declared* by the registrant (`declared`, `verified`, or `disputed`) rather than acting as standalone legal title.

---

## 🎯 Problem Statement

Many creators, AI film studios, and developers face challenges such as:

- **Lack of verifiable origin:** AI-generated frames, shots, and edited renders lose model, LoRA, seed, and workflow provenance once exported or shared.
- **Easy tampering & spoofing:** Unsigned metadata in PNG/MP4 files can be stripped or forged without detection.
- **Unclear licensing & AI training rights:** Creators lack standardized, machine-readable declarations for attribution, contributor splits, territory limits, and `cawg.training-mining` AI training opt-out policies.
- **Broken derivative lineage:** Remixes, upscales, VFX passes, and multi-pass pipelines rarely preserve cryptographic links back to parent assets.
- **Privacy vs. transparency:** Studios often want to prove when and how a shot was created without publicly exposing proprietary prompts.

---

## ✨ Features

- **SHA-256 Asset Integrity & WebCrypto Hash-Only Mode:** Computes deterministic file digests, including browser-side hashing for large video files without uploading raw media.
- **Ed25519 Signed Manifests & Key Lifecycle:** Canonical JSON manifest signing, key rotation, key revocation, and federated `/.well-known/continuitychain-keys.json` discovery.
- **Append-Only Transparency Log & Merkle Proofs:** SHA-256 hash-chained log entries with RFC 6962 Merkle inclusion proof generation and offline verification.
- **AI Workflow Metadata Extraction & PNG Embedding:** Parses ComfyUI, Automatic1111, and XMP metadata from PNG/MP4 assets and embeds signed manifests into PNG `iTXt` chunks (`continuitychain:manifest`).
- **Perceptual Visual Similarity (dHash):** 64-bit PNG perceptual difference hashing with Hamming distance search to locate derivative or visually similar frames.
- **Privacy-First Prompt Redaction:** Optional salted HMAC-SHA256 prompt commitments so creators can keep prompts private while proving prompt consistency later.
- **Rights Ledger, Co-Signing & C2PA Interop:** Contributor attribution, revenue splits, license & territory controls, multi-party co-signatures, and C2PA v2.1-interop claim export.
- **RFC 3161 TSA & Outbound Webhooks:** Optional Trusted Timestamp Authority (ASN.1 DER) anchoring, pluggable HTTP KMS signers, and HMAC-SHA256 signed webhook events.
- **QR Verification & Cloud Dynasty Studio Console:** Instant QR payload/URL generation, interactive verification portal, optional Firebase Auth & Firestore sync, TypeScript SDK (`@continuitychain/sdk`), and ComfyUI custom nodes.

---

## 🛠️ Tech Stack

| Layer | Technologies |
| --- | --- |
| **Runtime & Language** | Node.js (>= 20 / 22 LTS), TypeScript 5.7 (ESM) |
| **Backend & API** | Express 4, Busboy (streaming multipart uploads), Zod validation |
| **Cryptography** | Node.js `node:crypto` (SHA-256, Ed25519, HMAC-SHA256), RFC 3161 DER TSA |
| **Frontend Console** | Semantic HTML5, Cloud Dynasty Design System CSS, Vanilla ESM, WebCrypto |
| **Optional Cloud Sync** | Firebase Authentication & Cloud Firestore (with security rules) |
| **Ecosystem Integrations** | `@continuitychain/sdk` (TypeScript SDK), ComfyUI Custom Nodes (Python / Pillow) |
| **Testing & Tooling** | `tsx`, `node:test`, `tsc`, ESLint (`@firebase/eslint-plugin-security-rules`) |

---

## 📥 Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/Vedrathod21/continuitychain.git
   cd continuitychain
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Configure environment variables (optional)**
   ```bash
   cp .env.example .env
   ```
   Edit `.env` if you want to enable API key protection (`CONTINUITYCHAIN_API_KEY`), a custom registry directory (`REGISTRY_DIR`), an external HTTP KMS signer (`CONTINUITYCHAIN_KMS_*`), RFC 3161 TSA (`CONTINUITYCHAIN_TSA_URL`), or Firebase credentials (`FIREBASE_*`).  
   *(Never commit `.env` or `firebase-applet-config.json` with live credentials — both are ignored by `.gitignore`.)*

4. **Start the server**
   ```bash
   npm run dev
   ```
   Open `http://localhost:3000` in your browser.

---

## 🚀 How to Use

### 1. Web Console
Visit `http://localhost:3000` to:
- Inspect AI generation metadata (`ComfyUI` / `A1111` / `XMP`) from PNG/MP4 files.
- Register & sign new assets (or upload only the SHA-256 hash for large files).
- Verify asset hashes, Ed25519 signatures, Merkle inclusion proofs, and QR codes.
- Search visually similar assets via perceptual dHash and inspect lineage graphs.

### 2. Command Line Interface (CLI)
```bash
# Register and sign an asset
npm run cli -- register demo/sample_assets/scene_neon_city.txt \
  --creator studio-01 \
  --model "Flux-Cinematic" \
  --license CC-BY-4.0 \
  --ai-policy prohibited \
  --prompt "wide neon city rain shot"

# Verify an asset and its cryptographic signature
npm run cli -- verify CC-ASSET-83815F4B1B14

# Run full registry & transparency log audit
npm run cli -- audit

# Export C2PA v2.1-interop claim JSON
npm run cli -- export-c2pa CC-ASSET-83815F4B1B14
```

### 3. TypeScript SDK (`@continuitychain/sdk`)
```ts
import {
  ContinuityChainClient,
  verifyMerkleInclusionProof,
} from "@continuitychain/sdk";

const client = new ContinuityChainClient({
  baseUrl: "http://127.0.0.1:3000",
  apiKey: process.env.CONTINUITYCHAIN_API_KEY,
});

const created = await client.registerAsset({
  fileName: "scene_01.png",
  contentText: "frame bytes",
  creatorId: "studio-01",
  model: "Flux-Cinema",
  licenseType: "CC-BY-4.0",
  aiTrainingPolicy: "prohibited",
});

const proofResp = await client.getMerkleProof(created.asset.asset_id);
const included = verifyMerkleInclusionProof(
  proofResp.proof.entry.entry_hash,
  proofResp.proof
);
```

### 4. ComfyUI Custom Nodes
Copy `integrations/comfyui_continuitychain/` into your ComfyUI `custom_nodes/` folder and restart ComfyUI to automatically register, sign, and verify rendered frames inside workflows.

### 5. Run Tests & Type Checks
```bash
npm run lint
npm test
npm run build
```

---

## 🏗️ Project Architecture

The project follows a modular architecture across four clear layers:

- **Input Layer:**
  - Web Console file/hash ingestion (`public/index.html`)
  - Streaming multipart uploads via Busboy (`src/continuitychain/upload.ts`)
  - CLI command parser (`src/cli.ts`), ComfyUI nodes (`integrations/comfyui_continuitychain/`), and REST endpoints (`server.ts`)
- **Processing Layer:**
  - Media container & AI workflow metadata extractor for PNG/MP4 (`src/continuitychain/metadata.ts`)
  - Perceptual PNG dHash generator (`src/continuitychain/perceptual.ts`)
  - Canonical JSON serializer and SHA-256 / Ed25519 / HMAC-SHA256 primitives (`src/continuitychain/crypto.ts`)
- **Logic Layer:**
  - Core provenance & ledger engine (`src/continuitychain/engine.ts`)
  - Rights, licensing, contributor splits & derivative compatibility (`src/continuitychain/rights.ts`)
  - Append-only transparency log & RFC 6962 Merkle trees (`src/continuitychain/transparency.ts`)
  - Federated `.well-known` verification, pluggable KMS signers, and RFC 3161 TSA (`federation.ts`, `signer.ts`, `tsa.ts`)
- **Output Layer:**
  - Signed JSON manifests (`schemas/manifest.schema.json`), PNG embedded `iTXt` manifests, and C2PA v2.1-interop claims (`src/continuitychain/c2pa.ts`)
  - QR verification badges (`src/continuitychain/qrgen.ts`)
  - Signed outbound webhooks (`src/continuitychain/webhooks.ts`) and offline verification bundles

```text
demo/demo_registry/
  assets/            # Optional stored asset copies
  keys/              # Ed25519 keyring (private/public keys)
  manifests/         # Signed JSON manifests
  transparency_log.json
  index.json
```

---

## 💡 Why use this project?

- **End-to-end cryptographic trust:** Combines SHA-256 hashing, Ed25519 signatures, Merkle inclusion proofs, and optional RFC 3161 timestamps in one cohesive workflow.
- **Built for AI Cinema pipelines:** Native support for ComfyUI metadata, parent–child shot lineage, multi-party co-signatures, and AI training opt-out policies.
- **Zero lock-in & offline verifiable:** Every manifest, public key bundle, and Merkle proof can be verified independently without calling a central authority.
- **Privacy-respecting by design:** Supports hash-only registration and salted prompt commitments so confidential studio prompts stay off the public ledger.

---

## ❓ Frequently Asked Questions (FAQ)

### What is this project?
ContinuityChain is an open-source provenance and rights ledger built specifically for AI cinema and generative media workflows, enabling cryptographic signing, lineage tracking, and verification.

### Is this project free?
Yes. ContinuityChain is open-source and free to self-host, audit, and integrate into personal or studio workflows (see the MIT license details below).

### How can I install it?
Clone the repository, run `npm install`, optionally copy `.env.example` to `.env`, and run `npm run dev` to launch the server and web console on `http://localhost:3000`.

### Can developers contribute?
Yes! Contributions for bug fixes, tests, SDK helpers, integrations, and documentation are welcome. Please read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.

### Is it suitable for beginners?
Yes. Beginners can start immediately with the web UI and included `demo/` registry, while experienced engineers can extend the TypeScript engine, CLI, SDK, or ComfyUI nodes.

For more detailed answers, check out [FAQ.md](./FAQ.md).

---

## 🤝 Contributing

Contributions are always welcome! Please review our [Contributing Guidelines](./CONTRIBUTING.md) for branch workflow, coding standards, and testing instructions (`npm run lint && npm test`).

---

## 🐛 Issues and Feedback

Found a bug or unexpected behavior? Please open an issue using the [Bug Report Template](./.github/ISSUE_TEMPLATE/bug_report.md) with reproduction steps, environment details, and relevant logs.

---

## 📄 License

This project is released under the **MIT License** (aligned with `packages/sdk/package.json`).  
© Cloud Dynasty — ContinuityChain.

---

## ⭐ Support

If you find **ContinuityChain** useful:
- Star the repository on GitHub to support ongoing development.
- Explore the maintainer profile and philosophy in [AUTHOR/ABOUT.md](./AUTHOR/ABOUT.md).
- Share feedback or open discussions via GitHub Issues.
