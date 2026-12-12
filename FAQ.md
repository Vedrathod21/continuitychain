# ❓ Frequently Asked Questions (FAQ)

Everything you need to know about **ContinuityChain** — the Provenance & Rights Ledger for AI Cinema.

---

## General Questions

### What is ContinuityChain?
**ContinuityChain** is an open-source cryptographic provenance and rights ledger for AI-generated video, imagery, and cinema pipelines. It binds digital assets to SHA-256 digests, Ed25519 signed manifests, AI workflow metadata, parent–child lineage graphs, licensing/AI training declarations, and an append-only Merkle transparency log.

### Why was this project created?
Generative AI filmmaking introduces complex authenticity and rights challenges: model/LoRA metadata is easily stripped, derivative edits lose connection to their source shots, and creators lack a verifiable way to declare AI training opt-outs or contributor splits without leaking private prompts. ContinuityChain solves these problems with verifiable, offline-checkable manifests.

### Who can use this project?
- **AI Filmmakers & VFX Studios** tracking multi-pass shots, upscales, and contributor attribution.
- **Independent Creators & Artists** asserting licensing, territory rules, and AI training preferences.
- **Developers & Tool Builders** integrating provenance signing into pipelines via REST APIs, the CLI, `@continuitychain/sdk`, or ComfyUI.
- **Verifiers & Platforms** auditing asset integrity, Ed25519 signatures, and Merkle inclusion proofs.

---

## Installation Questions

### How do I install this project?
Run the following commands in your terminal:

```bash
git clone https://github.com/Vedrathod21/continuitychain.git
cd continuitychain
npm install
cp .env.example .env
npm run dev
```

Once started, open `http://localhost:3000` in your browser.

### What are the requirements?
- **Node.js** `>= 20.0.0` (Node 22 LTS recommended)
- **npm** (included with Node.js)
- **Optional:** Python + ComfyUI (only if installing the custom nodes in `integrations/comfyui_continuitychain`)
- **Optional:** Firebase project credentials if enabling cloud registry sync via `firebase-applet-config.json` or `FIREBASE_*` environment variables.

---

## Technical Questions

### Which technologies are used?
- **Core & Server:** TypeScript 5.7, Node.js (`node:crypto` for SHA-256, Ed25519, HMAC-SHA256), Express 4, Busboy, Zod, `qrcode`.
- **Frontend:** Vanilla ESM JavaScript, HTML5, and Cloud Dynasty Design System CSS (with optional browser WebCrypto hashing).
- **Integrations:** `@continuitychain/sdk` (TypeScript workspace package) and ComfyUI Python custom nodes.
- **Verification & Standards:** RFC 6962 Merkle transparency proofs, RFC 3161 ASN.1 DER TSA timestamps, C2PA v2.1-interop JSON export, and `.well-known/continuitychain-keys.json` federation.

### Can I modify the source code?
Yes. The codebase is modular and written in strict TypeScript (`src/continuitychain/`, `server.ts`, `src/cli.ts`, and `packages/sdk/`). You can customize manifest schemas, swap signing providers (`HttpKmsSigner` / `CallbackKmsSigner`), adapt the frontend in `public/index.html`, or extend the SDK. Run `npm run lint` and `npm test` after making changes.

### Does it support APIs?
Yes. ContinuityChain provides a full REST API on port `3000`, including endpoints for:
- Health & public key discovery (`/api/health`, `/api/pubkey`, `/api/keys`, `/.well-known/continuitychain-keys.json`)
- Media inspection & registration (`/api/inspect-media`, `/api/assets/register`, `/api/assets/register/multipart`)
- Verification, Merkle proofs, lineage & C2PA export (`/api/assets/:id/verify`, `/api/log/proof/:id`, `/api/assets/:id/lineage`, `/api/assets/:id/c2pa`)
- Perceptual similarity search, co-signing, QR generation, and HMAC-signed webhooks.

You can also interact with these endpoints programmatically using `@continuitychain/sdk`.

---

## Contribution Questions

### How can I contribute?
1. Fork the repository and create a dedicated feature or fix branch.
2. Make clean, well-typed TypeScript changes following the repository conventions.
3. Verify your work with `npm run lint`, `npm test`, and `npm run build`.
4. Open a Pull Request describing your changes clearly.

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the complete contribution workflow.

### How can I report bugs?
Open a GitHub Issue using our [Bug Report Template](./.github/ISSUE_TEMPLATE/bug_report.md) and include clear reproduction steps, Node.js/OS version, and any error logs or failing API payloads.

---

## Support

Need help or want to connect with the creator?
- Read [AUTHOR/ABOUT.md](./AUTHOR/ABOUT.md) for maintainer background and contact channels.
- Open an issue or discussion in the [GitHub Repository](https://github.com/Vedrathod21/continuitychain).
- Email direct inquiries to **vedrathod2003@gmail.com**.
