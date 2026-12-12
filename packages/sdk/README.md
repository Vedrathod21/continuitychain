# @continuitychain/sdk

TypeScript & Node.js SDK for **ContinuityChain** (AI Cinema Provenance & Rights Ledger).

## Features

- Typed HTTP client (`ContinuityChainClient`) covering registration, streaming multipart uploads, standalone/federated verification, Merkle proofs, C2PA claims, co-signing, RFC 3161 TSA timestamps, and perceptual dHash similarity lookup.
- Zero-dependency offline verification helpers (`canonicalJson`, `sha256Hex`, `verifyManifestSignature`, `verifyPromptCommitment`, `verifyWebhookSignature`, `verifyMerkleInclusionProof`).

## Usage

```ts
import {
  ContinuityChainClient,
  verifyManifestSignature,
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
  territory: ["US", "EU"],
});

const proofResp = await client.getMerkleProof(created.asset.asset_id);
const included = verifyMerkleInclusionProof(
  proofResp.proof.entry.entry_hash,
  proofResp.proof
);
```
