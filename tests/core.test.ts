import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { afterEach, beforeEach, test } from "node:test";
import {
  generateKeypair,
  serializePrivateKey,
  serializePublicKey,
  sha256Buffer,
  sha256File,
  signManifest,
  verifySignature,
} from "../src/continuitychain/crypto.js";
import { ContinuityChainEngine } from "../src/continuitychain/engine.js";
import { exportManifestToC2paClaim } from "../src/continuitychain/c2pa.js";
import {
  validateSafeIssuerOrigin,
  verifyManifestWithWellKnownBundle,
} from "../src/continuitychain/federation.js";
import { Readable } from "node:stream";
import {
  extractAiMetadataFromMedia,
  extractAiMetadataFromPng,
  extractEmbeddedManifestFromPng,
} from "../src/continuitychain/metadata.js";
import {
  AiTrainingPolicy,
  ContinuityChainManifestSchema,
  LicenseType,
  RightsStatus,
  toSignableObject,
} from "../src/continuitychain/models.js";
import {
  computePngDHash,
  hammingDistanceHex,
} from "../src/continuitychain/perceptual.js";
import {
  generatePayloadQrDataUrl,
  generateVerificationQrDataUrl,
} from "../src/continuitychain/qrgen.js";
import { CallbackKmsSigner, HttpKmsSigner } from "../src/continuitychain/signer.js";
import {
  TransparencyLog,
  verifyMerkleInclusionProof,
} from "../src/continuitychain/transparency.js";
import {
  buildRfc3161Request,
  buildSyntheticRfc3161GrantResponse,
  parseRfc3161Response,
  requestRfc3161Timestamp,
} from "../src/continuitychain/tsa.js";
import { parseMultipartMediaRequest } from "../src/continuitychain/upload.js";
import { WebhookRegistry, verifyWebhookSignature } from "../src/continuitychain/webhooks.js";
import {
  ContinuityChainClient,
  canonicalJson as sdkCanonicalJson,
  sha256Hex as sdkSha256Hex,
  verifyManifestSignature as sdkVerifyManifestSignature,
  verifyMerkleInclusionProof as sdkVerifyMerkleInclusionProof,
} from "../packages/sdk/src/index.js";

let tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cc-test-"));
  tempDirs.push(dir);
  return dir;
}

function buildSyntheticPngWithTextChunks(chunks: Array<{ keyword: string; text: string }>): Buffer {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const makeChunk = (type: string, data: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, "ascii");
    const crc = Buffer.alloc(4);
    return Buffer.concat([len, typeBuf, data, crc]);
  };
  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(64, 0);
  ihdrData.writeUInt32BE(64, 4);
  ihdrData[8] = 8;
  ihdrData[9] = 2;

  const textChunks = chunks.map(({ keyword, text }) =>
    makeChunk("tEXt", Buffer.concat([Buffer.from(keyword, "latin1"), Buffer.from([0]), Buffer.from(text, "utf8")]))
  );
  const iend = makeChunk("IEND", Buffer.alloc(0));
  return Buffer.concat([sig, makeChunk("IHDR", ihdrData), ...textChunks, iend]);
}

beforeEach(() => {
  tempDirs = [];
});

afterEach(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("sha256_file computes deterministic 64-char hex digest", () => {
  const dir = makeTempDir();
  const f = path.join(dir, "scene_001.txt");
  fs.writeFileSync(f, "AI Cinema test frame data — ContinuityChain demo content.\n".repeat(20));

  const h1 = sha256File(f);
  const h2 = sha256File(f);
  assert.equal(h1, h2);
  assert.equal(h1.length, 64);
  assert.match(h1, /^[0-9a-f]{64}$/);
});

test("ed25519 sign and verify detects tampering", () => {
  const { privateKey, publicKey } = generateKeypair();
  const payload: Record<string, unknown> = { hello: "world", n: 42 };
  const sig = signManifest(payload, privateKey);

  assert.equal(verifySignature(payload, sig, publicKey), true);
  payload.n = 43;
  assert.equal(verifySignature(payload, sig, publicKey), false);
});

test("register and verify asset with honest declared warning", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const sampleBuf = Buffer.from("AI Cinema test frame data — ContinuityChain.\n".repeat(10));

  const manifest = engine.registerAsset({
    fileName: "scene_001.txt",
    fileBuffer: sampleBuf,
    creatorId: "creator-001",
    creatorName: "Test Filmmaker",
    contributors: [{ contributor_id: "artist-02", role: "compositor" }],
    model: "DemoDiffusion",
    modelVersion: "1.5",
    lora: ["cinematic-style-v2"],
    prompt: "A wide cinematic shot of a neon city at night",
    generationSettings: { steps: 30, cfg: 7.5 },
    licenseType: LicenseType.CC_BY,
    usagePermissions: ["display", "non-commercial"],
  });

  assert.ok(manifest.asset.asset_id.startsWith("CC-ASSET-"));
  assert.equal(manifest.signature?.algorithm, "Ed25519");
  assert.equal(manifest.creation?.model, "DemoDiffusion");
  assert.ok(manifest.creation?.lora.includes("cinematic-style-v2"));
  assert.equal(manifest.rights.contributors.length, 1);

  const result = engine.verifyAsset(manifest.asset.asset_id);
  assert.equal(result.manifest_valid, true);
  assert.equal(result.hash_match, true);
  assert.equal(result.signature_valid, true);
  assert.ok(["VERIFIED", "VERIFIED_WITH_WARNINGS"].includes(result.overall_status));
  assert.ok(result.warnings.some((w) => w.toLowerCase().includes("declared")));
});

test("hash mismatch detected when file is modified", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const original = Buffer.from("Original AI cinema frame payload");

  const manifest = engine.registerAsset({
    fileName: "frame.txt",
    fileBuffer: original,
    creatorId: "creator-001",
    model: "TestModel",
  });

  const tampered = Buffer.from("Original AI cinema frame payload\nTAMPERED");
  const result = engine.verifyAsset(manifest.asset.asset_id, { fileBuffer: tampered });
  assert.equal(result.hash_match, false);
  assert.equal(result.overall_status, "FAILED");
  assert.ok(result.errors.some((e) => e.toLowerCase().includes("hash")));
});

test("signature tamper detected when manifest is modified on disk", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const manifest = engine.registerAsset({
    fileName: "frame.txt",
    fileBuffer: Buffer.from("frame bytes"),
    creatorId: "creator-001",
    model: "TestModel",
    prompt: "Original prompt",
  });

  const manifestPath = path.join(regDir, "manifests", `${manifest.asset.asset_id}.json`);
  const raw = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
  raw.creation.prompt = "HACKED PROMPT";
  fs.writeFileSync(manifestPath, JSON.stringify(raw, null, 2));

  const result = engine.verifyAsset(manifest.asset.asset_id);
  assert.equal(result.signature_valid, false);
  assert.equal(result.overall_status, "FAILED");
});

test("privacy mode redacts plaintext prompt with salted HMAC-SHA256 commitment and selective disclosure verification", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const secretPrompt = "Top secret proprietary lighting setup";

  const { manifest, disclosure_secret } = engine.registerAssetDetailed({
    fileName: "secret_scene.txt",
    fileBuffer: Buffer.from("frame data"),
    creatorId: "studio-01",
    model: "Flux-Cinema",
    prompt: secretPrompt,
    redactPrompt: true,
  });

  assert.ok(!manifest.creation?.prompt?.includes(secretPrompt));
  assert.equal(manifest.extra.prompt_redacted, true);
  assert.ok(disclosure_secret);
  assert.equal(disclosure_secret.algorithm, "HMAC-SHA256");
  assert.match(disclosure_secret.salt, /^[0-9a-f]{64}$/);
  const commitmentRecord = manifest.extra.prompt_commitment as { algorithm: string; commitment: string };
  assert.equal(commitmentRecord.commitment, disclosure_secret.commitment);

  const result = engine.verifyAsset(manifest.asset.asset_id);
  assert.equal(result.signature_valid, true);

  const validDisclosure = engine.verifyPromptDisclosure(
    manifest.asset.asset_id,
    secretPrompt,
    disclosure_secret.salt
  );
  assert.equal(validDisclosure.matched, true);

  const wrongPrompt = engine.verifyPromptDisclosure(
    manifest.asset.asset_id,
    "Different prompt",
    disclosure_secret.salt
  );
  assert.equal(wrongPrompt.matched, false);

  const wrongSalt = engine.verifyPromptDisclosure(
    manifest.asset.asset_id,
    secretPrompt,
    "0".repeat(64)
  );
  assert.equal(wrongSalt.matched, false);
});

test("list_assets, manifest roundtrip, public payload, QR, and key_id stability", async () => {
  const regDir = makeTempDir();
  const e1 = new ContinuityChainEngine(regDir);
  const m1 = e1.registerAsset({
    fileName: "s1.txt",
    fileBuffer: Buffer.from("one"),
    creatorId: "c1",
    creatorName: "Alice",
    model: "Flux",
    prompt: "test",
  });
  const m2 = e1.registerAsset({
    fileName: "s2.txt",
    fileBuffer: Buffer.from("two"),
    creatorId: "c2",
    model: "M2",
    parentAssets: [m1.asset.asset_id],
  });

  const assets = e1.listAssets();
  const ids = new Set(assets.map((a) => a.asset_id));
  assert.ok(ids.has(m1.asset.asset_id));
  assert.ok(ids.has(m2.asset.asset_id));

  const loaded = e1.loadManifest(m1.asset.asset_id);
  assert.equal(loaded.asset.asset_id, m1.asset.asset_id);
  assert.ok(ContinuityChainManifestSchema.parse(loaded));

  const payload = e1.getPublicVerificationPayload(m1.asset.asset_id);
  assert.equal(payload.asset_id, m1.asset.asset_id);
  assert.equal(payload.signature_valid, true);
  assert.ok(String(payload.verification_note).includes("Hash proves file integrity"));

  const payloadQr = await generatePayloadQrDataUrl(payload);
  const urlQr = await generateVerificationQrDataUrl(`http://localhost:3000/verify/${m1.asset.asset_id}`);
  assert.ok(payloadQr.startsWith("data:image/png;base64,"));
  assert.ok(urlQr.startsWith("data:image/png;base64,"));

  const e2 = new ContinuityChainEngine(regDir);
  assert.equal(e2.keyId, e1.keyId);
  assert.ok(e1.keyId.startsWith("key-"));
});

test("pre-seeded demo_registry manifests verify cleanly", () => {
  const demoRegistry = path.resolve("demo/demo_registry");
  const engine = new ContinuityChainEngine(demoRegistry);
  assert.equal(engine.keyId, "key-4810056b7a2f14f7");

  for (const id of ["CC-ASSET-83815F4B1B14", "CC-ASSET-8F2EAB17666B"]) {
    const res = engine.verifyAsset(id);
    assert.equal(res.manifest_valid, true);
    assert.equal(res.hash_match, true);
    assert.equal(res.signature_valid, true);
    assert.equal(res.overall_status, "VERIFIED_WITH_WARNINGS");
    assert.equal(res.errors.length, 0);
  }

  const lineage = engine.getLineage("CC-ASSET-83815F4B1B14");
  assert.ok(lineage.children.some((c) => c.asset_id === "CC-ASSET-8F2EAB17666B"));
});

test("key rotation preserves historical verification and revocation fails revoked signatures", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const firstKey = engine.keyId;

  const m1 = engine.registerAsset({
    fileName: "a1.txt",
    fileBuffer: Buffer.from("asset one"),
    creatorId: "studio-01",
    model: "Flux",
  });

  const rot = engine.rotateKey("Routine 90-day rotation");
  assert.equal(rot.previous_key_id, firstKey);
  assert.notEqual(rot.new_key_id, firstKey);

  const resRotated = engine.verifyAsset(m1.asset.asset_id);
  assert.equal(resRotated.signature_valid, true);
  assert.equal(resRotated.overall_status, "VERIFIED_WITH_WARNINGS");
  assert.ok(resRotated.warnings.some((w) => w.includes("rotated historical key")));

  engine.revokeKey(firstKey, "Compromised test key");
  const resRevoked = engine.verifyAsset(m1.asset.asset_id);
  assert.equal(resRevoked.overall_status, "FAILED");
  assert.ok(resRevoked.errors.some((e) => e.includes("REVOKED")));
});

test("appendProvenanceEvent updates rights, appends audit event, and re-signs manifest", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const buf = Buffer.from("cinema frame bytes");

  const m = engine.registerAsset({
    fileName: "cut_v1.txt",
    fileBuffer: buf,
    creatorId: "studio-01",
    model: "CinematicDiffusion-XL",
  });

  const updated = engine.appendProvenanceEvent(m.asset.asset_id, {
    eventType: "license_change",
    actor: "legal-team",
    description: "Licensed for theatrical distribution",
    newRightsStatus: RightsStatus.LICENSED,
    newLicense: LicenseType.CC_BY,
  });

  assert.equal(updated.rights.status, RightsStatus.LICENSED);
  assert.equal(updated.rights.license, LicenseType.CC_BY);
  assert.equal(updated.provenance.events.length, 2);

  const res = engine.verifyAsset(m.asset.asset_id);
  assert.equal(res.signature_valid, true);
  assert.equal(res.hash_match, true);
  assert.equal(res.overall_status, "VERIFIED");

  const standaloneRes = engine.verifyStandaloneManifest(JSON.stringify(updated), {
    fileBuffer: buf,
    publicKeyPem: engine.publicKeyPem,
  });
  assert.equal(standaloneRes.overall_status, "VERIFIED");
});

test("hash-only registration and WebCrypto hash verification work without raw file bytes", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const mediaBytes = Buffer.from("4K ProRes 4444 cinema master stream simulation");
  const clientHash = sha256Buffer(mediaBytes);

  const { manifest, transparency_receipt } = engine.registerAssetDetailed({
    fileName: "master_reel_01.mov",
    assetHash: clientHash,
    fileSizeBytes: mediaBytes.length,
    creatorId: "studio-master",
    model: "Runway-Gen3",
  });

  assert.equal(manifest.extra.hash_only_registration, true);
  assert.equal(manifest.asset.asset_hash, clientHash);
  assert.equal(manifest.asset.file_size_bytes, mediaBytes.length);
  assert.equal(transparency_receipt.asset_id, manifest.asset.asset_id);

  // Matching client hash passes
  const okRes = engine.verifyAsset(manifest.asset.asset_id, { assetHash: clientHash });
  assert.equal(okRes.hash_match, true);
  assert.equal(okRes.signature_valid, true);
  assert.equal(okRes.details.hash_source, "client-webcrypto");

  // Mismatched client hash fails
  const badRes = engine.verifyAsset(manifest.asset.asset_id, { assetHash: "f".repeat(64) });
  assert.equal(badRes.hash_match, false);
  assert.equal(badRes.overall_status, "FAILED");
});

test("PNG metadata extractor parses ComfyUI workflow graph and AUTOMATIC1111 parameters", () => {
  const comfyGraph = {
    "1": { class_type: "CheckpointLoaderSimple", inputs: { ckpt_name: "sd_xl_base_1.0.safetensors" } },
    "2": { class_type: "LoraLoader", inputs: { lora_name: "cine_grain_v2.safetensors" } },
    "3": { class_type: "CLIPTextEncode", inputs: { text: "Anamorphic rain-slicked neon alley at 24fps" } },
    "4": { class_type: "CLIPTextEncode", inputs: { text: "blurry, lowres" } },
    "5": {
      class_type: "KSampler",
      inputs: {
        seed: 778899,
        steps: 35,
        cfg: 6.5,
        sampler_name: "dpmpp_2m",
        scheduler: "karras",
        positive: ["3", 0],
        negative: ["4", 0],
      },
    },
  };
  const comfyPng = buildSyntheticPngWithTextChunks([
    { keyword: "prompt", text: JSON.stringify(comfyGraph) },
  ]);
  const extractedComfy = extractAiMetadataFromPng(comfyPng);
  assert.equal(extractedComfy.source, "comfyui");
  assert.equal(extractedComfy.model, "sd_xl_base_1.0.safetensors");
  assert.deepEqual(extractedComfy.loras, ["cine_grain_v2.safetensors"]);
  assert.equal(extractedComfy.prompt, "Anamorphic rain-slicked neon alley at 24fps");
  assert.equal(extractedComfy.negative_prompt, "blurry, lowres");
  assert.equal(extractedComfy.generation_settings.seed, 778899);
  assert.equal(extractedComfy.generation_settings.steps, 35);
  assert.equal(extractedComfy.generation_settings.cfg_scale, 6.5);

  const a1111Text =
    "Golden hour desert highway shot\nNegative prompt: cartoon, artifacts\nSteps: 28, Sampler: Euler a, CFG scale: 7, Seed: 123456, Size: 1024x576, Model: epicRealism_v5";
  const a1111Png = buildSyntheticPngWithTextChunks([{ keyword: "parameters", text: a1111Text }]);
  const extractedA1111 = extractAiMetadataFromPng(a1111Png);
  assert.equal(extractedA1111.source, "a1111");
  assert.equal(extractedA1111.model, "epicRealism_v5");
  assert.equal(extractedA1111.prompt, "Golden hour desert highway shot");
  assert.equal(extractedA1111.negative_prompt, "cartoon, artifacts");
  assert.equal(extractedA1111.generation_settings.steps, 28);
  assert.equal(extractedA1111.generation_settings.sampler, "Euler a");
});

test("transparency log maintains verifiable SHA-256 hash chain and detects tampering", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const m1 = engine.registerAsset({
    fileName: "shot1.txt",
    fileBuffer: Buffer.from("shot 1"),
    creatorId: "studio-01",
  });
  engine.appendProvenanceEvent(m1.asset.asset_id, {
    eventType: "audit",
    actor: "supervisor",
    description: "Shot approved",
  });

  const auditOk = engine.verifyTransparencyLog();
  assert.equal(auditOk.valid, true);
  assert.equal(auditOk.total_entries, 2);
  assert.equal(engine.getAssetTransparencyProof(m1.asset.asset_id).length, 2);

  // Tamper transparency_log.json directly
  const logPath = path.join(regDir, "transparency_log.json");
  const entries = JSON.parse(fs.readFileSync(logPath, "utf-8"));
  entries[0].event_type = "forged_event";
  fs.writeFileSync(logPath, JSON.stringify(entries, null, 2));

  const tamperedLog = new TransparencyLog(regDir);
  const auditTampered = tamperedLog.verifyChain();
  assert.equal(auditTampered.valid, false);
  assert.ok(auditTampered.errors.length > 0);
});

test("PNG provenance embedding roundtrip preserves original byte hash and standalone verification", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const originalPng = buildSyntheticPngWithTextChunks([
    { keyword: "Software", text: "ContinuityCinema" },
  ]);

  const manifest = engine.registerAsset({
    fileName: "scene_render.png",
    fileBuffer: originalPng,
    creatorId: "director-01",
    model: "Flux-Cinema",
    prompt: "Wide crane shot over rainy Tokyo roof",
  });

  const exported = engine.exportAssetPngWithEmbeddedManifest(manifest.asset.asset_id);
  assert.equal(exported.fileName, "scene_render-provenance.png");
  assert.notEqual(sha256Buffer(exported.buffer), manifest.asset.asset_hash);

  const extracted = extractEmbeddedManifestFromPng(exported.buffer);
  assert.ok(extracted);
  assert.equal(extracted.strippedSha256, manifest.asset.asset_hash);
  assert.equal(sha256Buffer(extracted.strippedBuffer), manifest.asset.asset_hash);

  // Verify standalone using ONLY the provenance-embedded PNG bytes (no manifest passed)
  const standaloneRes = engine.verifyStandaloneManifest("", {
    fileBuffer: exported.buffer,
  });
  assert.equal(standaloneRes.manifest_valid, true);
  assert.equal(standaloneRes.hash_match, true);
  assert.equal(standaloneRes.signature_valid, true);
  assert.equal(standaloneRes.details.hash_source, "png-embedded-manifest");
  assert.equal(standaloneRes.overall_status, "VERIFIED_WITH_WARNINGS");
});

test("multi-hop lineage DAG resolves multi-generation ancestors, descendants, and detects upstream tampering", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);

  const root = engine.registerAsset({
    fileName: "plate_root.txt",
    fileBuffer: Buffer.from("root plate"),
    creatorId: "cinematography",
    model: "PlateGen-v1",
  });
  const mid = engine.registerAsset({
    fileName: "grade_mid.txt",
    fileBuffer: Buffer.from("graded scene"),
    creatorId: "colorist",
    model: "ColorGrade-v2",
    parentAssets: [root.asset.asset_id],
  });
  const leaf = engine.registerAsset({
    fileName: "final_cut.txt",
    fileBuffer: Buffer.from("final cut"),
    creatorId: "editor",
    model: "CompEngine-v3",
    parentAssets: [mid.asset.asset_id],
  });
  const sibling = engine.registerAsset({
    fileName: "alt_trailer.txt",
    fileBuffer: Buffer.from("trailer cut"),
    creatorId: "promo",
    parentAssets: [root.asset.asset_id],
  });

  const graph = engine.getLineageGraph(mid.asset.asset_id);
  assert.equal(graph.focus_asset_id, mid.asset.asset_id);
  assert.equal(graph.chain_verified, true);
  const nodeById = new Map(graph.nodes.map((n) => [n.asset_id, n]));
  assert.equal(nodeById.get(root.asset.asset_id)?.depth, -1);
  assert.equal(nodeById.get(mid.asset.asset_id)?.depth, 0);
  assert.equal(nodeById.get(leaf.asset.asset_id)?.depth, 1);
  assert.ok(graph.edges.some((e) => e.from === root.asset.asset_id && e.to === mid.asset.asset_id));
  assert.ok(graph.edges.some((e) => e.from === mid.asset.asset_id && e.to === leaf.asset.asset_id));

  const rootGraph = engine.getLineageGraph(root.asset.asset_id);
  const rootNodes = new Map(rootGraph.nodes.map((n) => [n.asset_id, n]));
  assert.equal(rootNodes.get(root.asset.asset_id)?.depth, 0);
  assert.equal(rootNodes.get(mid.asset.asset_id)?.depth, 1);
  assert.equal(rootNodes.get(sibling.asset.asset_id)?.depth, 1);
  assert.equal(rootNodes.get(leaf.asset.asset_id)?.depth, 2);

  // Tamper root manifest on disk and ensure chain integrity flags false
  const rootPath = path.join(regDir, "manifests", `${root.asset.asset_id}.json`);
  const tamperedRoot = JSON.parse(fs.readFileSync(rootPath, "utf-8"));
  tamperedRoot.creation.model = "ForgedModel";
  fs.writeFileSync(rootPath, JSON.stringify(tamperedRoot, null, 2));

  const tamperedGraph = engine.getLineageGraph(mid.asset.asset_id);
  assert.equal(tamperedGraph.chain_verified, false);
});

test("C2PA export, AI training policy, and contributor split validation enforce rights guarantees", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);

  assert.throws(
    () =>
      engine.registerAsset({
        fileName: "bad_splits.txt",
        fileBuffer: Buffer.from("bad splits"),
        creatorId: "studio-01",
        contributors: [
          { contributor_id: "c1", role: "vfx", share_percent: 70 },
          { contributor_id: "c2", role: "sound", share_percent: 50 },
        ],
      }),
    /exceed 100%/
  );

  const manifest = engine.registerAsset({
    fileName: "licensed_shot.txt",
    fileBuffer: Buffer.from("shot bytes"),
    creatorId: "studio-01",
    creatorName: "Cloud Dynasty Pictures",
    model: "CinemaGen-XL",
    licenseType: LicenseType.COMMERCIAL,
    aiTrainingPolicy: AiTrainingPolicy.PROHIBITED,
    contributors: [
      { contributor_id: "artist-a", role: "vfx", share_percent: 60 },
      { contributor_id: "artist-b", role: "lighting", share_percent: 40 },
    ],
  });

  assert.equal(manifest.rights.ai_training_policy, AiTrainingPolicy.PROHIBITED);
  assert.equal(manifest.rights.contributors[0].share_percent, 60);

  const c2pa = exportManifestToC2paClaim(manifest, "Cloud Dynasty Node");
  assert.equal(c2pa.spec_version, "2.1-interop");
  assert.equal(c2pa.issuer, "Cloud Dynasty Node");
  const trainingAssertion = c2pa.assertions.find((a) => a.label === "cawg.training-mining");
  assert.ok(trainingAssertion);
  const entries = trainingAssertion.data.entries as Record<string, { use: string }>;
  assert.equal(entries["cawg.ai_generative_training"].use, "notAllowed");
  assert.ok(c2pa.assertions.some((a) => a.label === "c2pa.actions"));
  assert.ok(c2pa.assertions.some((a) => a.label === "c2pa.hash.data"));
  assert.ok(c2pa.assertions.some((a) => a.label === "stds.schema-org.CreativeWork"));
});

test("federated well-known verification validates remote keys, detects revocations, and blocks SSRF targets", async () => {
  const issuerDir = makeTempDir();
  const verifierDir = makeTempDir();
  const issuerEngine = new ContinuityChainEngine(issuerDir);
  const verifierEngine = new ContinuityChainEngine(verifierDir);

  const payload = Buffer.from("cross-studio deliverable");
  const manifest = issuerEngine.registerAsset({
    fileName: "deliverable.txt",
    fileBuffer: payload,
    creatorId: "partner-studio",
    model: "PartnerGen",
  });

  const bundle = {
    standard: "ContinuityChain",
    version: "1.0",
    issuer: "https://studio-partner.example",
    active_key_id: issuerEngine.keyId,
    keys: issuerEngine.listKeys(),
  };

  const verified = verifyManifestWithWellKnownBundle(
    verifierEngine,
    JSON.stringify(manifest),
    bundle,
    { fileBuffer: payload }
  );
  assert.equal(verified.signature_valid, true);
  assert.equal(verified.hash_match, true);
  assert.equal(verified.federation.remote_key_status, "active");
  assert.equal(verified.overall_status, "VERIFIED_WITH_WARNINGS");

  const revokedBundle = {
    ...bundle,
    keys: bundle.keys.map((k) => ({ ...k, status: "revoked" as const, reason: "Leaked CI token" })),
  };
  const revokedRes = verifyManifestWithWellKnownBundle(
    verifierEngine,
    JSON.stringify(manifest),
    revokedBundle,
    { fileBuffer: payload }
  );
  assert.equal(revokedRes.federation.remote_key_status, "revoked");
  assert.equal(revokedRes.overall_status, "FAILED");
  assert.ok(revokedRes.errors.some((e) => e.includes("REVOKED")));

  await assert.rejects(() => validateSafeIssuerOrigin("http://127.0.0.1:3000"), /blocked/);
  await assert.rejects(() => validateSafeIssuerOrigin("http://localhost:8080"), /blocked/);
  await assert.rejects(() => validateSafeIssuerOrigin("http://169.254.169.254/latest"), /blocked/);
});

test("duplicate hash lookup, 3-layer trust breakdown, batch audit, and compliance report", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const frameBuf = Buffer.from("Identical cinema frame bytes");

  const { manifest: m1 } = engine.registerAssetDetailed({
    fileName: "shot_a.txt",
    fileBuffer: frameBuf,
    creatorId: "studio-01",
    model: "CinemaGen-XL",
    prompt: "Confidential studio prompt",
    redactPrompt: true,
    licenseType: LicenseType.CC_BY,
    aiTrainingPolicy: AiTrainingPolicy.PROHIBITED,
  });

  const dups = engine.findAssetsByHash(sha256Buffer(frameBuf));
  assert.equal(dups.length, 1);
  assert.equal(dups[0].asset_id, m1.asset.asset_id);
  assert.equal(engine.findAssetsByHash("not-a-hash").length, 0);

  const trust = engine.getAssetTrustBreakdown(m1.asset.asset_id);
  assert.equal(trust.readiness_score, 10);
  assert.equal(trust.max_score, 10);
  assert.equal(trust.layers.cryptographic_integrity.hash_verified, true);
  assert.equal(trust.layers.cryptographic_integrity.signature_valid, true);
  assert.equal(trust.layers.production_provenance.model_declared, true);
  assert.equal(trust.layers.rights_governance.ai_training_policy_specified, true);

  const { manifest: m2 } = engine.registerAssetDetailed({
    fileName: "shot_b.txt",
    fileBuffer: Buffer.from("Second shot bytes"),
    creatorId: "studio-01",
    model: "CinemaGen-XL",
  });

  // Tamper m2 on disk and run batch audit
  const m2Path = path.join(regDir, "manifests", `${m2.asset.asset_id}.json`);
  const m2Raw = JSON.parse(fs.readFileSync(m2Path, "utf-8"));
  m2Raw.creation.model = "TamperedModel";
  fs.writeFileSync(m2Path, JSON.stringify(m2Raw, null, 2));

  const batch = engine.verifyBatch();
  assert.equal(batch.total_assets, 2);
  assert.equal(batch.summary.failed, 1);
  assert.equal(batch.summary.ai_training_prohibited, 1);
  assert.equal(batch.summary.redacted_prompts, 1);
  assert.equal(batch.transparency_audit.valid, true);

  const report = engine.generateComplianceReport("Test Studio");
  assert.equal(report.issuer, "Test Studio");
  assert.ok(Array.isArray(report.keys));
});

test("signed webhook registry masks secrets, blocks SSRF targets, and delivers HMAC-SHA256 verified payloads", async () => {
  const regDir = makeTempDir();
  const webhooks = new WebhookRegistry(regDir);

  await assert.rejects(
    () => webhooks.registerWebhook({ url: "http://127.0.0.1:9000/hook" }),
    /blocked/
  );
  await assert.rejects(
    () => webhooks.registerWebhook({ url: "http://169.254.169.254/latest" }),
    /blocked/
  );

  let receivedBody = "";
  let receivedEvent = "";
  let receivedSig = "";
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    req.on("end", () => {
      receivedBody = Buffer.concat(chunks).toString("utf-8");
      receivedEvent = String(req.headers["x-continuitychain-event"] || "");
      receivedSig = String(req.headers["x-continuitychain-signature"] || "");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"ok":true}');
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");

  try {
    const created = await webhooks.registerWebhook({
      url: `http://127.0.0.1:${addr.port}/hook`,
      events: ["asset.registered"],
      description: "Test studio hook",
      skipNetworkLookup: true,
    });

    assert.ok(created.signing_secret.length === 64);
    const listed = webhooks.listWebhooks();
    assert.equal(listed.length, 1);
    assert.equal("secret" in listed[0], false);
    assert.ok(listed[0].secret_prefix.endsWith("..."));

    const deliveries = await webhooks.dispatchEvent(
      "asset.registered",
      { asset_id: "CC-ASSET-TEST123" },
      { allowUnsafeLocalhost: true }
    );
    assert.equal(deliveries.length, 1);
    assert.equal(deliveries[0].delivered, true);
    assert.equal(deliveries[0].status_code, 200);
    assert.equal(receivedEvent, "asset.registered");
    assert.equal(verifyWebhookSignature(created.signing_secret, receivedBody, receivedSig), true);
    assert.equal(verifyWebhookSignature("wrong-secret", receivedBody, receivedSig), false);

    assert.equal(webhooks.deleteWebhook(created.webhook.id), true);
    assert.equal(webhooks.listWebhooks().length, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("TypeScript CLI audits demo registry cleanly", () => {
  const stdout = execFileSync(
    process.execPath,
    ["--import", "tsx", "src/cli.ts", "audit", "--registry", "demo/demo_registry"],
    { cwd: process.cwd(), encoding: "utf-8" }
  );
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.audit.total_assets >= 2, true);
  assert.equal(parsed.audit.transparency_audit.valid, true);
  assert.equal(parsed.audit.summary.failed, 0);
});

function buildPixelPng(width: number, height: number, tweakX = -1): Buffer {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const makeChunk = (type: string, data: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, "ascii");
    const crc = Buffer.alloc(4);
    return Buffer.concat([len, typeBuf, data, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 2; // RGB

  const stride = width * 3;
  const raw = Buffer.alloc(height * (1 + stride));
  for (let y = 0; y < height; y++) {
    const rowStart = y * (1 + stride);
    raw[rowStart] = 0; // filter None
    for (let x = 0; x < width; x++) {
      const p = rowStart + 1 + x * 3;
      raw[p] = (x * 13 + y * 5) & 0xff;
      raw[p + 1] = x === tweakX ? 250 : (x * 7 + y * 11) & 0xff;
      raw[p + 2] = (y * 17) & 0xff;
    }
  }
  const idat = zlib.deflateSync(raw);
  return Buffer.concat([sig, makeChunk("IHDR", ihdr), makeChunk("IDAT", idat), makeChunk("IEND", Buffer.alloc(0))]);
}

test("multi-party Ed25519 co-signing preserves primary signature and detects co-signature tampering", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const manifest = engine.registerAsset({
    fileName: "master_cut.txt",
    fileBuffer: Buffer.from("Master theatrical cut"),
    creatorId: "studio-01",
    model: "CinemaGen-XL",
  });

  // 1. Co-sign with director privateKeyPem
  const dirKeys = generateKeypair();
  const r1 = engine.cosignAsset(manifest.asset.asset_id, {
    cosignerId: "director-nina",
    role: "Director",
    statement: "Final creative sign-off",
    privateKeyPem: serializePrivateKey(dirKeys.privateKey),
  });
  assert.equal(r1.manifest.cosignatures?.length, 1);

  // 2. Co-sign with detached signature from legal counsel
  const legalKeys = generateKeypair();
  const detachedSig = signManifest(toSignableObject(r1.manifest), legalKeys.privateKey);
  const r2 = engine.cosignAsset(manifest.asset.asset_id, {
    cosignerId: "legal-counsel",
    role: "Rights Clearance",
    publicKeyPem: serializePublicKey(legalKeys.publicKey),
    signatureHex: detachedSig,
  });
  assert.equal(r2.manifest.cosignatures?.length, 2);

  const verified = engine.verifyAsset(manifest.asset.asset_id);
  assert.equal(verified.signature_valid, true);
  assert.equal(verified.overall_status, "VERIFIED_WITH_WARNINGS");
  const cosigDetails = verified.details.cosignatures as { total: number; valid: number };
  assert.equal(cosigDetails.total, 2);
  assert.equal(cosigDetails.valid, 2);

  // 3. Tamper second co-signature on disk -> FAILED
  const manifestPath = path.join(regDir, "manifests", `${manifest.asset.asset_id}.json`);
  const tampered = JSON.parse(fs.readFileSync(manifestPath, "utf-8"));
  tampered.cosignatures[1].value = "0".repeat(128);
  fs.writeFileSync(manifestPath, JSON.stringify(tampered, null, 2));

  const tamperedVerify = engine.verifyAsset(manifest.asset.asset_id);
  assert.equal(tamperedVerify.overall_status, "FAILED");
  assert.ok(tamperedVerify.errors.some((e) => e.includes("Co-signature from legal-counsel")));
});

test("derivative license and AI-training compatibility analyzer detects ShareAlike, NC, and opt-out conflicts", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);

  const saParent = engine.registerAsset({
    fileName: "parent_sa.txt",
    fileBuffer: Buffer.from("ShareAlike plate"),
    creatorId: "artist-01",
    licenseType: LicenseType.CC_BY_SA,
    aiTrainingPolicy: AiTrainingPolicy.PROHIBITED,
  });

  const conflictChild = engine.registerAsset({
    fileName: "child_conflict.txt",
    fileBuffer: Buffer.from("Derivative cut"),
    creatorId: "studio-02",
    parentAssets: [saParent.asset.asset_id],
    licenseType: LicenseType.CC_BY,
    aiTrainingPolicy: AiTrainingPolicy.PERMITTED,
  });

  const compatBad = engine.getRightsCompatibility(conflictChild.asset.asset_id);
  assert.equal(compatBad.compatible, false);
  assert.ok(compatBad.conflicts.some((c) => c.code === "SHARE_ALIKE_MISMATCH"));
  assert.ok(compatBad.conflicts.some((c) => c.code === "AI_TRAINING_POLICY_RELAXED"));
  assert.equal(compatBad.recommended_license, LicenseType.CC_BY_SA);
  assert.equal(compatBad.recommended_ai_training_policy, AiTrainingPolicy.PROHIBITED);

  const okChild = engine.registerAsset({
    fileName: "child_ok.txt",
    fileBuffer: Buffer.from("Compliant derivative"),
    creatorId: "studio-02",
    parentAssets: [saParent.asset.asset_id],
    licenseType: LicenseType.CC_BY_SA,
    aiTrainingPolicy: AiTrainingPolicy.PROHIBITED,
  });
  const compatOk = engine.getRightsCompatibility(okChild.asset.asset_id);
  assert.equal(compatOk.compatible, true);
  assert.equal(compatOk.conflicts.length, 0);
});

test("pure-TypeScript PNG perceptual dHash finds visually similar PNG frames and exports offline bundle", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);
  const originalPng = buildPixelPng(32, 32);
  const tweakedPng = buildPixelPng(32, 32, 0);

  assert.notEqual(sha256Buffer(originalPng), sha256Buffer(tweakedPng));

  const reg = engine.registerAsset({
    fileName: "frame_master.png",
    fileBuffer: originalPng,
    creatorId: "studio-01",
    model: "CinemaGen-XL",
    aiTrainingPolicy: AiTrainingPolicy.PROHIBITED,
  });

  const storedDhash = reg.extra.perceptual_dhash as string;
  assert.match(storedDhash, /^[0-9a-f]{16}$/);
  const queryDhash = computePngDHash(tweakedPng);
  assert.ok(queryDhash);
  assert.ok(hammingDistanceHex(storedDhash, queryDhash) <= 8);

  const sim = engine.findSimilarPngAssets({ fileBuffer: tweakedPng, maxDistance: 12 });
  assert.equal(sim.matches.length, 1);
  assert.equal(sim.matches[0].asset_id, reg.asset.asset_id);
  assert.ok(sim.matches[0].similarity_percent >= 80);

  const bundle = engine.exportOfflineBundle(reg.asset.asset_id, "Test Node");
  assert.equal(bundle.bundle_type, "offline-verification-bundle");
  assert.ok(bundle.manifest);
  assert.ok(bundle.signer_key_record);
  assert.ok(Array.isArray(bundle.transparency_proof));
  assert.ok(bundle.trust_breakdown);
  assert.ok(bundle.c2pa_claim);
});

function mp4Box(type: string, payload: Buffer): Buffer {
  const header = Buffer.alloc(8);
  header.writeUInt32BE(8 + payload.length, 0);
  header.write(type, 4, 4, "ascii");
  return Buffer.concat([header, payload]);
}

function buildSyntheticMp4(comfyGraphJson: string, xmpXml: string): Buffer {
  const ftyp = mp4Box("ftyp", Buffer.from("isom\x00\x00\x02\x00isommp41", "latin1"));

  // Build moov -> udta -> meta (4-byte fullbox flags) -> ilst -> cmt -> data (8-byte header + utf8)
  const dataHeader = Buffer.alloc(8);
  dataHeader.writeUInt32BE(1, 0); // UTF-8 indicator
  const dataBox = mp4Box("data", Buffer.concat([dataHeader, Buffer.from(comfyGraphJson, "utf8")]));
  const cmtBox = mp4Box("©cmt", dataBox);
  const ilstBox = mp4Box("ilst", cmtBox);
  const metaPayload = Buffer.concat([Buffer.alloc(4), ilstBox]);
  const metaBox = mp4Box("meta", metaPayload);
  const udtaBox = mp4Box("udta", metaBox);
  const moovBox = mp4Box("moov", udtaBox);

  const xmpUuid = Buffer.from("be7acfcb97a942e89c71999491e3afac", "hex");
  const uuidBox = mp4Box("uuid", Buffer.concat([xmpUuid, Buffer.from(xmpXml, "utf8")]));

  return Buffer.concat([ftyp, moovBox, uuidBox]);
}

test("MP4 metadata extractor parses ISO BMFF ilst ComfyUI workflow and XMP uuid boxes", () => {
  const comfyGraph = {
    "1": { class_type: "CheckpointLoaderSimple", inputs: { ckpt_name: "wan2.1_cinema_fp8.safetensors" } },
    "2": { class_type: "LoraLoader", inputs: { lora_name: "anamorphic_flare.safetensors" } },
    "3": { class_type: "CLIPTextEncode", inputs: { text: "24fps tracking shot through misty pine forest" } },
    "4": {
      class_type: "KSampler",
      inputs: { seed: 445566, steps: 24, cfg: 6.0, positive: ["3", 0] },
    },
  };
  const xmpXml = `<x:xmpmeta><rdf:RDF><rdf:Description><xmp:CreatorTool>ComfyUI-Video</xmp:CreatorTool></rdf:Description></rdf:RDF></x:xmpmeta>`;
  const mp4Buf = buildSyntheticMp4(JSON.stringify(comfyGraph), xmpXml);

  const extracted = extractAiMetadataFromMedia(mp4Buf);
  assert.equal(extracted.container, "mp4");
  assert.equal(extracted.source, "comfyui");
  assert.equal(extracted.model, "wan2.1_cinema_fp8.safetensors");
  assert.deepEqual(extracted.loras, ["anamorphic_flare.safetensors"]);
  assert.equal(extracted.prompt, "24fps tracking shot through misty pine forest");
  assert.equal(extracted.generation_settings.seed, 445566);
  assert.equal(extracted.generation_settings.steps, 24);
  assert.ok(extracted.raw_keys.includes("uuid:xmp"));
});

test("consent, territory, and expiry validate rights compatibility, trust readiness, and C2PA export", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);

  const parent = engine.registerAsset({
    fileName: "actor_plate.txt",
    fileBuffer: Buffer.from("actor plate bytes"),
    creatorId: "talent-agency",
    licenseType: LicenseType.CUSTOM,
    territory: ["US", "CA"],
    expiresAt: "2030-01-01T00:00:00Z",
    consent: {
      likeness_or_voice_consent: true,
      consent_holder: "Talent Agency LLC",
      consent_reference: "SAG-REL-2026-01",
    },
  });

  const c2pa = engine.exportAssetC2paClaim(parent.asset.asset_id);
  const workAssertion = c2pa.assertions.find((a) => a.label === "stds.schema-org.CreativeWork");
  assert.ok(workAssertion);
  assert.deepEqual(workAssertion.data.spatialCoverage, ["US", "CA"]);
  assert.equal(workAssertion.data.expires, "2030-01-01T00:00:00Z");
  assert.ok(workAssertion.data.consentDeclaration);

  // Child expanding beyond parent's US/CA territory -> TERRITORY_CONFLICT
  const conflictChild = engine.registerAsset({
    fileName: "eu_cut.txt",
    fileBuffer: Buffer.from("eu cut"),
    creatorId: "distributor-eu",
    parentAssets: [parent.asset.asset_id],
    licenseType: LicenseType.CUSTOM,
    territory: ["US", "EU"],
  });
  const compat = engine.getRightsCompatibility(conflictChild.asset.asset_id);
  assert.equal(compat.compatible, false);
  assert.ok(compat.conflicts.some((c) => c.code === "TERRITORY_CONFLICT"));

  // Expired license triggers verification warning and trust breakdown flag
  const expiredAsset = engine.registerAsset({
    fileName: "expired_promo.txt",
    fileBuffer: Buffer.from("expired promo"),
    creatorId: "promo-team",
    expiresAt: "2020-01-01T00:00:00Z",
  });
  const verifyExpired = engine.verifyAsset(expiredAsset.asset.asset_id);
  assert.ok(verifyExpired.warnings.some((w) => w.toLowerCase().includes("expired")));
  const trustExpired = engine.getAssetTrustBreakdown(expiredAsset.asset.asset_id);
  assert.equal(trustExpired.layers.rights_governance.not_expired, false);
});

test("streaming multipart parser computes incremental SHA-256 and switches to hash-only above buffer cap", async () => {
  const boundary = "----TestMultipartBoundary123";
  const payloadBytes = Buffer.from("Streaming 4K cinema reel sample bytes -- ContinuityChain");
  const body = Buffer.concat([
    Buffer.from(
      `--${boundary}\r\nContent-Disposition: form-data; name="creatorId"\r\n\r\nstream-studio\r\n` +
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="reel.mp4"\r\nContent-Type: video/mp4\r\n\r\n`,
      "utf-8"
    ),
    payloadBytes,
    Buffer.from(`\r\n--${boundary}--\r\n`, "utf-8"),
  ]);

  const makeReq = () => {
    const stream = Readable.from([body.subarray(0, 40), body.subarray(40)]);
    return Object.assign(stream, {
      headers: {
        "content-type": `multipart/form-data; boundary=${boundary}`,
        "content-length": String(body.length),
      },
    });
  };

  const full = await parseMultipartMediaRequest(makeReq() as never, { maxBufferedBytes: 1024 * 1024 });
  assert.equal(full.fields.creatorId, "stream-studio");
  assert.equal(full.file?.sha256, sha256Buffer(payloadBytes));
  assert.equal(full.file?.truncatedToHashOnly, false);
  assert.ok(full.file?.buffer?.equals(payloadBytes));

  const hashOnly = await parseMultipartMediaRequest(makeReq() as never, { maxBufferedBytes: 16 });
  assert.equal(hashOnly.file?.sha256, sha256Buffer(payloadBytes));
  assert.equal(hashOnly.file?.sizeBytes, payloadBytes.length);
  assert.equal(hashOnly.file?.truncatedToHashOnly, true);
  assert.equal(hashOnly.file?.buffer, undefined);
});

test("RFC 6962 Merkle transparency proof verifies odd-sized trees and rejects tampered roots", () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);

  const ids: string[] = [];
  for (let i = 0; i < 3; i++) {
    const m = engine.registerAsset({
      fileName: `shot_${i}.txt`,
      fileBuffer: Buffer.from(`shot payload ${i}`),
      creatorId: "studio-merkle",
    });
    ids.push(m.asset.asset_id);
  }

  const audit = engine.verifyTransparencyLog();
  assert.equal(audit.total_entries, 3);
  assert.match(audit.merkle_root, /^[0-9a-f]{64}$/);

  for (const id of ids) {
    const resp = engine.getTransparencyMerkleProof(id);
    assert.equal(resp.tree_size, 3);
    assert.equal(resp.merkle_root, audit.merkle_root);
    assert.equal(resp.proof.verified, true);
    assert.equal(verifyMerkleInclusionProof(resp.proof.entry.entry_hash, resp.proof), true);

    const tamperedProof = { ...resp.proof, merkle_root: "f".repeat(64) };
    assert.equal(verifyMerkleInclusionProof(resp.proof.entry.entry_hash, tamperedProof), false);
  }
});

test("pluggable KMS signers (CallbackKmsSigner and HttpKmsSigner) sign manifests without local private keys", async () => {
  const regDir1 = makeTempDir();
  const kmsPair1 = generateKeypair();
  const cbSigner = new CallbackKmsSigner({
    publicKeyPem: serializePublicKey(kmsPair1.publicKey),
    sign: async (canonicalBytes) =>
      (await import("node:crypto")).default.sign(null, canonicalBytes, kmsPair1.privateKey).toString("hex"),
  });

  const engine1 = new ContinuityChainEngine(regDir1, { signer: cbSigner });
  assert.equal(engine1.signerProvider, "external-kms");

  const { manifest: m1 } = await engine1.registerAssetDetailedAsync({
    fileName: "kms_shot.txt",
    fileBuffer: Buffer.from("kms frame"),
    creatorId: "enterprise-studio",
    model: "CinemaGen-KMS",
  });
  assert.equal(m1.signature?.public_key_id, cbSigner.getKeyId());
  assert.equal(engine1.verifyAsset(m1.asset.asset_id).signature_valid, true);

  // HttpKmsSigner against local KMS webhook server
  const kmsPair2 = generateKeypair();
  const kmsServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.from(c)));
    req.on("end", async () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf-8")) as { payload_base64: string };
      const cryptoMod = (await import("node:crypto")).default;
      const sigHex = cryptoMod
        .sign(null, Buffer.from(body.payload_base64, "base64"), kmsPair2.privateKey)
        .toString("hex");
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ signature_hex: sigHex }));
    });
  });

  await new Promise<void>((resolve) => kmsServer.listen(0, "127.0.0.1", () => resolve()));
  const addr = kmsServer.address();
  assert.ok(addr && typeof addr === "object");

  try {
    const regDir2 = makeTempDir();
    const httpSigner = new HttpKmsSigner({
      endpointUrl: `http://127.0.0.1:${addr.port}/sign`,
      publicKeyPem: serializePublicKey(kmsPair2.publicKey),
      allowUnsafeLocalhost: true,
    });
    const engine2 = new ContinuityChainEngine(regDir2, { signer: httpSigner });
    assert.equal(engine2.signerProvider, "webhook-kms");

    const { manifest: m2 } = await engine2.registerAssetDetailedAsync({
      fileName: "http_kms_shot.txt",
      fileBuffer: Buffer.from("http kms frame"),
      creatorId: "enterprise-studio",
    });
    assert.equal(engine2.verifyAsset(m2.asset.asset_id).signature_valid, true);
  } finally {
    await new Promise<void>((resolve) => kmsServer.close(() => resolve()));
  }
});

test("RFC 3161 TSA client builds DER queries, parses TimeStampResp, and attaches timestamp to manifest", async () => {
  const sampleDigest = sha256Buffer(Buffer.from("rfc3161 cinema reel"));
  const { der, nonceHex } = buildRfc3161Request(sampleDigest);
  assert.equal(der[0], 0x30); // ASN.1 SEQUENCE
  assert.equal(nonceHex.length, 16);

  const syntheticResp = buildSyntheticRfc3161GrantResponse("20261212120000Z");
  const parsed = parseRfc3161Response(syntheticResp);
  assert.equal(parsed.pki_status, 0);
  assert.equal(parsed.status_name, "granted");
  assert.equal(parsed.has_token, true);
  assert.equal(parsed.gen_time, "20261212120000Z");

  const tsaServer = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(Buffer.from(c)));
    req.on("end", () => {
      assert.equal(req.headers["content-type"], "application/timestamp-query");
      const reqBuf = Buffer.concat(chunks);
      assert.equal(reqBuf[0], 0x30);
      res.writeHead(200, { "Content-Type": "application/timestamp-reply" });
      res.end(buildSyntheticRfc3161GrantResponse("20261212153000Z"));
    });
  });

  await new Promise<void>((resolve) => tsaServer.listen(0, "127.0.0.1", () => resolve()));
  const addr = tsaServer.address();
  assert.ok(addr && typeof addr === "object");

  try {
    const regDir = makeTempDir();
    const engine = new ContinuityChainEngine(regDir);
    const m = engine.registerAsset({
      fileName: "tsa_shot.txt",
      fileBuffer: Buffer.from("rfc3161 cinema reel"),
      creatorId: "studio-tsa",
    });

    const record = await requestRfc3161Timestamp(
      m.asset.asset_hash,
      `http://127.0.0.1:${addr.port}/tsa`,
      { allowUnsafeLocalhost: true }
    );
    assert.equal(record.status_name, "granted");
    assert.equal(record.gen_time, "20261212153000Z");

    const updated = await engine.attachRfc3161Timestamp(m.asset.asset_id, record);
    assert.ok(updated.extra.tsa_timestamp);
    assert.equal(engine.verifyAsset(m.asset.asset_id).signature_valid, true);
    const c2pa = engine.exportAssetC2paClaim(m.asset.asset_id);
    assert.ok((c2pa.signature_info as Record<string, unknown>).tsa_timestamp);
  } finally {
    await new Promise<void>((resolve) => tsaServer.close(() => resolve()));
  }
});

test("@continuitychain/sdk offline helpers and ContinuityChainClient roundtrip cleanly", async () => {
  const regDir = makeTempDir();
  const engine = new ContinuityChainEngine(regDir);

  const apiServer = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.from(c));
    const rawBody = Buffer.concat(chunks).toString("utf-8");

    if (req.method === "GET" && url.pathname === "/api/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, key_id: engine.keyId }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/assets/register") {
      const body = JSON.parse(rawBody) as { fileName: string; contentText: string; creatorId: string };
      const m = engine.registerAsset({
        fileName: body.fileName,
        fileBuffer: Buffer.from(body.contentText, "utf-8"),
        creatorId: body.creatorId,
      });
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(JSON.stringify(m));
      return;
    }
    if (req.method === "GET" && url.pathname.startsWith("/api/log/proof/")) {
      const q = decodeURIComponent(url.pathname.slice("/api/log/proof/".length));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(engine.getTransparencyMerkleProof(q)));
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });

  await new Promise<void>((resolve) => apiServer.listen(0, "127.0.0.1", () => resolve()));
  const addr = apiServer.address();
  assert.ok(addr && typeof addr === "object");

  try {
    const client = new ContinuityChainClient({ baseUrl: `http://127.0.0.1:${addr.port}` });
    const health = await client.health();
    assert.equal(health.ok, true);

    assert.equal(sdkCanonicalJson({ b: 2, a: 1 }), '{"a":1,"b":2}');
    assert.equal(sdkSha256Hex("abc"), sha256Buffer(Buffer.from("abc")));

    const created = await client.registerAsset({
      fileName: "sdk_shot.txt",
      contentText: "SDK Cinema Payload",
      creatorId: "sdk-director",
    });
    const assetObj = created.asset as { asset_id: string };
    assert.ok(assetObj.asset_id.startsWith("CC-ASSET-"));
    assert.equal(sdkVerifyManifestSignature(created, engine.publicKeyPem), true);

    const proofResp = await client.getMerkleProof(assetObj.asset_id);
    assert.equal(
      sdkVerifyMerkleInclusionProof(proofResp.proof.entry.entry_hash, proofResp.proof),
      true
    );
  } finally {
    await new Promise<void>((resolve) => apiServer.close(() => resolve()));
  }
});





