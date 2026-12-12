import express, { NextFunction, Request, Response } from "express";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  generateKeypair,
  keyIdFromPublic,
  serializePrivateKey,
  serializePublicKey,
} from "./src/continuitychain/crypto.js";
import { ContinuityChainEngine } from "./src/continuitychain/engine.js";
import {
  WellKnownKeysBundleSchema,
  fetchWellKnownKeys,
  verifyManifestWithWellKnownBundle,
} from "./src/continuitychain/federation.js";
import {
  extractAiMetadataFromMedia,
  extractEmbeddedManifestFromPng,
  isPngBuffer,
} from "./src/continuitychain/metadata.js";
import { AiTrainingPolicy, ConsentInfo, LicenseType, RightsStatus } from "./src/continuitychain/models.js";
import { computePngDHash } from "./src/continuitychain/perceptual.js";
import {
  generatePayloadQrBuffer,
  generatePayloadQrDataUrl,
  generateVerificationQrDataUrl,
} from "./src/continuitychain/qrgen.js";
import { HttpKmsSigner } from "./src/continuitychain/signer.js";
import { requestRfc3161Timestamp } from "./src/continuitychain/tsa.js";
import { parseMultipartMediaRequest } from "./src/continuitychain/upload.js";
import { WebhookEventTypeSchema, WebhookRegistry } from "./src/continuitychain/webhooks.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const APP_ROOT = fs.existsSync(path.join(__dirname, "public"))
  ? __dirname
  : fs.existsSync(path.resolve(__dirname, "..", "public"))
    ? path.resolve(__dirname, "..")
    : process.cwd();

function resolveRegistryDir(): string {
  const configured = (process.env.REGISTRY_DIR || "").trim();
  if (configured) {
    return path.resolve(configured);
  }
  const seedDir = path.join(APP_ROOT, "demo", "demo_registry");
  if (process.env.VERCEL) {
    const tmpRegistryDir = "/tmp/continuitychain_registry";
    if (!fs.existsSync(path.join(tmpRegistryDir, "index.json")) && fs.existsSync(seedDir)) {
      fs.cpSync(seedDir, tmpRegistryDir, { recursive: true, force: false });
    }
    return tmpRegistryDir;
  }
  return seedDir;
}

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const REGISTRY_DIR = resolveRegistryDir();
const API_KEY = (process.env.CONTINUITYCHAIN_API_KEY || "").trim();

const kmsEndpoint = (process.env.CONTINUITYCHAIN_KMS_ENDPOINT || "").trim();
const kmsPubKeyPem = (process.env.CONTINUITYCHAIN_KMS_PUBLIC_KEY_PEM || "").trim();
const kmsSigner =
  kmsEndpoint && kmsPubKeyPem
    ? new HttpKmsSigner({
        endpointUrl: kmsEndpoint,
        publicKeyPem: kmsPubKeyPem,
        authToken: process.env.CONTINUITYCHAIN_KMS_TOKEN,
      })
    : undefined;

const engine = new ContinuityChainEngine(REGISTRY_DIR, kmsSigner ? { signer: kmsSigner } : undefined);
const webhooks = new WebhookRegistry(REGISTRY_DIR);

const app = express();
app.set("trust proxy", true);
app.use(express.json({ limit: "25mb" }));

function getRequestHost(req: Request): string {
  const forwardedHost = req.header("x-forwarded-host");
  if (forwardedHost && forwardedHost.trim()) {
    return forwardedHost.split(",")[0].trim();
  }
  return req.headers.host || `localhost:${PORT}`;
}

app.get("/firebase-applet-config.json", (_req: Request, res: Response) => {
  const cfgPath = path.join(APP_ROOT, "firebase-applet-config.json");
  let baseConfig: Record<string, string> = {};
  if (fs.existsSync(cfgPath)) {
    try {
      baseConfig = JSON.parse(fs.readFileSync(cfgPath, "utf-8")) as Record<string, string>;
    } catch {
      baseConfig = {};
    }
  }

  const envConfig: Record<string, string | undefined> = {
    projectId: process.env.FIREBASE_PROJECT_ID,
    appId: process.env.FIREBASE_APP_ID,
    apiKey: process.env.FIREBASE_API_KEY,
    authDomain: process.env.FIREBASE_AUTH_DOMAIN,
    firestoreDatabaseId: process.env.FIREBASE_FIRESTORE_DATABASE_ID,
    storageBucket: process.env.FIREBASE_STORAGE_BUCKET,
    messagingSenderId: process.env.FIREBASE_MESSAGING_SENDER_ID,
    measurementId: process.env.FIREBASE_MEASUREMENT_ID,
    oAuthClientId: process.env.FIREBASE_OAUTH_CLIENT_ID,
    recaptchaSiteKey: process.env.FIREBASE_RECAPTCHA_SITE_KEY,
  };

  const merged: Record<string, string> = { ...baseConfig };
  for (const [key, val] of Object.entries(envConfig)) {
    if (typeof val === "string" && val.trim()) {
      merged[key] = val.trim();
    }
  }

  if (!merged.apiKey || !merged.projectId) {
    res.status(404).json({ error: "Firebase configuration not provisioned" });
    return;
  }

  res.setHeader("Cache-Control", "no-store");
  res.json(merged);
});

function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf-8");
  const bufB = Buffer.from(b, "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireApiKey(req: Request, res: Response, next: NextFunction): void {
  if (!API_KEY) {
    next();
    return;
  }
  const headerKey = (req.header("x-api-key") || "").trim();
  const authHeader = (req.header("authorization") || "").trim();
  const bearerToken = authHeader.toLowerCase().startsWith("bearer ")
    ? authHeader.slice(7).trim()
    : "";
  const candidate = headerKey || bearerToken;
  if (!candidate || !safeEqualString(candidate, API_KEY)) {
    res.status(401).json({
      error: "Unauthorized: valid X-API-Key or Bearer token required for mutating operations",
    });
    return;
  }
  next();
}

app.get("/api/health", (_req: Request, res: Response) => {
  const logAudit = engine.verifyTransparencyLog();
  res.json({
    ok: true,
    standard: "ContinuityChain",
    version: "1.1",
    key_id: engine.keyId,
    signer_provider: engine.signerProvider,
    asset_count: engine.listAssets().length,
    auth_required: Boolean(API_KEY),
    transparency_entries: engine.getTransparencyLog().length,
    merkle_root: logAudit.merkle_root,
  });
});

app.get("/api/pubkey", (_req: Request, res: Response) => {
  res.json({
    key_id: engine.keyId,
    algorithm: "Ed25519",
    public_key_pem: engine.publicKeyPem,
  });
});

app.get("/api/keys", (_req: Request, res: Response) => {
  res.json({
    active_key_id: engine.keyId,
    keys: engine.listKeys(),
  });
});

app.get("/.well-known/continuitychain-keys.json", (req: Request, res: Response) => {
  res.json({
    standard: "ContinuityChain",
    version: "1.0",
    issuer: getRequestHost(req),
    active_key_id: engine.keyId,
    keys: engine.listKeys(),
  });
});

app.post("/api/keys/rotate", requireApiKey, (req: Request, res: Response) => {
  try {
    const reason =
      typeof req.body?.reason === "string" && req.body.reason.trim()
        ? req.body.reason.trim()
        : "Manual key rotation";
    const result = engine.rotateKey(reason);
    void webhooks.dispatchEvent("key.rotated", result as unknown as Record<string, unknown>);
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : "Key rotation failed" });
  }
});

app.post("/api/keys/:keyId/revoke", requireApiKey, (req: Request, res: Response) => {
  try {
    const reason =
      typeof req.body?.reason === "string" && req.body.reason.trim()
        ? req.body.reason.trim()
        : "Revoked via registry API";
    const revoked = engine.revokeKey(String(req.params.keyId), reason);
    void webhooks.dispatchEvent("key.revoked", { revoked });
    res.json({
      revoked,
      active_key_id: engine.keyId,
      keys: engine.listKeys(),
    });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Key revocation failed" });
  }
});

app.post("/api/inspect-media", (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { contentBase64?: string };
    if (typeof body.contentBase64 !== "string" || !body.contentBase64.trim()) {
      res.status(400).json({ error: "contentBase64 is required to inspect media metadata" });
      return;
    }
    const buf = Buffer.from(body.contentBase64, "base64");
    const metadata = extractAiMetadataFromMedia(buf);
    const perceptualDhash = isPngBuffer(buf) ? computePngDHash(buf) : null;
    res.json({ ...metadata, perceptual_dhash: perceptualDhash });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Media inspection failed" });
  }
});

app.post("/api/inspect-media/multipart", async (req: Request, res: Response) => {
  try {
    const uploaded = await parseMultipartMediaRequest(req);
    if (!uploaded.file) {
      res.status(400).json({ error: "Multipart file field is required" });
      return;
    }
    const buf = uploaded.file.buffer;
    const metadata = buf
      ? extractAiMetadataFromMedia(buf)
      : {
          container: "unknown",
          source: "none",
          model: null,
          loras: [],
          prompt: null,
          negative_prompt: null,
          generation_settings: {},
          raw_keys: [],
        };
    const perceptualDhash = buf && isPngBuffer(buf) ? computePngDHash(buf) : null;
    res.json({
      ...metadata,
      file_name: uploaded.file.fileName,
      file_size_bytes: uploaded.file.sizeBytes,
      sha256: uploaded.file.sha256,
      truncated_to_hash_only: uploaded.file.truncatedToHashOnly,
      perceptual_dhash: perceptualDhash,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Multipart inspection failed" });
  }
});

app.get("/api/log", (_req: Request, res: Response) => {
  res.json({
    entries: engine.getTransparencyLog(),
    audit: engine.verifyTransparencyLog(),
  });
});

app.get("/api/log/verify", (_req: Request, res: Response) => {
  res.json(engine.verifyTransparencyLog());
});

app.get("/api/log/proof/:id", (req: Request, res: Response) => {
  try {
    res.json(engine.getTransparencyMerkleProof(String(req.params.id)));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Merkle proof not found" });
  }
});

app.get("/api/log/:assetId", (req: Request, res: Response) => {
  const assetId = String(req.params.assetId);
  res.json({
    asset_id: assetId,
    entries: engine.getAssetTransparencyProof(assetId),
    audit: engine.verifyTransparencyLog(),
  });
});

app.get("/api/assets", (_req: Request, res: Response) => {
  try {
    const entries = engine.listAssets();
    const enriched = entries.map((entry) => {
      try {
        const manifest = engine.loadManifest(entry.asset_id);
        return {
          ...entry,
          asset_type: manifest.asset.asset_type,
          file_size_bytes: manifest.asset.file_size_bytes ?? null,
          creator_id: manifest.rights.creator.creator_id,
          creator_name: manifest.rights.creator.display_name ?? null,
          license: manifest.rights.license,
          rights_status: manifest.rights.status,
          ai_training_policy: manifest.rights.ai_training_policy ?? null,
          territory: manifest.rights.territory ?? null,
          expires_at: manifest.rights.expires_at ?? null,
          tsa_timestamped: Boolean(manifest.extra?.tsa_timestamp),
          model: manifest.creation?.model ?? null,
          model_version: manifest.creation?.model_version ?? null,
          parent_assets: manifest.provenance.parent_assets,
        };
      } catch {
        return entry;
      }
    });
    res.json({ assets: enriched });
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : "Failed to list assets" });
  }
});

app.get("/api/assets/lookup", (req: Request, res: Response) => {
  const hash = typeof req.query.hash === "string" ? req.query.hash.trim() : "";
  if (!/^[0-9a-fA-F]{64}$/.test(hash)) {
    res.status(400).json({ error: "Valid 64-character SHA-256 hash query parameter is required" });
    return;
  }
  const matches = engine.findAssetsByHash(hash);
  res.json({
    hash: hash.toLowerCase(),
    duplicate_found: matches.length > 0,
    matches,
  });
});

app.post("/api/assets/similarity", (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as {
      contentBase64?: string;
      dhash?: string;
      maxDistance?: number;
    };
    const fileBuffer =
      typeof body.contentBase64 === "string" && body.contentBase64.trim()
        ? Buffer.from(body.contentBase64, "base64")
        : undefined;
    const result = engine.findSimilarPngAssets({
      fileBuffer,
      dhash: body.dhash,
      maxDistance: body.maxDistance,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Similarity search failed" });
  }
});

app.post("/api/cosign/ephemeral-keypair", (_req: Request, res: Response) => {
  const pair = generateKeypair();
  res.json({
    ephemeral: true,
    note: "Generated in memory for client co-signing; private key is not persisted on the server.",
    key_id: keyIdFromPublic(pair.publicKey),
    public_key_pem: serializePublicKey(pair.publicKey),
    private_key_pem: serializePrivateKey(pair.privateKey),
  });
});

app.get("/api/assets/:id", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const { rawText } = engine.loadManifestWithRaw(assetId);
    res.type("application/json").send(rawText);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Asset not found" });
  }
});

app.get("/api/assets/:id/trust", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    res.json(engine.getAssetTrustBreakdown(assetId));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Asset not found" });
  }
});

app.get("/api/assets/:id/rights/compatibility", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    res.json(engine.getRightsCompatibility(assetId));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Asset not found" });
  }
});

app.get("/api/assets/:id/bundle", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const bundle = engine.exportOfflineBundle(assetId, getRequestHost(req));
    if (req.query.download === "1") {
      res.setHeader("Content-Disposition", `attachment; filename="${path.basename(assetId)}.bundle.json"`);
    }
    res.json(bundle);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Bundle export failed" });
  }
});

app.post("/api/assets/:id/cosign", requireApiKey, (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const body = (req.body ?? {}) as {
      cosignerId?: string;
      role?: string;
      statement?: string;
      privateKeyPem?: string;
      publicKeyPem?: string;
      signatureHex?: string;
    };
    const result = engine.cosignAsset(assetId, {
      cosignerId: body.cosignerId || "",
      role: body.role || "",
      statement: body.statement,
      privateKeyPem: body.privateKeyPem,
      publicKeyPem: body.publicKeyPem,
      signatureHex: body.signatureHex,
    });
    void webhooks.dispatchEvent("provenance.event_appended", {
      asset_id: assetId,
      event_type: "cosignature",
      actor: result.cosignature.cosigner_id,
      role: result.cosignature.role,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Co-signing failed" });
  }
});

app.get("/api/assets/:id/lineage", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    res.json(engine.getLineage(assetId));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Asset not found" });
  }
});

app.get("/api/assets/:id/lineage/graph", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    res.json(engine.getLineageGraph(assetId));
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Asset not found" });
  }
});

app.get("/api/assets/:id/export/c2pa", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const claim = engine.exportAssetC2paClaim(assetId, getRequestHost(req));
    if (req.query.download === "1") {
      res.setHeader("Content-Disposition", `attachment; filename="${path.basename(assetId)}.c2pa.json"`);
    }
    res.json(claim);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "C2PA export failed" });
  }
});

app.get("/api/assets/:id/export/png", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const exported = engine.exportAssetPngWithEmbeddedManifest(assetId);
    res.setHeader("Content-Type", "image/png");
    res.setHeader("Content-Disposition", `attachment; filename="${exported.fileName}"`);
    res.send(exported.buffer);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "PNG export failed" });
  }
});

app.get("/api/assets/:id/payload", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const payload = engine.getPublicVerificationPayload(assetId);
    res.json(payload);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Asset not found" });
  }
});

app.post("/api/assets/:id/events", requireApiKey, async (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const body = (req.body ?? {}) as {
      eventType?: string;
      actor?: string;
      description?: string;
      relatedAssets?: string[] | string;
      newRightsStatus?: string;
      newLicense?: string;
    };

    if (!body.eventType?.trim() || !body.actor?.trim() || !body.description?.trim()) {
      res.status(400).json({ error: "eventType, actor, and description are required" });
      return;
    }

    const statusValues = Object.values(RightsStatus) as string[];
    const newRightsStatus =
      body.newRightsStatus && statusValues.includes(body.newRightsStatus)
        ? (body.newRightsStatus as RightsStatus)
        : undefined;

    const licenseValues = Object.values(LicenseType) as string[];
    const newLicense =
      body.newLicense && licenseValues.includes(body.newLicense)
        ? (body.newLicense as LicenseType)
        : undefined;

    const relatedAssets = Array.isArray(body.relatedAssets)
      ? body.relatedAssets.map((s) => String(s).trim()).filter(Boolean)
      : typeof body.relatedAssets === "string"
        ? body.relatedAssets.split(",").map((s) => s.trim()).filter(Boolean)
        : [];

    const updated = await engine.appendProvenanceEventAsync(assetId, {
      eventType: body.eventType.trim(),
      actor: body.actor.trim(),
      description: body.description.trim(),
      relatedAssets,
      newRightsStatus,
      newLicense,
    });
    void webhooks.dispatchEvent("provenance.event_appended", {
      asset_id: assetId,
      event_type: body.eventType.trim(),
      actor: body.actor.trim(),
      rights_status: updated.rights.status,
    });
    res.json(updated);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Failed to append event" });
  }
});

app.post("/api/assets/:id/timestamp", requireApiKey, async (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const body = (req.body ?? {}) as { tsaUrl?: string };
    const tsaUrl = (body.tsaUrl || process.env.CONTINUITYCHAIN_TSA_URL || "").trim();
    if (!tsaUrl) {
      res.status(400).json({ error: "tsaUrl is required (or set CONTINUITYCHAIN_TSA_URL)" });
      return;
    }
    const manifest = engine.loadManifest(assetId);
    const tsaRecord = await requestRfc3161Timestamp(manifest.asset.asset_hash, tsaUrl);
    const updated = await engine.attachRfc3161Timestamp(assetId, tsaRecord);
    void webhooks.dispatchEvent("provenance.event_appended", {
      asset_id: assetId,
      event_type: "rfc3161_timestamp",
      actor: "tsa-client",
      tsa_url: tsaRecord.tsa_url,
    });
    res.json({ manifest: updated, tsa_timestamp: tsaRecord });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "RFC 3161 timestamping failed" });
  }
});

app.post("/api/assets/register", requireApiKey, async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as {
      fileName?: string;
      contentBase64?: string;
      contentText?: string;
      assetHash?: string;
      fileSizeBytes?: number;
      mimeType?: string;
      creatorId?: string;
      creatorName?: string;
      contributors?: Array<{
        contributor_id: string;
        role: string;
        display_name?: string;
        share_percent?: number;
      }>;
      model?: string;
      modelVersion?: string;
      lora?: string[] | string;
      prompt?: string;
      redactPrompt?: boolean;
      generationSettings?: Record<string, unknown>;
      licenseType?: string;
      usagePermissions?: string[] | string;
      aiTrainingPolicy?: string;
      consent?: ConsentInfo;
      territory?: string[] | string;
      expiresAt?: string;
      tsaUrl?: string;
      parentAssets?: string[] | string;
    };

    if (!body.creatorId || !body.creatorId.trim()) {
      res.status(400).json({ error: "creatorId is required" });
      return;
    }

    let fileBuffer: Buffer | undefined;
    let assetHash: string | undefined;
    if (typeof body.contentBase64 === "string" && body.contentBase64.length > 0) {
      fileBuffer = Buffer.from(body.contentBase64, "base64");
    } else if (typeof body.contentText === "string" && body.contentText.length > 0) {
      fileBuffer = Buffer.from(body.contentText, "utf-8");
    } else if (typeof body.assetHash === "string" && /^[0-9a-fA-F]{64}$/.test(body.assetHash.trim())) {
      assetHash = body.assetHash.trim().toLowerCase();
    } else {
      res.status(400).json({
        error: "Provide asset content (contentBase64/contentText) or a valid 64-character SHA-256 assetHash",
      });
      return;
    }

    const licenseValues = Object.values(LicenseType) as string[];
    const licenseType =
      body.licenseType && licenseValues.includes(body.licenseType)
        ? (body.licenseType as LicenseType)
        : LicenseType.ALL_RIGHTS_RESERVED;

    const trainingValues = Object.values(AiTrainingPolicy) as string[];
    const aiTrainingPolicy =
      body.aiTrainingPolicy && trainingValues.includes(body.aiTrainingPolicy)
        ? (body.aiTrainingPolicy as AiTrainingPolicy)
        : undefined;

    const parseList = (val?: string[] | string): string[] => {
      if (Array.isArray(val)) return val.map((x) => String(x).trim()).filter(Boolean);
      if (typeof val === "string") return val.split(",").map((x) => x.trim()).filter(Boolean);
      return [];
    };

    const contributors = Array.isArray(body.contributors)
      ? body.contributors
          .filter((c) => c && c.contributor_id && c.role)
          .map((c) => ({
            contributor_id: String(c.contributor_id).trim(),
            role: String(c.role).trim(),
            display_name: c.display_name ? String(c.display_name).trim() : undefined,
            share_percent:
              typeof c.share_percent === "number" && Number.isFinite(c.share_percent)
                ? c.share_percent
                : undefined,
          }))
      : [];

    const territoryList = parseList(body.territory);
    const result = await engine.registerAssetDetailedAsync({
      fileName: body.fileName?.trim() || "untitled_asset.txt",
      fileBuffer,
      assetHash,
      fileSizeBytes: typeof body.fileSizeBytes === "number" ? body.fileSizeBytes : undefined,
      mimeType: body.mimeType || null,
      creatorId: body.creatorId.trim(),
      creatorName: body.creatorName?.trim() || null,
      contributors,
      model: body.model?.trim() || null,
      modelVersion: body.modelVersion?.trim() || null,
      lora: parseList(body.lora),
      prompt: body.prompt?.trim() || null,
      redactPrompt: Boolean(body.redactPrompt),
      generationSettings: body.generationSettings ?? {},
      licenseType,
      usagePermissions: parseList(body.usagePermissions),
      aiTrainingPolicy,
      consent: body.consent,
      territory: territoryList.length ? territoryList : undefined,
      expiresAt: body.expiresAt?.trim() || undefined,
      parentAssets: parseList(body.parentAssets),
      copyAsset: Boolean(fileBuffer),
    });

    let finalManifest = result.manifest;
    if (body.tsaUrl && body.tsaUrl.trim()) {
      const tsaRecord = await requestRfc3161Timestamp(finalManifest.asset.asset_hash, body.tsaUrl.trim());
      finalManifest = await engine.attachRfc3161Timestamp(finalManifest.asset.asset_id, tsaRecord);
    }

    void webhooks.dispatchEvent("asset.registered", {
      asset_id: finalManifest.asset.asset_id,
      file_name: finalManifest.asset.file_name,
      asset_hash: finalManifest.asset.asset_hash,
      creator_id: finalManifest.rights.creator.creator_id,
      license: finalManifest.rights.license,
    });

    res.status(201).json({
      ...finalManifest,
      _disclosure_secret: result.disclosure_secret,
      _transparency_receipt: result.transparency_receipt,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Registration failed" });
  }
});

app.post("/api/assets/register/multipart", requireApiKey, async (req: Request, res: Response) => {
  try {
    const { fields, file } = await parseMultipartMediaRequest(req);
    const creatorId = (fields.creatorId || "").trim();
    if (!creatorId) {
      res.status(400).json({ error: "creatorId form field is required" });
      return;
    }
    if (!file) {
      res.status(400).json({ error: "Multipart file upload is required" });
      return;
    }

    const parseList = (val?: string): string[] =>
      val ? val.split(",").map((x) => x.trim()).filter(Boolean) : [];

    let generationSettings: Record<string, unknown> = {};
    if (fields.generationSettings?.trim()) {
      generationSettings = JSON.parse(fields.generationSettings) as Record<string, unknown>;
    }

    let extractedMeta = null;
    if (file.buffer) {
      extractedMeta = extractAiMetadataFromMedia(file.buffer);
    }

    const licenseValues = Object.values(LicenseType) as string[];
    const licenseType =
      fields.licenseType && licenseValues.includes(fields.licenseType)
        ? (fields.licenseType as LicenseType)
        : LicenseType.ALL_RIGHTS_RESERVED;

    const trainingValues = Object.values(AiTrainingPolicy) as string[];
    const aiTrainingPolicy =
      fields.aiTrainingPolicy && trainingValues.includes(fields.aiTrainingPolicy)
        ? (fields.aiTrainingPolicy as AiTrainingPolicy)
        : undefined;

    let consent: ConsentInfo | undefined;
    if (fields.consent?.trim()) {
      consent = JSON.parse(fields.consent) as ConsentInfo;
    }
    const territoryList = parseList(fields.territory);
    const copyAsset = fields.copyAsset !== "false" && Boolean(file.buffer);

    const result = await engine.registerAssetDetailedAsync({
      fileName: (fields.fileName || file.fileName).trim(),
      fileBuffer: copyAsset ? file.buffer : undefined,
      assetHash: file.sha256,
      fileSizeBytes: file.sizeBytes,
      mimeType: fields.mimeType || file.mimeType,
      creatorId,
      creatorName: fields.creatorName?.trim() || null,
      model: fields.model?.trim() || extractedMeta?.model || null,
      modelVersion: fields.modelVersion?.trim() || null,
      lora: parseList(fields.lora).length ? parseList(fields.lora) : extractedMeta?.loras ?? [],
      prompt: fields.prompt?.trim() || extractedMeta?.prompt || null,
      redactPrompt: fields.redactPrompt === "true",
      generationSettings: Object.keys(generationSettings).length
        ? generationSettings
        : extractedMeta?.generation_settings ?? {},
      licenseType,
      usagePermissions: parseList(fields.usagePermissions),
      aiTrainingPolicy,
      consent,
      territory: territoryList.length ? territoryList : undefined,
      expiresAt: fields.expiresAt?.trim() || undefined,
      parentAssets: parseList(fields.parentAssets),
      copyAsset,
    });

    void webhooks.dispatchEvent("asset.registered", {
      asset_id: result.manifest.asset.asset_id,
      file_name: result.manifest.asset.file_name,
      asset_hash: result.manifest.asset.asset_hash,
      creator_id: result.manifest.rights.creator.creator_id,
      license: result.manifest.rights.license,
      multipart_stream: true,
    });

    res.status(201).json({
      ...result.manifest,
      _streamed_sha256: file.sha256,
      _truncated_to_hash_only: file.truncatedToHashOnly,
      _disclosure_secret: result.disclosure_secret,
      _transparency_receipt: result.transparency_receipt,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Multipart registration failed" });
  }
});

app.post("/api/assets/batch-register", requireApiKey, async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { items?: Array<Record<string, unknown>> };
    if (!Array.isArray(body.items) || body.items.length === 0) {
      res.status(400).json({ error: "items array with at least one asset entry is required" });
      return;
    }
    if (body.items.length > 50) {
      res.status(400).json({ error: "Batch registration is limited to 50 items per request" });
      return;
    }

    const licenseValues = Object.values(LicenseType) as string[];
    const trainingValues = Object.values(AiTrainingPolicy) as string[];
    const parseList = (val: unknown): string[] => {
      if (Array.isArray(val)) return val.map((x) => String(x).trim()).filter(Boolean);
      if (typeof val === "string") return val.split(",").map((x) => x.trim()).filter(Boolean);
      return [];
    };

    const registered: Array<{
      index: number;
      asset_id: string;
      file_name: string;
      asset_hash: string;
    }> = [];
    const errors: Array<{ index: number; error: string }> = [];

    for (let index = 0; index < body.items.length; index++) {
      const rawItem = body.items[index];
      try {
        const item = rawItem || {};
        const creatorId = typeof item.creatorId === "string" ? item.creatorId.trim() : "";
        if (!creatorId) {
          throw new Error("creatorId is required");
        }
        let fileBuffer: Buffer | undefined;
        let assetHash: string | undefined;
        if (typeof item.contentBase64 === "string" && item.contentBase64.length > 0) {
          fileBuffer = Buffer.from(item.contentBase64, "base64");
        } else if (typeof item.contentText === "string" && item.contentText.length > 0) {
          fileBuffer = Buffer.from(item.contentText, "utf-8");
        } else if (typeof item.assetHash === "string" && /^[0-9a-fA-F]{64}$/.test(item.assetHash.trim())) {
          assetHash = item.assetHash.trim().toLowerCase();
        } else {
          throw new Error("Provide contentBase64, contentText, or 64-char SHA-256 assetHash");
        }

        const licenseType =
          typeof item.licenseType === "string" && licenseValues.includes(item.licenseType)
            ? (item.licenseType as LicenseType)
            : LicenseType.ALL_RIGHTS_RESERVED;

        const aiTrainingPolicy =
          typeof item.aiTrainingPolicy === "string" && trainingValues.includes(item.aiTrainingPolicy)
            ? (item.aiTrainingPolicy as AiTrainingPolicy)
            : undefined;

        const contributors = Array.isArray(item.contributors)
          ? item.contributors
              .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === "object"))
              .filter((c) => c.contributor_id && c.role)
              .map((c) => ({
                contributor_id: String(c.contributor_id).trim(),
                role: String(c.role).trim(),
                display_name: c.display_name ? String(c.display_name).trim() : undefined,
                share_percent:
                  typeof c.share_percent === "number" && Number.isFinite(c.share_percent)
                    ? c.share_percent
                    : undefined,
              }))
          : [];

        const territoryList = parseList(item.territory);
        const out = await engine.registerAssetDetailedAsync({
          fileName:
            typeof item.fileName === "string" && item.fileName.trim()
              ? item.fileName.trim()
              : `batch_asset_${index + 1}.txt`,
          fileBuffer,
          assetHash,
          fileSizeBytes: typeof item.fileSizeBytes === "number" ? item.fileSizeBytes : undefined,
          mimeType: typeof item.mimeType === "string" ? item.mimeType : null,
          creatorId,
          creatorName: typeof item.creatorName === "string" ? item.creatorName.trim() : null,
          contributors,
          model: typeof item.model === "string" ? item.model.trim() : null,
          modelVersion: typeof item.modelVersion === "string" ? item.modelVersion.trim() : null,
          lora: parseList(item.lora),
          prompt: typeof item.prompt === "string" ? item.prompt.trim() : null,
          redactPrompt: Boolean(item.redactPrompt),
          licenseType,
          usagePermissions: parseList(item.usagePermissions),
          aiTrainingPolicy,
          territory: territoryList.length ? territoryList : undefined,
          expiresAt: typeof item.expiresAt === "string" ? item.expiresAt.trim() : undefined,
          parentAssets: parseList(item.parentAssets),
          copyAsset: Boolean(fileBuffer),
        });

        registered.push({
          index,
          asset_id: out.manifest.asset.asset_id,
          file_name: out.manifest.asset.file_name,
          asset_hash: out.manifest.asset.asset_hash,
        });

        void webhooks.dispatchEvent("asset.registered", {
          asset_id: out.manifest.asset.asset_id,
          file_name: out.manifest.asset.file_name,
          asset_hash: out.manifest.asset.asset_hash,
          creator_id: out.manifest.rights.creator.creator_id,
          license: out.manifest.rights.license,
          batch: true,
        });
      } catch (itemErr) {
        errors.push({
          index,
          error: itemErr instanceof Error ? itemErr.message : "Batch item failed",
        });
      }
    }

    res.status(registered.length > 0 ? 201 : 400).json({
      registered_count: registered.length,
      error_count: errors.length,
      registered,
      errors,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Batch registration failed" });
  }
});

app.post("/api/verify/standalone", (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as {
      manifestRaw?: string;
      contentBase64?: string;
      contentText?: string;
      assetHash?: string;
      publicKeyPem?: string;
    };

    let fileBuffer: Buffer | undefined;
    if (typeof body.contentBase64 === "string" && body.contentBase64.length > 0) {
      fileBuffer = Buffer.from(body.contentBase64, "base64");
    } else if (typeof body.contentText === "string" && body.contentText.length > 0) {
      fileBuffer = Buffer.from(body.contentText, "utf-8");
    }

    const hasEmbeddedPng = Boolean(
      fileBuffer && isPngBuffer(fileBuffer) && extractEmbeddedManifestFromPng(fileBuffer)
    );

    if ((!body.manifestRaw || !body.manifestRaw.trim()) && !hasEmbeddedPng) {
      res.status(400).json({
        error: "manifestRaw JSON is required (or upload a PNG containing an embedded ContinuityChain manifest)",
      });
      return;
    }

    const result = engine.verifyStandaloneManifest(body.manifestRaw?.trim() || "", {
      fileBuffer,
      assetHash: body.assetHash?.trim() || undefined,
      publicKeyPem: body.publicKeyPem?.trim() || undefined,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Standalone verification failed" });
  }
});

app.post("/api/verify/federated", async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as {
      manifestRaw?: string;
      issuerUrl?: string;
      wellKnownKeysJson?: string;
      contentBase64?: string;
      contentText?: string;
      assetHash?: string;
    };

    let fileBuffer: Buffer | undefined;
    if (typeof body.contentBase64 === "string" && body.contentBase64.length > 0) {
      fileBuffer = Buffer.from(body.contentBase64, "base64");
    } else if (typeof body.contentText === "string" && body.contentText.length > 0) {
      fileBuffer = Buffer.from(body.contentText, "utf-8");
    }

    let manifestRaw = body.manifestRaw?.trim() || "";
    if (!manifestRaw && fileBuffer && isPngBuffer(fileBuffer)) {
      const embedded = extractEmbeddedManifestFromPng(fileBuffer);
      if (embedded) manifestRaw = embedded.manifestRaw;
    }
    if (!manifestRaw) {
      res.status(400).json({ error: "manifestRaw JSON is required for federated verification" });
      return;
    }

    let bundle;
    if (body.wellKnownKeysJson && body.wellKnownKeysJson.trim()) {
      bundle = WellKnownKeysBundleSchema.parse(JSON.parse(body.wellKnownKeysJson));
    } else if (body.issuerUrl && body.issuerUrl.trim()) {
      bundle = await fetchWellKnownKeys(body.issuerUrl);
    } else {
      res.status(400).json({
        error: "Provide either issuerUrl (HTTPS ContinuityChain node) or wellKnownKeysJson bundle",
      });
      return;
    }

    const result = verifyManifestWithWellKnownBundle(engine, manifestRaw, bundle, {
      fileBuffer,
      assetHash: body.assetHash?.trim() || undefined,
    });
    res.json(result);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : "Federated verification failed",
    });
  }
});

app.post("/api/verify/prompt-commitment", (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as {
      assetId?: string;
      manifestRaw?: string;
      prompt?: string;
      salt?: string;
    };
    if (typeof body.prompt !== "string" || !body.prompt.length) {
      res.status(400).json({ error: "prompt is required" });
      return;
    }
    if (!body.assetId?.trim() && !body.manifestRaw?.trim()) {
      res.status(400).json({ error: "assetId or manifestRaw is required" });
      return;
    }
    const result = engine.verifyPromptDisclosure(
      body.assetId?.trim() || "STANDALONE",
      body.prompt,
      body.salt || "",
      body.manifestRaw?.trim() || undefined
    );
    res.json(result);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : "Prompt commitment verification failed",
    });
  }
});

app.post("/api/verify/multipart", async (req: Request, res: Response) => {
  try {
    const { fields, file } = await parseMultipartMediaRequest(req);
    if (!file) {
      res.status(400).json({ error: "Multipart file upload is required" });
      return;
    }

    const assetId = (fields.assetId || "").trim();
    const manifestRaw = (fields.manifestRaw || "").trim();
    const publicKeyPem = (fields.publicKeyPem || "").trim() || undefined;

    if (assetId) {
      const result = engine.verifyAsset(assetId, {
        fileBuffer: file.buffer,
        assetHash: file.sha256,
        publicKeyPem,
        manifestOverrideRaw: manifestRaw || undefined,
      });
      res.json({ ...result, streamed_sha256: file.sha256 });
      return;
    }

    const result = engine.verifyStandaloneManifest(manifestRaw, {
      fileBuffer: file.buffer,
      assetHash: file.sha256,
      publicKeyPem,
    });
    res.json({ ...result, streamed_sha256: file.sha256 });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Multipart verification failed" });
  }
});

app.post("/api/assets/:id/verify", (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const body = (req.body ?? {}) as {
      contentBase64?: string;
      contentText?: string;
      assetHash?: string;
      publicKeyPem?: string;
      manifestOverrideRaw?: string;
    };

    let fileBuffer: Buffer | undefined;
    if (typeof body.contentBase64 === "string" && body.contentBase64.length > 0) {
      fileBuffer = Buffer.from(body.contentBase64, "base64");
    } else if (typeof body.contentText === "string" && body.contentText.length > 0) {
      fileBuffer = Buffer.from(body.contentText, "utf-8");
    }

    const result = engine.verifyAsset(assetId, {
      fileBuffer,
      assetHash: body.assetHash?.trim() || undefined,
      publicKeyPem: body.publicKeyPem?.trim() || undefined,
      manifestOverrideRaw: body.manifestOverrideRaw?.trim() || undefined,
    });

    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : "Verification failed" });
  }
});

app.get("/api/assets/:id/qr", async (req: Request, res: Response) => {
  const assetId = String(req.params.id);
  try {
    const payload = engine.getPublicVerificationPayload(assetId);
    const proto = (req.header("x-forwarded-proto") || req.protocol || "http").split(",")[0].trim();
    const host = getRequestHost(req);
    const verificationUrl = `${proto}://${host}/verify/${encodeURIComponent(assetId)}`;

    if (req.query.format === "png") {
      const png = await generatePayloadQrBuffer(payload);
      res.setHeader("Content-Type", "image/png");
      res.send(png);
      return;
    }

    const [payloadQrDataUrl, urlQrDataUrl] = await Promise.all([
      generatePayloadQrDataUrl(payload),
      generateVerificationQrDataUrl(verificationUrl),
    ]);

    res.json({
      asset_id: assetId,
      verification_url: verificationUrl,
      payload,
      payload_qr_data_url: payloadQrDataUrl,
      url_qr_data_url: urlQrDataUrl,
    });
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "QR generation failed" });
  }
});

app.post("/api/verify/batch", (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as { assetIds?: string[] };
    const assetIds = Array.isArray(body.assetIds)
      ? body.assetIds.map((s) => String(s).trim()).filter(Boolean)
      : undefined;
    res.json(engine.verifyBatch(assetIds));
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Batch audit failed" });
  }
});

app.get("/api/audit/report", (req: Request, res: Response) => {
  try {
    const report = engine.generateComplianceReport(getRequestHost(req));
    if (req.query.download === "1") {
      res.setHeader("Content-Disposition", 'attachment; filename="continuitychain-compliance-report.json"');
    }
    res.json(report);
  } catch (err) {
    res.status(500).json({ error: err instanceof Error ? err.message : "Compliance report failed" });
  }
});

app.get("/api/webhooks", (_req: Request, res: Response) => {
  res.json({ webhooks: webhooks.listWebhooks() });
});

app.post("/api/webhooks", requireApiKey, async (req: Request, res: Response) => {
  try {
    const body = (req.body ?? {}) as {
      url?: string;
      events?: string[];
      description?: string;
    };
    if (!body.url || !body.url.trim()) {
      res.status(400).json({ error: "Webhook URL is required" });
      return;
    }
    const events = Array.isArray(body.events)
      ? body.events.map((e) => WebhookEventTypeSchema.parse(e))
      : undefined;
    const created = await webhooks.registerWebhook({
      url: body.url.trim(),
      events,
      description: body.description,
    });
    res.status(201).json(created);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : "Webhook registration failed" });
  }
});

app.post("/api/webhooks/:id/test", requireApiKey, async (req: Request, res: Response) => {
  try {
    const report = await webhooks.sendTestPing(String(req.params.id));
    res.json(report);
  } catch (err) {
    res.status(404).json({ error: err instanceof Error ? err.message : "Webhook test failed" });
  }
});

app.delete("/api/webhooks/:id", requireApiKey, (req: Request, res: Response) => {
  const deleted = webhooks.deleteWebhook(String(req.params.id));
  if (!deleted) {
    res.status(404).json({ error: "Webhook not found" });
    return;
  }
  res.json({ deleted: true, id: String(req.params.id) });
});

const publicDir = path.join(APP_ROOT, "public");
app.use(express.static(publicDir));

app.get("/verify/:id", (_req: Request, res: Response) => {
  res.sendFile(path.join(publicDir, "index.html"));
});

app.get("*", (_req: Request, res: Response) => {
  res.sendFile(path.join(publicDir, "index.html"));
});

if (!process.env.VERCEL) {
  app.listen(PORT, HOST, () => {
    console.log(`ContinuityChain server listening on http://${HOST}:${PORT}`);
    console.log(`Registry directory: ${engine.registryDir} (key_id=${engine.keyId})`);
  });
}

export default app;
