import crypto, { KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { C2paClaimExport, exportManifestToC2paClaim } from "./c2pa.js";
import {
  canonicalJson,
  createPromptCommitment,
  generateKeypair,
  keyIdFromPublic,
  loadPrivateKey,
  loadPublicKey,
  serializePrivateKey,
  serializePublicKey,
  sha256Buffer,
  signManifest,
  verifyPromptCommitment,
  verifySignature,
} from "./crypto.js";
import {
  embedManifestIntoPng,
  extractEmbeddedManifestFromPng,
  isPngBuffer,
} from "./metadata.js";
import {
  AICreationInfo,
  AiTrainingPolicy,
  AssetType,
  CoSignature,
  ConsentInfo,
  ContinuityChainManifest,
  ContinuityChainManifestSchema,
  LicenseType,
  ProvenanceEvent,
  RightsStatus,
  VerificationResult,
  computeOverallStatus,
  generateAssetId,
  generateEventId,
  stripNullishDeep,
  toSignableObject,
  utcNowIso,
} from "./models.js";
import {
  computePngDHash,
  hammingDistanceHex,
  similarityPercentFromDistance,
} from "./perceptual.js";
import {
  RightsCompatibilityReport,
  analyzeLineageRightsCompatibility,
} from "./rights.js";
import { LocalEd25519Signer, ManifestSigner } from "./signer.js";
import {
  AssetMerkleProofResponse,
  TransparencyAuditResult,
  TransparencyLog,
  TransparencyLogEntry,
} from "./transparency.js";
import { Rfc3161TimestampRecord } from "./tsa.js";

export interface IndexEntry {
  file_name: string;
  hash: string;
  registered_at: string;
  manifest: string;
  stored_as: string | null;
}

export interface RegisterAssetInput {
  fileName: string;
  fileBuffer?: Buffer;
  assetHash?: string;
  fileSizeBytes?: number | null;
  mimeType?: string | null;
  creatorId: string;
  creatorName?: string | null;
  contributors?: Array<{
    contributor_id: string;
    role: string;
    display_name?: string | null;
    share_percent?: number | null;
  }>;
  model?: string | null;
  modelVersion?: string | null;
  lora?: string[];
  prompt?: string | null;
  redactPrompt?: boolean;
  generationSettings?: Record<string, unknown>;
  licenseType?: LicenseType;
  usagePermissions?: string[];
  aiTrainingPolicy?: AiTrainingPolicy;
  consent?: ConsentInfo;
  territory?: string[];
  expiresAt?: string | null;
  parentAssets?: string[];
  copyAsset?: boolean;
  extra?: Record<string, unknown>;
}

export interface RegisterAssetResult {
  manifest: ContinuityChainManifest;
  transparency_receipt: TransparencyLogEntry;
  disclosure_secret?: {
    algorithm: "HMAC-SHA256";
    salt: string;
    commitment: string;
  };
}

export interface LineageGraphNode {
  asset_id: string;
  file_name: string;
  model: string | null;
  creator_id: string;
  rights_status: string;
  license: string;
  overall_status: VerificationResult["overall_status"];
  depth: number;
  is_focus: boolean;
}

export interface LineageGraphEdge {
  from: string;
  to: string;
}

export interface LineageGraphResult {
  focus_asset_id: string;
  chain_verified: boolean;
  missing_ancestors: string[];
  nodes: LineageGraphNode[];
  edges: LineageGraphEdge[];
}

export interface AssetTrustBreakdown {
  asset_id: string;
  readiness_score: number;
  max_score: number;
  layers: {
    cryptographic_integrity: {
      hash_verified: boolean;
      signature_valid: boolean;
      signing_key_active: boolean;
      transparency_logged: boolean;
      transparency_entries: number;
    };
    production_provenance: {
      model_declared: boolean;
      workflow_params_present: boolean;
      lineage_complete: boolean;
      missing_ancestors: string[];
    };
    rights_governance: {
      license_specified: boolean;
      ai_training_policy_specified: boolean;
      rights_status: string;
      not_disputed: boolean;
      not_expired: boolean;
      contributor_splits_declared: boolean;
    };
  };
  trust_disclaimer: string;
}

export interface BatchAuditAssetItem {
  asset_id: string;
  file_name: string;
  overall_status: VerificationResult["overall_status"];
  hash_match: boolean;
  signature_valid: boolean;
  rights_status: string;
  license: string;
  ai_training_policy: string;
  model: string | null;
  prompt_redacted: boolean;
  readiness_score: number;
  errors: string[];
  warnings: string[];
}

export interface BatchAuditResult {
  audited_at: string;
  total_assets: number;
  summary: {
    verified: number;
    verified_with_warnings: number;
    failed: number;
    invalid: number;
    ai_training_prohibited: number;
    redacted_prompts: number;
    disputed_rights: number;
  };
  transparency_audit: TransparencyAuditResult;
  results: BatchAuditAssetItem[];
}

export interface KeyRecord {
  key_id: string;
  algorithm: "Ed25519";
  public_key_pem: string;
  status: "active" | "rotated" | "revoked";
  created_at: string;
  rotated_at?: string;
  revoked_at?: string;
  reason?: string;
}

export interface AppendEventInput {
  eventType: string;
  actor: string;
  description: string;
  relatedAssets?: string[];
  newRightsStatus?: RightsStatus;
  newLicense?: LicenseType;
}

const EXT_MIME: Record<string, string> = {
  ".txt": "text/plain",
  ".json": "application/json",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".bmp": "image/bmp",
  ".tiff": "image/tiff",
  ".mp4": "video/mp4",
  ".mov": "video/quicktime",
  ".avi": "video/x-msvideo",
  ".mkv": "video/x-matroska",
  ".webm": "video/webm",
  ".mp3": "audio/mpeg",
  ".wav": "audio/wav",
  ".flac": "audio/flac",
  ".ogg": "audio/ogg",
  ".aac": "audio/aac",
};

export class ContinuityChainEngine {
  public readonly registryDir: string;
  private readonly keysDir: string;
  private readonly assetsDir: string;
  private readonly manifestsDir: string;
  private readonly qrDir: string;
  private readonly keyringPath: string;

  private privateKey!: KeyObject;
  private publicKey!: KeyObject;
  private _keyId = "unknown";
  private keyring: Record<string, KeyRecord> = {};
  private readonly transparencyLog: TransparencyLog;
  private activeSigner: ManifestSigner;

  constructor(registryDir: string, options?: { signer?: ManifestSigner }) {
    this.registryDir = path.resolve(registryDir);
    this.keysDir = path.join(this.registryDir, "keys");
    this.assetsDir = path.join(this.registryDir, "assets");
    this.manifestsDir = path.join(this.registryDir, "manifests");
    this.qrDir = path.join(this.registryDir, "qr");
    this.keyringPath = path.join(this.keysDir, "keyring.json");

    fs.mkdirSync(this.registryDir, { recursive: true });
    fs.mkdirSync(this.keysDir, { recursive: true });
    fs.mkdirSync(this.assetsDir, { recursive: true });
    fs.mkdirSync(this.manifestsDir, { recursive: true });
    fs.mkdirSync(this.qrDir, { recursive: true });

    this.loadOrCreateKeys();
    if (options?.signer) {
      this.activeSigner = options.signer;
      this.publicKey = loadPublicKey(options.signer.getPublicKeyPem());
      this._keyId = options.signer.getKeyId();
      if (!this.keyring[this._keyId]) {
        this.keyring[this._keyId] = {
          key_id: this._keyId,
          algorithm: "Ed25519",
          public_key_pem: options.signer.getPublicKeyPem(),
          status: "active",
          created_at: utcNowIso(),
        };
        this.saveKeyring();
      }
    } else {
      this.activeSigner = new LocalEd25519Signer(this.privateKey, this.publicKey);
    }
    this.transparencyLog = new TransparencyLog(this.registryDir);
    this.ensureInitialTransparencyLog();
  }

  private ensureInitialTransparencyLog(): void {
    if (this.transparencyLog.getAllEntries().length > 0) return;
    const assets = this.listAssets();
    for (const item of assets) {
      try {
        const { rawText } = this.loadManifestWithRaw(item.asset_id);
        this.transparencyLog.append(
          item.asset_id,
          "registration",
          sha256Buffer(Buffer.from(rawText, "utf-8"))
        );
      } catch {
        // ignore unreadable entries during initial backfill
      }
    }
  }

  private saveKeyring(): void {
    fs.writeFileSync(this.keyringPath, JSON.stringify(this.keyring, null, 2), "utf-8");
  }

  private loadOrCreateKeys(): void {
    const privPath = path.join(this.keysDir, "signing_key.pem");
    const pubPath = path.join(this.keysDir, "public_key.pem");

    if (fs.existsSync(this.keyringPath)) {
      this.keyring = JSON.parse(fs.readFileSync(this.keyringPath, "utf-8")) as Record<string, KeyRecord>;
    }

    if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
      this.privateKey = loadPrivateKey(fs.readFileSync(privPath));
      this.publicKey = loadPublicKey(fs.readFileSync(pubPath));
    } else {
      const pair = generateKeypair();
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
      fs.writeFileSync(privPath, serializePrivateKey(this.privateKey), { encoding: "utf-8" });
      fs.writeFileSync(pubPath, serializePublicKey(this.publicKey), { encoding: "utf-8" });
      try {
        fs.chmodSync(privPath, 0o600);
      } catch {
        // ignore chmod errors on unsupported fs
      }
    }

    this._keyId = keyIdFromPublic(this.publicKey);
    if (!this.keyring[this._keyId]) {
      this.keyring[this._keyId] = {
        key_id: this._keyId,
        algorithm: "Ed25519",
        public_key_pem: serializePublicKey(this.publicKey),
        status: "active",
        created_at: utcNowIso(),
      };
      this.saveKeyring();
    }
  }

  public get publicKeyPem(): string {
    return this.activeSigner ? this.activeSigner.getPublicKeyPem() : serializePublicKey(this.publicKey);
  }

  public get keyId(): string {
    return this.activeSigner ? this.activeSigner.getKeyId() : this._keyId;
  }

  public get signerProvider(): ManifestSigner["provider"] {
    return this.activeSigner.provider;
  }

  public listKeys(): KeyRecord[] {
    return Object.values(this.keyring);
  }

  public rotateKey(reason = "Scheduled key rotation"): { previous_key_id: string; new_key_id: string; keys: KeyRecord[] } {
    const now = utcNowIso();
    const prevId = this._keyId;
    if (this.keyring[prevId] && this.keyring[prevId].status === "active") {
      this.keyring[prevId].status = "rotated";
      this.keyring[prevId].rotated_at = now;
      this.keyring[prevId].reason = reason;
    }

    const pair = generateKeypair();
    this.privateKey = pair.privateKey;
    this.publicKey = pair.publicKey;
    this._keyId = keyIdFromPublic(this.publicKey);

    const privPath = path.join(this.keysDir, "signing_key.pem");
    const pubPath = path.join(this.keysDir, "public_key.pem");
    fs.writeFileSync(privPath, serializePrivateKey(this.privateKey), { encoding: "utf-8" });
    fs.writeFileSync(pubPath, serializePublicKey(this.publicKey), { encoding: "utf-8" });
    try {
      fs.chmodSync(privPath, 0o600);
    } catch {
      // ignore chmod errors
    }

    this.keyring[this._keyId] = {
      key_id: this._keyId,
      algorithm: "Ed25519",
      public_key_pem: serializePublicKey(this.publicKey),
      status: "active",
      created_at: now,
    };
    this.saveKeyring();
    if (this.activeSigner instanceof LocalEd25519Signer) {
      this.activeSigner.updateKeypair(this.privateKey, this.publicKey);
    }

    return { previous_key_id: prevId, new_key_id: this._keyId, keys: this.listKeys() };
  }

  public revokeKey(keyIdToRevoke: string, reason = "Key revoked by registry administrator"): KeyRecord {
    const rec = this.keyring[keyIdToRevoke];
    if (!rec) {
      throw new Error(`Key not found in keyring: ${keyIdToRevoke}`);
    }
    const wasActive = rec.key_id === this._keyId;
    rec.status = "revoked";
    rec.revoked_at = utcNowIso();
    rec.reason = reason;
    this.saveKeyring();

    if (wasActive) {
      // Automatically provision a fresh active key so new registrations never use a revoked key
      const pair = generateKeypair();
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
      this._keyId = keyIdFromPublic(this.publicKey);
      fs.writeFileSync(path.join(this.keysDir, "signing_key.pem"), serializePrivateKey(this.privateKey), "utf-8");
      fs.writeFileSync(path.join(this.keysDir, "public_key.pem"), serializePublicKey(this.publicKey), "utf-8");
      this.keyring[this._keyId] = {
        key_id: this._keyId,
        algorithm: "Ed25519",
        public_key_pem: serializePublicKey(this.publicKey),
        status: "active",
        created_at: utcNowIso(),
      };
      this.saveKeyring();
      if (this.activeSigner instanceof LocalEd25519Signer) {
        this.activeSigner.updateKeypair(this.privateKey, this.publicKey);
      }
    }

    return rec;
  }

  public detectAssetType(fileName: string, mimeType?: string | null): AssetType {
    const mime = mimeType || this.guessMimeType(fileName);
    if (mime) {
      if (mime.startsWith("image/")) return AssetType.IMAGE;
      if (mime.startsWith("video/")) return AssetType.VIDEO;
      if (mime.startsWith("audio/")) return AssetType.AUDIO;
    }
    const suffix = path.extname(fileName).toLowerCase();
    if ([".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff"].includes(suffix)) {
      return AssetType.IMAGE;
    }
    if ([".mp4", ".mov", ".avi", ".mkv", ".webm"].includes(suffix)) {
      return AssetType.VIDEO;
    }
    if ([".mp3", ".wav", ".flac", ".ogg", ".aac"].includes(suffix)) {
      return AssetType.AUDIO;
    }
    if ([".blend", ".aep", ".prproj", ".psd", ".ai"].includes(suffix)) {
      return AssetType.PROJECT;
    }
    return AssetType.OTHER;
  }

  public guessMimeType(fileName: string): string | null {
    const ext = path.extname(fileName).toLowerCase();
    return EXT_MIME[ext] ?? null;
  }

  public registerAsset(input: RegisterAssetInput): ContinuityChainManifest {
    return this.registerAssetDetailed(input).manifest;
  }

  public registerAssetDetailed(input: RegisterAssetInput): RegisterAssetResult {
    const safeFileName = path.basename(input.fileName) || "asset.bin";

    let assetHash: string;
    let fileSize: number | undefined;
    if (input.fileBuffer) {
      assetHash = sha256Buffer(input.fileBuffer);
      fileSize = input.fileBuffer.length;
    } else if (input.assetHash && /^[0-9a-fA-F]{64}$/.test(input.assetHash.trim())) {
      assetHash = input.assetHash.trim().toLowerCase();
      fileSize = typeof input.fileSizeBytes === "number" ? input.fileSizeBytes : undefined;
    } else {
      throw new Error("Either fileBuffer or a valid 64-character SHA-256 assetHash is required");
    }

    const mime = input.mimeType || this.guessMimeType(safeFileName);
    const assetType = this.detectAssetType(safeFileName, mime);
    const assetId = generateAssetId();
    const now = utcNowIso();
    const copyAsset = Boolean(input.fileBuffer) && input.copyAsset !== false;

    const storedName = `${assetId}_${safeFileName}`;
    if (copyAsset && input.fileBuffer) {
      fs.writeFileSync(path.join(this.assetsDir, storedName), input.fileBuffer);
    }

    const extraData: Record<string, unknown> = { ...(input.extra ?? {}) };
    if (!input.fileBuffer) {
      extraData.hash_only_registration = true;
    } else if (isPngBuffer(input.fileBuffer)) {
      const dhash = computePngDHash(input.fileBuffer);
      if (dhash) {
        extraData.perceptual_dhash = dhash;
      }
    }
    let storedPrompt: string | undefined = input.prompt ?? undefined;
    let disclosureSecret: RegisterAssetResult["disclosure_secret"];
    if (input.redactPrompt && input.prompt) {
      const commitment = createPromptCommitment(input.prompt);
      extraData.prompt_redacted = true;
      extraData.prompt_commitment = {
        algorithm: commitment.algorithm,
        commitment: commitment.commitment,
        salt_hint: "studio-disclosure-v1",
      };
      storedPrompt = "[REDACTED — Salted HMAC-SHA256 commitment recorded in extra.prompt_commitment]";
      disclosureSecret = commitment;
    }

    let creation: AICreationInfo | undefined;
    if (input.model || input.prompt) {
      creation = {
        model: input.model || "unknown",
        model_version: input.modelVersion ?? undefined,
        lora: input.lora ?? [],
        prompt: storedPrompt,
        generation_settings: input.generationSettings ?? {},
        created_at: now,
      };
    }

    const events: ProvenanceEvent[] = [
      {
        event_id: generateEventId(),
        event_type: "registration",
        timestamp: now,
        actor: input.creatorId,
        description: `Asset registered on ContinuityChain${copyAsset ? "" : " (hash-only mode)"}. Hash=${assetHash.slice(0, 16)}...`,
        related_assets: [],
      },
    ];

    const parentAssets = input.parentAssets ?? [];
    if (parentAssets.length > 0) {
      events.push({
        event_id: generateEventId(),
        event_type: "derivation",
        timestamp: now,
        actor: input.creatorId,
        description: "Declared parent assets",
        related_assets: parentAssets,
      });
    }

    const contributors = (input.contributors ?? []).map((c) => ({
      contributor_id: c.contributor_id,
      role: c.role,
      display_name: c.display_name ?? undefined,
      share_percent: typeof c.share_percent === "number" ? c.share_percent : undefined,
    }));

    const totalShare = contributors.reduce(
      (sum, c) => sum + (typeof c.share_percent === "number" ? c.share_percent : 0),
      0
    );
    if (totalShare > 100.0001) {
      throw new Error(`Contributor share percentages cannot exceed 100% (got ${totalShare}%)`);
    }

    const normalizedTerritory =
      Array.isArray(input.territory) && input.territory.length > 0
        ? input.territory.map((t) => t.trim().toUpperCase()).filter(Boolean)
        : undefined;

    if (input.expiresAt && !Number.isFinite(Date.parse(input.expiresAt))) {
      throw new Error(`Invalid expiresAt ISO timestamp: ${input.expiresAt}`);
    }

    const manifest: ContinuityChainManifest = {
      standard: "ContinuityChain",
      version: "1.0",
      asset: {
        asset_id: assetId,
        asset_type: assetType,
        file_name: safeFileName,
        hash_algorithm: "SHA-256",
        asset_hash: assetHash,
        mime_type: mime ?? undefined,
        file_size_bytes: fileSize,
        registered_at: now,
      },
      creation,
      rights: {
        creator: {
          creator_id: input.creatorId,
          display_name: input.creatorName ?? undefined,
        },
        contributors,
        license: input.licenseType ?? LicenseType.ALL_RIGHTS_RESERVED,
        ownership_claim: "Declared by creator",
        usage_permissions: input.usagePermissions ?? [],
        ai_training_policy: input.aiTrainingPolicy,
        consent: input.consent,
        territory: normalizedTerritory,
        expires_at: input.expiresAt ? new Date(input.expiresAt).toISOString().replace(/\.\d{3}Z$/, "Z") : undefined,
        status: RightsStatus.DECLARED,
      },
      provenance: {
        parent_assets: parentAssets,
        events,
      },
      extra: extraData,
    };

    const signable = toSignableObject(manifest);
    const sigMaybePromise = this.activeSigner.signCanonicalBytes(
      Buffer.from(canonicalJson(signable), "utf-8")
    );
    if (typeof sigMaybePromise !== "string") {
      throw new Error(
        "Configured ManifestSigner is asynchronous; use registerAssetDetailedAsync() instead"
      );
    }

    return this.finalizeRegistration(manifest, sigMaybePromise, now, safeFileName, assetHash, copyAsset, storedName, disclosureSecret);
  }

  public async registerAssetDetailedAsync(input: RegisterAssetInput): Promise<RegisterAssetResult> {
    if (this.activeSigner.provider === "local-pem") {
      return this.registerAssetDetailed(input);
    }
    const safeFileName = path.basename(input.fileName) || "asset.bin";

    let assetHash: string;
    let fileSize: number | undefined;
    if (input.fileBuffer) {
      assetHash = sha256Buffer(input.fileBuffer);
      fileSize = input.fileBuffer.length;
    } else if (input.assetHash && /^[0-9a-fA-F]{64}$/.test(input.assetHash.trim())) {
      assetHash = input.assetHash.trim().toLowerCase();
      fileSize = typeof input.fileSizeBytes === "number" ? input.fileSizeBytes : undefined;
    } else {
      throw new Error("Either fileBuffer or a valid 64-character SHA-256 assetHash is required");
    }

    const mime = input.mimeType || this.guessMimeType(safeFileName);
    const assetType = this.detectAssetType(safeFileName, mime);
    const assetId = generateAssetId();
    const now = utcNowIso();
    const copyAsset = Boolean(input.fileBuffer) && input.copyAsset !== false;
    const storedName = `${assetId}_${safeFileName}`;
    if (copyAsset && input.fileBuffer) {
      fs.writeFileSync(path.join(this.assetsDir, storedName), input.fileBuffer);
    }

    const extraData: Record<string, unknown> = { ...(input.extra ?? {}) };
    if (!input.fileBuffer) {
      extraData.hash_only_registration = true;
    } else if (isPngBuffer(input.fileBuffer)) {
      const dhash = computePngDHash(input.fileBuffer);
      if (dhash) extraData.perceptual_dhash = dhash;
    }

    let storedPrompt: string | undefined = input.prompt ?? undefined;
    let disclosureSecret: RegisterAssetResult["disclosure_secret"];
    if (input.redactPrompt && input.prompt) {
      const commitment = createPromptCommitment(input.prompt);
      extraData.prompt_redacted = true;
      extraData.prompt_commitment = {
        algorithm: commitment.algorithm,
        commitment: commitment.commitment,
        salt_hint: "studio-disclosure-v1",
      };
      storedPrompt = "[REDACTED — Salted HMAC-SHA256 commitment recorded in extra.prompt_commitment]";
      disclosureSecret = commitment;
    }

    let creation: AICreationInfo | undefined;
    if (input.model || input.prompt) {
      creation = {
        model: input.model || "unknown",
        model_version: input.modelVersion ?? undefined,
        lora: input.lora ?? [],
        prompt: storedPrompt,
        generation_settings: input.generationSettings ?? {},
        created_at: now,
      };
    }

    const events: ProvenanceEvent[] = [
      {
        event_id: generateEventId(),
        event_type: "registration",
        timestamp: now,
        actor: input.creatorId,
        description: `Asset registered on ContinuityChain${copyAsset ? "" : " (hash-only mode)"}. Hash=${assetHash.slice(0, 16)}...`,
        related_assets: [],
      },
    ];
    const parentAssets = input.parentAssets ?? [];
    if (parentAssets.length > 0) {
      events.push({
        event_id: generateEventId(),
        event_type: "derivation",
        timestamp: now,
        actor: input.creatorId,
        description: "Declared parent assets",
        related_assets: parentAssets,
      });
    }

    const contributors = (input.contributors ?? []).map((c) => ({
      contributor_id: c.contributor_id,
      role: c.role,
      display_name: c.display_name ?? undefined,
      share_percent: typeof c.share_percent === "number" ? c.share_percent : undefined,
    }));
    const totalShare = contributors.reduce(
      (sum, c) => sum + (typeof c.share_percent === "number" ? c.share_percent : 0),
      0
    );
    if (totalShare > 100.0001) {
      throw new Error(`Contributor share percentages cannot exceed 100% (got ${totalShare}%)`);
    }

    const normalizedTerritory =
      Array.isArray(input.territory) && input.territory.length > 0
        ? input.territory.map((t) => t.trim().toUpperCase()).filter(Boolean)
        : undefined;
    if (input.expiresAt && !Number.isFinite(Date.parse(input.expiresAt))) {
      throw new Error(`Invalid expiresAt ISO timestamp: ${input.expiresAt}`);
    }

    const manifest: ContinuityChainManifest = {
      standard: "ContinuityChain",
      version: "1.0",
      asset: {
        asset_id: assetId,
        asset_type: assetType,
        file_name: safeFileName,
        hash_algorithm: "SHA-256",
        asset_hash: assetHash,
        mime_type: mime ?? undefined,
        file_size_bytes: fileSize,
        registered_at: now,
      },
      creation,
      rights: {
        creator: {
          creator_id: input.creatorId,
          display_name: input.creatorName ?? undefined,
        },
        contributors,
        license: input.licenseType ?? LicenseType.ALL_RIGHTS_RESERVED,
        ownership_claim: "Declared by creator",
        usage_permissions: input.usagePermissions ?? [],
        ai_training_policy: input.aiTrainingPolicy,
        consent: input.consent,
        territory: normalizedTerritory,
        expires_at: input.expiresAt ? new Date(input.expiresAt).toISOString().replace(/\.\d{3}Z$/, "Z") : undefined,
        status: RightsStatus.DECLARED,
      },
      provenance: {
        parent_assets: parentAssets,
        events,
      },
      extra: extraData,
    };

    const signable = toSignableObject(manifest);
    const sigValue = await this.activeSigner.signCanonicalBytes(
      Buffer.from(canonicalJson(signable), "utf-8")
    );
    return this.finalizeRegistration(manifest, sigValue, now, safeFileName, assetHash, copyAsset, storedName, disclosureSecret);
  }

  private finalizeRegistration(
    manifest: ContinuityChainManifest,
    sigValue: string,
    now: string,
    safeFileName: string,
    assetHash: string,
    copyAsset: boolean,
    storedName: string,
    disclosureSecret?: RegisterAssetResult["disclosure_secret"]
  ): RegisterAssetResult {
    manifest.signature = {
      algorithm: "Ed25519",
      public_key_id: this.keyId,
      value: sigValue,
      signed_at: now,
    };

    const manifestToSave = stripNullishDeep(manifest);
    const manifestJson = JSON.stringify(manifestToSave, null, 2);
    const assetId = manifest.asset.asset_id;
    const manifestPath = path.join(this.manifestsDir, `${assetId}.json`);
    fs.writeFileSync(manifestPath, manifestJson, "utf-8");

    const indexPath = path.join(this.registryDir, "index.json");
    let index: Record<string, IndexEntry> = {};
    if (fs.existsSync(indexPath)) {
      index = JSON.parse(fs.readFileSync(indexPath, "utf-8")) as Record<string, IndexEntry>;
    }
    index[assetId] = {
      file_name: safeFileName,
      hash: assetHash,
      registered_at: now,
      manifest: `${assetId}.json`,
      stored_as: copyAsset ? storedName : null,
    };
    fs.writeFileSync(indexPath, JSON.stringify(index, null, 2), "utf-8");

    const receipt = this.transparencyLog.append(
      assetId,
      "registration",
      sha256Buffer(Buffer.from(manifestJson, "utf-8"))
    );

    return {
      manifest: manifestToSave,
      transparency_receipt: receipt,
      disclosure_secret: disclosureSecret,
    };
  }

  public appendProvenanceEvent(assetId: string, input: AppendEventInput): ContinuityChainManifest {
    const manifest = this.loadManifest(assetId);
    const now = utcNowIso();

    if (input.newRightsStatus) {
      manifest.rights.status = input.newRightsStatus;
    }
    if (input.newLicense) {
      manifest.rights.license = input.newLicense;
    }

    manifest.provenance.events.push({
      event_id: generateEventId(),
      event_type: input.eventType,
      timestamp: now,
      actor: input.actor,
      description: input.description,
      related_assets: input.relatedAssets ?? [],
    });

    // Co-signatures attest to the exact state at signing time; mutating rights or events requires re-attestation
    if (manifest.cosignatures?.length) {
      delete manifest.cosignatures;
    }

    const signable = toSignableObject(manifest);
    const sigMaybePromise = this.activeSigner.signCanonicalBytes(
      Buffer.from(canonicalJson(signable), "utf-8")
    );
    if (typeof sigMaybePromise !== "string") {
      throw new Error(
        "Configured ManifestSigner is asynchronous; use appendProvenanceEventAsync() instead"
      );
    }
    manifest.signature = {
      algorithm: "Ed25519",
      public_key_id: this.keyId,
      value: sigMaybePromise,
      signed_at: now,
    };

    const manifestToSave = stripNullishDeep(manifest);
    const manifestJson = JSON.stringify(manifestToSave, null, 2);
    const manifestPath = path.join(this.manifestsDir, `${path.basename(assetId)}.json`);
    fs.writeFileSync(manifestPath, manifestJson, "utf-8");

    this.transparencyLog.append(
      manifest.asset.asset_id,
      input.eventType,
      sha256Buffer(Buffer.from(manifestJson, "utf-8"))
    );

    return manifestToSave;
  }

  public async appendProvenanceEventAsync(assetId: string, input: AppendEventInput): Promise<ContinuityChainManifest> {
    if (this.activeSigner.provider === "local-pem") {
      return this.appendProvenanceEvent(assetId, input);
    }
    const manifest = this.loadManifest(assetId);
    const now = utcNowIso();

    if (input.newRightsStatus) {
      manifest.rights.status = input.newRightsStatus;
    }
    if (input.newLicense) {
      manifest.rights.license = input.newLicense;
    }

    manifest.provenance.events.push({
      event_id: generateEventId(),
      event_type: input.eventType,
      timestamp: now,
      actor: input.actor,
      description: input.description,
      related_assets: input.relatedAssets ?? [],
    });

    if (manifest.cosignatures?.length) {
      delete manifest.cosignatures;
    }

    const signable = toSignableObject(manifest);
    const sigValue = await this.activeSigner.signCanonicalBytes(
      Buffer.from(canonicalJson(signable), "utf-8")
    );
    manifest.signature = {
      algorithm: "Ed25519",
      public_key_id: this.keyId,
      value: sigValue,
      signed_at: now,
    };

    const manifestToSave = stripNullishDeep(manifest);
    const manifestJson = JSON.stringify(manifestToSave, null, 2);
    const manifestPath = path.join(this.manifestsDir, `${path.basename(assetId)}.json`);
    fs.writeFileSync(manifestPath, manifestJson, "utf-8");

    this.transparencyLog.append(
      manifest.asset.asset_id,
      input.eventType,
      sha256Buffer(Buffer.from(manifestJson, "utf-8"))
    );

    return manifestToSave;
  }

  public loadManifestWithRaw(assetId: string): {
    manifest: ContinuityChainManifest;
    rawText: string;
  } {
    const safeId = path.basename(assetId);
    const manifestPath = path.resolve(this.manifestsDir, `${safeId}.json`);
    if (!manifestPath.startsWith(this.manifestsDir + path.sep)) {
      throw new Error(`Invalid asset identifier: ${assetId}`);
    }
    if (!fs.existsSync(manifestPath)) {
      throw new Error(`Manifest not found for asset: ${assetId}`);
    }
    const rawText = fs.readFileSync(manifestPath, "utf-8");
    const parsed = JSON.parse(rawText);
    const manifest = ContinuityChainManifestSchema.parse(parsed);
    return { manifest, rawText };
  }

  public loadManifest(assetId: string): ContinuityChainManifest {
    return this.loadManifestWithRaw(assetId).manifest;
  }

  public verifyStandaloneManifest(
    rawManifestText: string,
    options?: { fileBuffer?: Buffer; assetHash?: string; publicKeyPem?: string }
  ): VerificationResult {
    return this.verifyAsset("STANDALONE", {
      manifestOverrideRaw: rawManifestText,
      fileBuffer: options?.fileBuffer,
      assetHash: options?.assetHash,
      publicKeyPem: options?.publicKeyPem,
    });
  }

  public verifyAsset(
    assetId: string,
    options?: {
      fileBuffer?: Buffer;
      assetHash?: string;
      publicKeyPem?: string;
      manifestOverrideRaw?: string;
    }
  ): VerificationResult {
    const errors: string[] = [];
    const warnings: string[] = [];
    const details: Record<string, unknown> = {};

    const embeddedPngInfo =
      options?.fileBuffer && isPngBuffer(options.fileBuffer)
        ? extractEmbeddedManifestFromPng(options.fileBuffer)
        : null;

    let manifest: ContinuityChainManifest;
    let rawText: string | undefined;
    try {
      if (options?.manifestOverrideRaw) {
        rawText = options.manifestOverrideRaw;
        manifest = ContinuityChainManifestSchema.parse(JSON.parse(rawText));
      } else if (assetId === "STANDALONE" && embeddedPngInfo) {
        rawText = embeddedPngInfo.manifestRaw;
        manifest = ContinuityChainManifestSchema.parse(JSON.parse(rawText));
      } else {
        const loaded = this.loadManifestWithRaw(assetId);
        manifest = loaded.manifest;
        rawText = loaded.rawText;
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const base = {
        asset_id: assetId,
        hash_match: false,
        signature_valid: false,
        manifest_valid: false,
        rights_status: "unknown",
        verified_at: utcNowIso(),
        details: {},
        warnings: [],
        errors: [`Cannot load manifest: ${message}`],
      };
      return { ...base, overall_status: computeOverallStatus(base) };
    }

    const manifestValid = true;
    const resolvedAssetId = manifest.asset.asset_id;

    // Resolve file or client pre-computed SHA-256 hash
    let hashMatch = false;
    let targetBuffer: Buffer | null = null;
    const clientAssetHash =
      options?.assetHash && /^[0-9a-fA-F]{64}$/.test(options.assetHash.trim())
        ? options.assetHash.trim().toLowerCase()
        : null;

    if (options?.fileBuffer) {
      targetBuffer = embeddedPngInfo ? embeddedPngInfo.strippedBuffer : options.fileBuffer;
      if (embeddedPngInfo) {
        details.hash_source = "png-embedded-manifest";
      }
    } else if (!clientAssetHash && !options?.manifestOverrideRaw) {
      const indexPath = path.join(this.registryDir, "index.json");
      if (fs.existsSync(indexPath)) {
        const index = JSON.parse(fs.readFileSync(indexPath, "utf-8")) as Record<string, IndexEntry>;
        const entry = index[resolvedAssetId];
        if (entry?.stored_as) {
          const candidate = path.resolve(this.assetsDir, path.basename(entry.stored_as));
          if (candidate.startsWith(this.assetsDir + path.sep) && fs.existsSync(candidate)) {
            targetBuffer = fs.readFileSync(candidate);
          }
        }
      }
    }

    if (targetBuffer) {
      const currentHash = sha256Buffer(targetBuffer);
      hashMatch = currentHash === manifest.asset.asset_hash;
      details.computed_hash = currentHash;
      details.manifest_hash = manifest.asset.asset_hash;
      if (!hashMatch) {
        errors.push("Asset hash mismatch — file may have been modified.");
      }
    } else if (clientAssetHash) {
      hashMatch = clientAssetHash === manifest.asset.asset_hash;
      details.computed_hash = clientAssetHash;
      details.manifest_hash = manifest.asset.asset_hash;
      details.hash_source = "client-webcrypto";
      if (!hashMatch) {
        errors.push("Client-computed SHA-256 hash mismatch — file differs from manifest.");
      }
    } else {
      warnings.push("No file provided or stored; hash verification skipped.");
      hashMatch = true;
      details.hash_check = "skipped";
    }

    // Signature verification (supports keyring history + rotation/revocation checks)
    let signatureValid = false;
    if (!manifest.signature) {
      errors.push("Manifest has no signature.");
    } else {
      let pubKey: KeyObject | null = this.publicKey;
      const sigKeyId = manifest.signature.public_key_id;
      const keyringEntry = this.keyring[sigKeyId];

      if (options?.publicKeyPem) {
        try {
          pubKey = loadPublicKey(options.publicKeyPem);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          errors.push(`Invalid public key provided: ${msg}`);
          pubKey = null;
        }
      } else if (keyringEntry) {
        pubKey = loadPublicKey(keyringEntry.public_key_pem);
        details.key_status = keyringEntry.status;
        if (keyringEntry.status === "revoked") {
          errors.push(
            `Signing key ${sigKeyId} has been REVOKED (${keyringEntry.reason || "revoked"}).`
          );
        } else if (keyringEntry.status === "rotated") {
          warnings.push(
            `Signed with rotated historical key ${sigKeyId} (still valid for historical records).`
          );
        }
      }

      if (pubKey) {
        const signable = toSignableObject(manifest);
        signatureValid = verifySignature(signable, manifest.signature.value, pubKey, rawText);
        const expectedKeyId = keyIdFromPublic(pubKey);
        details.public_key_id = sigKeyId;
        details.expected_key_id = expectedKeyId;
        if (!signatureValid) {
          errors.push("Digital signature verification failed.");
        }
        if (sigKeyId !== expectedKeyId) {
          warnings.push("Manifest public_key_id does not match the key used for verification.");
        }
      }
    }

    // Verify all attached multi-party co-signatures against the exact canonical payload
    if (manifest.cosignatures && manifest.cosignatures.length > 0) {
      const signable = toSignableObject(manifest);
      const cosigResults: Array<{ cosigner_id: string; role: string; key_id: string; valid: boolean }> = [];
      let validCount = 0;

      for (const cosig of manifest.cosignatures) {
        let valid = false;
        try {
          const cPub = loadPublicKey(cosig.public_key_pem);
          const derivedKeyId = keyIdFromPublic(cPub);
          if (derivedKeyId !== cosig.public_key_id) {
            errors.push(`Co-signature from ${cosig.cosigner_id} has mismatched public_key_id.`);
          } else {
            valid = verifySignature(signable, cosig.value, cPub);
            if (!valid) {
              errors.push(`Co-signature from ${cosig.cosigner_id} (${cosig.role}) failed cryptographic verification.`);
            }
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          errors.push(`Invalid co-signer public key for ${cosig.cosigner_id}: ${msg}`);
        }
        if (valid) validCount++;
        cosigResults.push({
          cosigner_id: cosig.cosigner_id,
          role: cosig.role,
          key_id: cosig.public_key_id,
          valid,
        });
      }

      details.cosignatures = {
        total: manifest.cosignatures.length,
        valid: validCount,
        signers: cosigResults,
      };
    }

    const rightsStatus = manifest.rights?.status ?? "unknown";
    details.license = manifest.rights?.license ?? null;
    details.creator = manifest.rights?.creator?.creator_id ?? null;
    if (manifest.rights?.territory?.length) {
      details.territory = manifest.rights.territory;
    }
    if (manifest.rights?.consent) {
      details.consent = manifest.rights.consent;
    }
    if (manifest.rights?.expires_at) {
      details.expires_at = manifest.rights.expires_at;
      const expMs = Date.parse(manifest.rights.expires_at);
      if (Number.isFinite(expMs) && expMs < Date.now()) {
        details.rights_expired = true;
        warnings.push(
          `Rights/license grant expired on ${manifest.rights.expires_at} — renewal or re-clearance required.`
        );
      }
    }
    if (manifest.extra?.tsa_timestamp) {
      details.tsa_timestamp = manifest.extra.tsa_timestamp;
    }
    if (manifest.creation) {
      details.model = manifest.creation.model;
      details.model_version = manifest.creation.model_version ?? null;
    }

    if (rightsStatus === "declared") {
      warnings.push(
        "Ownership/license is DECLARED only — not independently verified. " +
          "Hash proves integrity, not copyright ownership."
      );
    } else if (rightsStatus === "disputed") {
      warnings.push("Rights status is DISPUTED — review provenance and licensing claims carefully.");
    }

    const partial = {
      asset_id: resolvedAssetId,
      hash_match: hashMatch,
      signature_valid: signatureValid,
      manifest_valid: manifestValid,
      rights_status: rightsStatus,
      verified_at: utcNowIso(),
      details,
      warnings,
      errors,
    };

    return {
      ...partial,
      overall_status: computeOverallStatus(partial),
    };
  }

  public getLineage(assetId: string): {
    asset_id: string;
    ancestors: Array<{ asset_id: string; file_name: string | null }>;
    children: Array<{ asset_id: string; file_name: string }>;
  } {
    const manifest = this.loadManifest(assetId);
    const all = this.listAssets();

    const ancestors = (manifest.provenance.parent_assets || []).map((pid) => {
      const found = all.find((a) => a.asset_id === pid);
      return { asset_id: pid, file_name: found?.file_name ?? null };
    });

    const children: Array<{ asset_id: string; file_name: string }> = [];
    for (const entry of all) {
      if (entry.asset_id === assetId) continue;
      try {
        const m = this.loadManifest(entry.asset_id);
        if (m.provenance.parent_assets.includes(assetId)) {
          children.push({ asset_id: entry.asset_id, file_name: entry.file_name });
        }
      } catch {
        // ignore unreadable entries
      }
    }

    return { asset_id: assetId, ancestors, children };
  }

  public getLineageGraph(assetId: string): LineageGraphResult {
    const focusManifest = this.loadManifest(assetId);
    const allEntries = this.listAssets();
    const manifestMap = new Map<string, ContinuityChainManifest>();
    manifestMap.set(focusManifest.asset.asset_id, focusManifest);

    for (const entry of allEntries) {
      if (!manifestMap.has(entry.asset_id)) {
        try {
          manifestMap.set(entry.asset_id, this.loadManifest(entry.asset_id));
        } catch {
          // ignore unreadable entries
        }
      }
    }

    const depthMap = new Map<string, number>();
    const missingAncestors = new Set<string>();
    const edgesMap = new Map<string, LineageGraphEdge>();
    depthMap.set(assetId, 0);

    // Traverse ancestors upward
    const upQueue: Array<{ id: string; depth: number }> = [{ id: assetId, depth: 0 }];
    while (upQueue.length > 0) {
      const cur = upQueue.shift()!;
      const curManifest = manifestMap.get(cur.id);
      if (!curManifest) continue;
      for (const pid of curManifest.provenance.parent_assets || []) {
        edgesMap.set(`${pid}->${cur.id}`, { from: pid, to: cur.id });
        if (!manifestMap.has(pid)) {
          missingAncestors.add(pid);
          continue;
        }
        if (!depthMap.has(pid)) {
          depthMap.set(pid, cur.depth - 1);
          upQueue.push({ id: pid, depth: cur.depth - 1 });
        }
      }
    }

    // Traverse descendants downward
    const downQueue: Array<{ id: string; depth: number }> = [{ id: assetId, depth: 0 }];
    while (downQueue.length > 0) {
      const cur = downQueue.shift()!;
      for (const [candidateId, m] of manifestMap.entries()) {
        if ((m.provenance.parent_assets || []).includes(cur.id)) {
          edgesMap.set(`${cur.id}->${candidateId}`, { from: cur.id, to: candidateId });
          if (!depthMap.has(candidateId)) {
            depthMap.set(candidateId, cur.depth + 1);
            downQueue.push({ id: candidateId, depth: cur.depth + 1 });
          }
        }
      }
    }

    const nodes: LineageGraphNode[] = [];
    let chainVerified = missingAncestors.size === 0;

    for (const [id, depth] of depthMap.entries()) {
      const m = manifestMap.get(id);
      if (!m) continue;
      const v = this.verifyAsset(id);
      if (v.overall_status === "FAILED" || v.overall_status === "INVALID") {
        chainVerified = false;
      }
      nodes.push({
        asset_id: id,
        file_name: m.asset.file_name,
        model: m.creation?.model ?? null,
        creator_id: m.rights.creator.creator_id,
        rights_status: m.rights.status,
        license: m.rights.license,
        overall_status: v.overall_status,
        depth,
        is_focus: id === assetId,
      });
    }

    nodes.sort((a, b) => a.depth - b.depth || a.asset_id.localeCompare(b.asset_id));

    return {
      focus_asset_id: assetId,
      chain_verified: chainVerified,
      missing_ancestors: Array.from(missingAncestors),
      nodes,
      edges: Array.from(edgesMap.values()),
    };
  }

  public exportAssetC2paClaim(assetId: string, issuer?: string): C2paClaimExport {
    const manifest = this.loadManifest(assetId);
    return exportManifestToC2paClaim(manifest, issuer);
  }

  public exportAssetPngWithEmbeddedManifest(assetId: string): {
    fileName: string;
    buffer: Buffer;
  } {
    const { manifest, rawText } = this.loadManifestWithRaw(assetId);
    const indexPath = path.join(this.registryDir, "index.json");
    if (!fs.existsSync(indexPath)) {
      throw new Error("Registry index not found");
    }
    const index = JSON.parse(fs.readFileSync(indexPath, "utf-8")) as Record<string, IndexEntry>;
    const entry = index[manifest.asset.asset_id];
    if (!entry?.stored_as) {
      throw new Error("Asset raw file is not stored in registry (hash-only registration)");
    }
    const filePath = path.resolve(this.assetsDir, path.basename(entry.stored_as));
    if (!filePath.startsWith(this.assetsDir + path.sep) || !fs.existsSync(filePath)) {
      throw new Error("Stored asset file missing from registry");
    }
    const rawBuf = fs.readFileSync(filePath);
    if (!isPngBuffer(rawBuf)) {
      throw new Error("Stored asset is not a PNG image");
    }
    const embeddedBuffer = embedManifestIntoPng(rawBuf, rawText);
    const baseName = manifest.asset.file_name.replace(/\.png$/i, "");
    return {
      fileName: `${baseName}-provenance.png`,
      buffer: embeddedBuffer,
    };
  }

  public listAssets(): Array<{ asset_id: string } & IndexEntry> {
    const indexPath = path.join(this.registryDir, "index.json");
    if (!fs.existsSync(indexPath)) return [];
    const index = JSON.parse(fs.readFileSync(indexPath, "utf-8")) as Record<string, IndexEntry>;
    return Object.entries(index).map(([asset_id, entry]) => ({
      asset_id,
      ...entry,
    }));
  }

  public getPublicVerificationPayload(assetId: string): Record<string, unknown> {
    const manifest = this.loadManifest(assetId);
    const result = this.verifyAsset(assetId);
    return {
      standard: "ContinuityChain",
      version: "1.0",
      asset_id: assetId,
      file_name: manifest.asset.file_name,
      asset_type: manifest.asset.asset_type,
      hash_algorithm: "SHA-256",
      asset_hash: manifest.asset.asset_hash,
      hash_match: result.hash_match,
      signature_valid: result.signature_valid,
      overall_status: result.overall_status,
      rights_status: result.rights_status,
      license: manifest.rights.license,
      creator_id: manifest.rights.creator.creator_id,
      creator_name: manifest.rights.creator.display_name ?? null,
      model: manifest.creation ? manifest.creation.model : null,
      model_version: manifest.creation ? manifest.creation.model_version ?? null : null,
      lora: manifest.creation ? manifest.creation.lora : [],
      registered_at: manifest.asset.registered_at,
      warnings: result.warnings,
      verification_note:
        "Hash proves file integrity. Signature proves manifest authenticity. " +
        "Rights are declared by the registrant and are not independent legal proof of ownership.",
    };
  }

  public verifyPromptDisclosure(
    assetId: string,
    prompt: string,
    saltHex: string,
    manifestOverrideRaw?: string
  ): {
    asset_id: string;
    matched: boolean;
    algorithm: string;
    reason?: string;
  } {
    const manifest = manifestOverrideRaw
      ? ContinuityChainManifestSchema.parse(JSON.parse(manifestOverrideRaw))
      : this.loadManifest(assetId);
    const commitmentObj = manifest.extra?.prompt_commitment as
      | { algorithm?: string; commitment?: string }
      | undefined;

    if (commitmentObj?.commitment) {
      const matched = verifyPromptCommitment(prompt, saltHex.trim(), commitmentObj.commitment);
      return {
        asset_id: manifest.asset.asset_id,
        matched,
        algorithm: commitmentObj.algorithm || "HMAC-SHA256",
        reason: matched ? undefined : "Prompt or salt does not match commitment",
      };
    }

    const legacySha = manifest.extra?.prompt_sha256;
    if (typeof legacySha === "string") {
      const matched = sha256Buffer(prompt) === legacySha;
      return {
        asset_id: manifest.asset.asset_id,
        matched,
        algorithm: "SHA-256 (unsalted legacy)",
        reason: matched ? undefined : "Prompt does not match SHA-256 commitment",
      };
    }

    return {
      asset_id: manifest.asset.asset_id,
      matched: false,
      algorithm: "none",
      reason: "Manifest does not contain a redacted prompt commitment",
    };
  }

  public getTransparencyLog(): TransparencyLogEntry[] {
    return this.transparencyLog.getAllEntries();
  }

  public getAssetTransparencyProof(assetId: string): TransparencyLogEntry[] {
    return this.transparencyLog.getEntriesForAsset(assetId);
  }

  public verifyTransparencyLog(): TransparencyAuditResult {
    return this.transparencyLog.verifyChain();
  }

  public getTransparencyMerkleProof(idOrIndex: string | number): AssetMerkleProofResponse {
    return this.transparencyLog.getMerkleProof(idOrIndex);
  }

  public async attachRfc3161Timestamp(
    assetId: string,
    tsaRecord: Rfc3161TimestampRecord
  ): Promise<ContinuityChainManifest> {
    const manifest = this.loadManifest(assetId);
    const now = utcNowIso();
    manifest.extra = {
      ...(manifest.extra ?? {}),
      tsa_timestamp: {
        tsa_url: tsaRecord.tsa_url,
        digest_sha256: tsaRecord.digest_sha256,
        nonce_hex: tsaRecord.nonce_hex,
        pki_status: tsaRecord.pki_status,
        status_name: tsaRecord.status_name,
        has_token: tsaRecord.has_token,
        token_sha256: tsaRecord.token_sha256,
        gen_time: tsaRecord.gen_time,
        obtained_at: tsaRecord.obtained_at,
      },
    };
    manifest.provenance.events.push({
      event_id: generateEventId(),
      event_type: "rfc3161_timestamp",
      timestamp: now,
      actor: "tsa-client",
      description: `RFC 3161 trusted timestamp attached from ${tsaRecord.tsa_url} (${tsaRecord.status_name})`,
      related_assets: [],
    });
    if (manifest.cosignatures?.length) {
      delete manifest.cosignatures;
    }

    const signable = toSignableObject(manifest);
    const sigValue = await this.activeSigner.signCanonicalBytes(
      Buffer.from(canonicalJson(signable), "utf-8")
    );
    manifest.signature = {
      algorithm: "Ed25519",
      public_key_id: this.keyId,
      value: sigValue,
      signed_at: now,
    };

    const manifestToSave = stripNullishDeep(manifest);
    const manifestJson = JSON.stringify(manifestToSave, null, 2);
    const manifestPath = path.join(this.manifestsDir, `${path.basename(assetId)}.json`);
    fs.writeFileSync(manifestPath, manifestJson, "utf-8");

    this.transparencyLog.append(
      manifest.asset.asset_id,
      "rfc3161_timestamp",
      sha256Buffer(Buffer.from(manifestJson, "utf-8"))
    );

    return manifestToSave;
  }

  public findAssetsByHash(assetHash: string): Array<{ asset_id: string } & IndexEntry> {
    const normalized = assetHash.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(normalized)) {
      return [];
    }
    return this.listAssets().filter((entry) => entry.hash.toLowerCase() === normalized);
  }

  public getAssetTrustBreakdown(assetId: string): AssetTrustBreakdown {
    const manifest = this.loadManifest(assetId);
    const verification = this.verifyAsset(assetId);
    const logEntries = this.getAssetTransparencyProof(assetId);
    const keyId = manifest.signature?.public_key_id;
    const keyRec = keyId ? this.keyring[keyId] : undefined;
    const signingKeyActive = keyRec ? keyRec.status === "active" : verification.signature_valid;

    const allIds = new Set(this.listAssets().map((a) => a.asset_id));
    const missingAncestors = (manifest.provenance.parent_assets || []).filter((pid) => !allIds.has(pid));

    const hashVerified = Boolean(verification.hash_match && verification.details.hash_check !== "skipped");
    const signatureValid = verification.signature_valid;
    const transparencyLogged = logEntries.length > 0;
    const modelDeclared = Boolean(manifest.creation?.model);
    const workflowParamsPresent = Boolean(
      manifest.creation &&
        (Object.keys(manifest.creation.generation_settings || {}).length > 0 ||
          manifest.creation.lora.length > 0 ||
          manifest.creation.prompt ||
          manifest.extra?.prompt_redacted)
    );
    const lineageComplete = missingAncestors.length === 0;
    const licenseSpecified =
      Boolean(manifest.rights.license) && manifest.rights.license !== LicenseType.UNKNOWN;
    const aiTrainingPolicySpecified =
      Boolean(manifest.rights.ai_training_policy) &&
      manifest.rights.ai_training_policy !== AiTrainingPolicy.UNSPECIFIED;
    const notDisputed = manifest.rights.status !== RightsStatus.DISPUTED;
    const expMs = manifest.rights.expires_at ? Date.parse(manifest.rights.expires_at) : NaN;
    const notExpired = !Number.isFinite(expMs) || expMs >= Date.now();
    const contributorSplitsDeclared =
      manifest.rights.contributors.length === 0 ||
      manifest.rights.contributors.some((c) => typeof c.share_percent === "number");

    const checks = [
      hashVerified,
      signatureValid,
      signingKeyActive,
      transparencyLogged,
      modelDeclared,
      workflowParamsPresent,
      lineageComplete,
      licenseSpecified,
      aiTrainingPolicySpecified,
      notDisputed,
    ];
    const readinessScore = checks.filter(Boolean).length;

    return {
      asset_id: manifest.asset.asset_id,
      readiness_score: readinessScore,
      max_score: checks.length,
      layers: {
        cryptographic_integrity: {
          hash_verified: hashVerified,
          signature_valid: signatureValid,
          signing_key_active: signingKeyActive,
          transparency_logged: transparencyLogged,
          transparency_entries: logEntries.length,
        },
        production_provenance: {
          model_declared: modelDeclared,
          workflow_params_present: workflowParamsPresent,
          lineage_complete: lineageComplete,
          missing_ancestors: missingAncestors,
        },
        rights_governance: {
          license_specified: licenseSpecified,
          ai_training_policy_specified: aiTrainingPolicySpecified,
          rights_status: manifest.rights.status,
          not_disputed: notDisputed,
          not_expired: notExpired,
          contributor_splits_declared: contributorSplitsDeclared,
        },
      },
      trust_disclaimer:
        "Cryptographic checks verify file integrity and manifest signer identity; rights and license fields represent declared claims, not independent legal determination.",
    };
  }

  public verifyBatch(assetIds?: string[]): BatchAuditResult {
    const all = this.listAssets();
    const targetIds =
      assetIds && assetIds.length > 0
        ? assetIds.map((id) => id.trim()).filter(Boolean)
        : all.map((entry) => entry.asset_id);

    const summary = {
      verified: 0,
      verified_with_warnings: 0,
      failed: 0,
      invalid: 0,
      ai_training_prohibited: 0,
      redacted_prompts: 0,
      disputed_rights: 0,
    };

    const results: BatchAuditAssetItem[] = [];
    for (const id of targetIds) {
      const verification = this.verifyAsset(id);
      if (verification.overall_status === "VERIFIED") summary.verified++;
      else if (verification.overall_status === "VERIFIED_WITH_WARNINGS") summary.verified_with_warnings++;
      else if (verification.overall_status === "FAILED") summary.failed++;
      else summary.invalid++;

      let fileName = id;
      let license = "unknown";
      let aiTrainingPolicy = "unspecified";
      let model: string | null = null;
      let promptRedacted = false;
      let readinessScore = 0;

      try {
        const manifest = this.loadManifest(id);
        fileName = manifest.asset.file_name;
        license = manifest.rights.license;
        aiTrainingPolicy = manifest.rights.ai_training_policy || "unspecified";
        model = manifest.creation?.model ?? null;
        promptRedacted = Boolean(manifest.extra?.prompt_redacted);
        if (aiTrainingPolicy === AiTrainingPolicy.PROHIBITED) summary.ai_training_prohibited++;
        if (promptRedacted) summary.redacted_prompts++;
        if (manifest.rights.status === RightsStatus.DISPUTED) summary.disputed_rights++;
        readinessScore = this.getAssetTrustBreakdown(id).readiness_score;
      } catch {
        // leave defaults for broken manifest
      }

      results.push({
        asset_id: id,
        file_name: fileName,
        overall_status: verification.overall_status,
        hash_match: verification.hash_match,
        signature_valid: verification.signature_valid,
        rights_status: verification.rights_status,
        license,
        ai_training_policy: aiTrainingPolicy,
        model,
        prompt_redacted: promptRedacted,
        readiness_score: readinessScore,
        errors: verification.errors,
        warnings: verification.warnings,
      });
    }

    return {
      audited_at: utcNowIso(),
      total_assets: results.length,
      summary,
      transparency_audit: this.verifyTransparencyLog(),
      results,
    };
  }

  public generateComplianceReport(issuer = "ContinuityChain Registry"): Record<string, unknown> {
    const batch = this.verifyBatch();
    return {
      report_type: "ContinuityChain Studio Compliance & Provenance Audit",
      standard: "ContinuityChain",
      version: "1.0",
      issuer,
      generated_at: utcNowIso(),
      active_key_id: this.keyId,
      keys: this.listKeys().map((k) => ({
        key_id: k.key_id,
        algorithm: k.algorithm,
        status: k.status,
        created_at: k.created_at,
        rotated_at: k.rotated_at,
        revoked_at: k.revoked_at,
        reason: k.reason,
      })),
      audit: batch,
      trust_boundary_note:
        "This report certifies cryptographic integrity (SHA-256) and manifest signature authenticity (Ed25519). Rights and licensing fields reflect registrant declarations.",
    };
  }

  public cosignAsset(
    assetId: string,
    input: {
      cosignerId: string;
      role: string;
      statement?: string;
      privateKeyPem?: string;
      publicKeyPem?: string;
      signatureHex?: string;
    }
  ): { manifest: ContinuityChainManifest; cosignature: CoSignature } {
    const cosignerId = input.cosignerId.trim();
    const role = input.role.trim();
    if (!cosignerId || !role) {
      throw new Error("cosignerId and role are required");
    }

    const manifest = this.loadManifest(assetId);
    const signable = toSignableObject(manifest);
    const now = utcNowIso();

    let publicKeyPem: string;
    let publicKeyId: string;
    let signatureHex: string;

    if (input.privateKeyPem && input.privateKeyPem.trim()) {
      const priv = loadPrivateKey(input.privateKeyPem.trim());
      const pub = crypto.createPublicKey(priv);
      publicKeyPem = serializePublicKey(pub);
      publicKeyId = keyIdFromPublic(pub);
      signatureHex = signManifest(signable, priv);
    } else if (input.publicKeyPem && input.signatureHex) {
      const pub = loadPublicKey(input.publicKeyPem.trim());
      publicKeyPem = serializePublicKey(pub);
      publicKeyId = keyIdFromPublic(pub);
      signatureHex = input.signatureHex.trim();
      if (!verifySignature(signable, signatureHex, pub)) {
        throw new Error("Supplied detached Ed25519 co-signature is invalid for this manifest");
      }
    } else {
      throw new Error("Provide either privateKeyPem or (publicKeyPem + signatureHex) to co-sign");
    }

    const cosignature: CoSignature = {
      cosigner_id: cosignerId,
      role,
      statement: input.statement?.trim() || undefined,
      algorithm: "Ed25519",
      public_key_id: publicKeyId,
      public_key_pem: publicKeyPem,
      value: signatureHex,
      signed_at: now,
    };

    const existing = manifest.cosignatures ?? [];
    manifest.cosignatures = [...existing, cosignature];

    const manifestToSave = stripNullishDeep(manifest);
    const manifestJson = JSON.stringify(manifestToSave, null, 2);
    const manifestPath = path.join(this.manifestsDir, `${path.basename(assetId)}.json`);
    fs.writeFileSync(manifestPath, manifestJson, "utf-8");

    this.transparencyLog.append(
      manifest.asset.asset_id,
      "cosignature",
      sha256Buffer(Buffer.from(manifestJson, "utf-8"))
    );

    return { manifest: manifestToSave, cosignature };
  }

  public getRightsCompatibility(assetId: string): RightsCompatibilityReport {
    const manifest = this.loadManifest(assetId);
    const parentManifests = (manifest.provenance.parent_assets || []).map((pid) => {
      try {
        return { asset_id: pid, manifest: this.loadManifest(pid) };
      } catch {
        return { asset_id: pid, manifest: null };
      }
    });
    return analyzeLineageRightsCompatibility(manifest, parentManifests);
  }

  public findSimilarPngAssets(options: {
    fileBuffer?: Buffer;
    dhash?: string;
    maxDistance?: number;
  }): {
    query_dhash: string;
    max_distance: number;
    matches: Array<{
      asset_id: string;
      file_name: string;
      dhash: string;
      hamming_distance: number;
      similarity_percent: number;
    }>;
  } {
    let queryHash = options.dhash?.trim().toLowerCase() || "";
    if (!queryHash && options.fileBuffer) {
      const computed = computePngDHash(options.fileBuffer);
      if (!computed) {
        throw new Error("Could not decode 8-bit PNG pixels to compute perceptual dHash");
      }
      queryHash = computed;
    }
    if (!/^[0-9a-f]{16}$/.test(queryHash)) {
      throw new Error("Provide a valid 16-character perceptual dHash or an 8-bit PNG image");
    }

    const maxDistance =
      typeof options.maxDistance === "number" && Number.isFinite(options.maxDistance)
        ? Math.max(0, Math.min(64, Math.floor(options.maxDistance)))
        : 16;

    const indexPath = path.join(this.registryDir, "index.json");
    const index: Record<string, IndexEntry> = fs.existsSync(indexPath)
      ? (JSON.parse(fs.readFileSync(indexPath, "utf-8")) as Record<string, IndexEntry>)
      : {};

    const matches: Array<{
      asset_id: string;
      file_name: string;
      dhash: string;
      hamming_distance: number;
      similarity_percent: number;
    }> = [];

    for (const entry of this.listAssets()) {
      try {
        const m = this.loadManifest(entry.asset_id);
        let candidateHash =
          typeof m.extra?.perceptual_dhash === "string" ? m.extra.perceptual_dhash : "";

        if (!candidateHash && index[entry.asset_id]?.stored_as) {
          const assetFile = path.resolve(
            this.assetsDir,
            path.basename(index[entry.asset_id].stored_as!)
          );
          if (assetFile.startsWith(this.assetsDir + path.sep) && fs.existsSync(assetFile)) {
            const buf = fs.readFileSync(assetFile);
            if (isPngBuffer(buf)) {
              candidateHash = computePngDHash(buf) || "";
            }
          }
        }

        if (/^[0-9a-f]{16}$/.test(candidateHash)) {
          const dist = hammingDistanceHex(queryHash, candidateHash);
          if (dist <= maxDistance) {
            matches.push({
              asset_id: entry.asset_id,
              file_name: m.asset.file_name,
              dhash: candidateHash,
              hamming_distance: dist,
              similarity_percent: similarityPercentFromDistance(dist),
            });
          }
        }
      } catch {
        // skip unreadable manifests
      }
    }

    matches.sort((a, b) => a.hamming_distance - b.hamming_distance || a.asset_id.localeCompare(b.asset_id));

    return {
      query_dhash: queryHash,
      max_distance: maxDistance,
      matches,
    };
  }

  public exportOfflineBundle(assetId: string, issuer = "ContinuityChain Registry"): Record<string, unknown> {
    const { manifest } = this.loadManifestWithRaw(assetId);
    const keyId = manifest.signature?.public_key_id;
    const signerKey = keyId ? this.keyring[keyId] ?? null : null;
    return {
      standard: "ContinuityChain",
      bundle_type: "offline-verification-bundle",
      bundle_version: "1.0",
      exported_at: utcNowIso(),
      issuer,
      manifest,
      signer_key_record: signerKey,
      transparency_proof: this.getAssetTransparencyProof(assetId),
      trust_breakdown: this.getAssetTrustBreakdown(assetId),
      rights_compatibility: this.getRightsCompatibility(assetId),
      c2pa_claim: this.exportAssetC2paClaim(assetId, issuer),
    };
  }
}
