import crypto from "node:crypto";

export type LicenseType =
  | "all-rights-reserved"
  | "CC-BY-4.0"
  | "CC-BY-SA-4.0"
  | "CC-BY-NC-4.0"
  | "CC0-1.0"
  | "custom"
  | "unknown";

export type AiTrainingPolicy =
  | "prohibited"
  | "licensed-only"
  | "permitted"
  | "unspecified";

export type RightsStatus =
  | "declared"
  | "verified"
  | "licensed"
  | "disputed"
  | "unknown";

export interface ContributorInfo {
  contributor_id: string;
  role: string;
  display_name?: string;
  share_percent?: number;
}

export interface ConsentInfo {
  likeness_or_voice_consent: boolean;
  consent_holder?: string | null;
  consent_reference?: string | null;
  obtained_at?: string | null;
}

export interface ContinuityChainClientOptions {
  baseUrl: string;
  apiKey?: string;
  fetchImpl?: typeof fetch;
}

export interface RegisterAssetInput {
  fileName?: string;
  contentBase64?: string;
  contentText?: string;
  assetHash?: string;
  fileSizeBytes?: number;
  mimeType?: string;
  creatorId: string;
  creatorName?: string;
  contributors?: ContributorInfo[];
  model?: string;
  modelVersion?: string;
  lora?: string[] | string;
  prompt?: string;
  redactPrompt?: boolean;
  generationSettings?: Record<string, unknown>;
  licenseType?: LicenseType | string;
  usagePermissions?: string[] | string;
  aiTrainingPolicy?: AiTrainingPolicy | string;
  consent?: ConsentInfo;
  territory?: string[] | string;
  expiresAt?: string;
  tsaUrl?: string;
  parentAssets?: string[] | string;
}

export interface MultipartRegisterInput {
  fileBuffer: Buffer | Uint8Array;
  fileName: string;
  mimeType?: string;
  creatorId: string;
  creatorName?: string;
  model?: string;
  modelVersion?: string;
  lora?: string[] | string;
  prompt?: string;
  redactPrompt?: boolean;
  generationSettings?: Record<string, unknown>;
  licenseType?: LicenseType | string;
  usagePermissions?: string[] | string;
  aiTrainingPolicy?: AiTrainingPolicy | string;
  consent?: ConsentInfo;
  territory?: string[] | string;
  expiresAt?: string;
  parentAssets?: string[] | string;
  copyAsset?: boolean;
}

export interface VerifyAssetInput {
  contentBase64?: string;
  contentText?: string;
  assetHash?: string;
  publicKeyPem?: string;
  manifestOverrideRaw?: string;
}

export interface VerifyStandaloneInput {
  manifestRaw?: string;
  contentBase64?: string;
  contentText?: string;
  assetHash?: string;
  publicKeyPem?: string;
}

export interface VerifyFederatedInput {
  manifestRaw?: string;
  issuerUrl?: string;
  wellKnownKeysJson?: string;
  contentBase64?: string;
  contentText?: string;
  assetHash?: string;
}

export interface CosignInput {
  cosignerId: string;
  role: string;
  statement?: string;
  privateKeyPem?: string;
  publicKeyPem?: string;
  signatureHex?: string;
}

export interface MerkleProofStep {
  position: "left" | "right";
  hash: string;
}

export interface TransparencyLogEntry {
  log_index: number;
  timestamp: string;
  asset_id: string;
  event_type: string;
  manifest_sha256: string;
  prev_entry_hash: string;
  entry_hash: string;
}

export interface MerkleInclusionProof {
  algorithm: "SHA-256-Merkle-RFC6962";
  tree_size: number;
  merkle_root: string;
  leaf_index: number;
  leaf_hash: string;
  entry: TransparencyLogEntry;
  audit_path: MerkleProofStep[];
  verified: boolean;
}

export interface AssetMerkleProofResponse {
  query: string;
  tree_size: number;
  merkle_root: string;
  proof: MerkleInclusionProof;
  all_proofs: MerkleInclusionProof[];
}

export class ContinuityChainError extends Error {
  public readonly statusCode: number;
  public readonly body: unknown;

  constructor(message: string, statusCode: number, body: unknown) {
    super(message);
    this.name = "ContinuityChainError";
    this.statusCode = statusCode;
    this.body = body;
  }
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const entries: string[] = [];
  for (const key of keys) {
    if (obj[key] === undefined) continue;
    entries.push(`${JSON.stringify(key)}:${canonicalJson(obj[key])}`);
  }
  return `{${entries.join(",")}}`;
}

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function stripNullishDeep<T>(value: T): T {
  if (value === null || value === undefined) {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => stripNullishDeep(item)) as unknown as T;
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== null && v !== undefined) {
        out[k] = stripNullishDeep(v);
      }
    }
    return out as T;
  }
  return value;
}

export function toSignableManifest(manifest: Record<string, unknown>): Record<string, unknown> {
  const cleaned = stripNullishDeep(manifest) as Record<string, unknown>;
  const clone: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(cleaned)) {
    if (k === "signature" || k === "cosignatures") continue;
    if (k.startsWith("_")) continue;
    clone[k] = v;
  }
  return clone;
}

export function verifyManifestSignature(
  manifest: Record<string, unknown>,
  publicKeyPem: string
): boolean {
  const signature = manifest.signature as { algorithm?: string; value?: string } | undefined;
  if (!signature || typeof signature.value !== "string") {
    return false;
  }
  try {
    const signable = toSignableManifest(manifest);
    const payload = Buffer.from(canonicalJson(signable), "utf-8");
    const sigBytes = Buffer.from(signature.value, "hex");
    const pubKey = crypto.createPublicKey(publicKeyPem);
    return crypto.verify(null, payload, pubKey, sigBytes);
  } catch {
    return false;
  }
}

export function verifyPromptCommitment(
  prompt: string,
  saltHex: string,
  expectedCommitmentHex: string
): boolean {
  if (!/^[0-9a-fA-F]{64}$/.test(saltHex) || !/^[0-9a-fA-F]{64}$/.test(expectedCommitmentHex)) {
    return false;
  }
  const computed = crypto
    .createHmac("sha256", Buffer.from(saltHex, "hex"))
    .update(prompt, "utf-8")
    .digest();
  const b = Buffer.from(expectedCommitmentHex, "hex");
  if (computed.length !== b.length || computed.length === 0) return false;
  return crypto.timingSafeEqual(computed, b);
}

export function verifyWebhookSignature(
  secret: string,
  rawBody: string,
  headerValue: string
): boolean {
  const expected = `sha256=${crypto
    .createHmac("sha256", secret)
    .update(rawBody, "utf-8")
    .digest("hex")}`;
  const a = Buffer.from(expected, "utf-8");
  const b = Buffer.from(headerValue.trim(), "utf-8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function merkleLeafHash(entryHashHex: string): string {
  const hash = crypto.createHash("sha256");
  hash.update(Buffer.from([0x00]));
  hash.update(Buffer.from(entryHashHex, "utf-8"));
  return hash.digest("hex");
}

export function merkleNodeHash(leftHex: string, rightHex: string): string {
  const hash = crypto.createHash("sha256");
  hash.update(Buffer.from([0x01]));
  hash.update(Buffer.from(leftHex, "hex"));
  hash.update(Buffer.from(rightHex, "hex"));
  return hash.digest("hex");
}

export function verifyMerkleInclusionProof(
  entryHashHex: string,
  proof: Pick<MerkleInclusionProof, "merkle_root" | "leaf_hash" | "audit_path">
): boolean {
  const computedLeaf = merkleLeafHash(entryHashHex);
  if (computedLeaf !== proof.leaf_hash) return false;
  let current = computedLeaf;
  for (const step of proof.audit_path) {
    current =
      step.position === "left"
        ? merkleNodeHash(step.hash, current)
        : merkleNodeHash(current, step.hash);
  }
  return current === proof.merkle_root;
}

export class ContinuityChainClient {
  private readonly baseUrl: string;
  private readonly apiKey?: string;
  private readonly fetchImpl: typeof fetch;

  constructor(options: ContinuityChainClientOptions) {
    if (!options.baseUrl || !options.baseUrl.trim()) {
      throw new Error("ContinuityChainClient requires a non-empty baseUrl");
    }
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.apiKey = options.apiKey;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  private async request<T = Record<string, unknown>>(
    path: string,
    init: RequestInit = {}
  ): Promise<T> {
    const headers = new Headers(init.headers);
    if (this.apiKey && !headers.has("X-API-Key")) {
      headers.set("X-API-Key", this.apiKey);
    }

    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      ...init,
      headers,
    });

    const text = await response.text();
    let parsed: unknown = text;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      // Non-JSON payload preserved as text
    }

    if (!response.ok) {
      const msg =
        parsed && typeof parsed === "object" && "error" in parsed
          ? String((parsed as Record<string, unknown>).error)
          : `ContinuityChain API request failed with status ${response.status}`;
      throw new ContinuityChainError(msg, response.status, parsed);
    }

    return parsed as T;
  }

  private async postJson<T = Record<string, unknown>>(
    path: string,
    body: unknown
  ): Promise<T> {
    return this.request<T>(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body ?? {}),
    });
  }

  public health(): Promise<Record<string, unknown>> {
    return this.request("/api/health");
  }

  public getPublicKey(): Promise<{ key_id: string; algorithm: string; public_key_pem: string }> {
    return this.request("/api/pubkey");
  }

  public getKeys(): Promise<Record<string, unknown>> {
    return this.request("/api/keys");
  }

  public getWellKnownKeys(): Promise<Record<string, unknown>> {
    return this.request("/.well-known/continuitychain-keys.json");
  }

  public listAssets(): Promise<{ assets: Array<Record<string, unknown>> }> {
    return this.request("/api/assets");
  }

  public getAsset(assetId: string): Promise<Record<string, unknown>> {
    return this.request(`/api/assets/${encodeURIComponent(assetId)}`);
  }

  public lookupHash(sha256: string): Promise<Record<string, unknown>> {
    return this.request(`/api/assets/lookup?hash=${encodeURIComponent(sha256)}`);
  }

  public registerAsset(input: RegisterAssetInput): Promise<Record<string, unknown>> {
    return this.postJson("/api/assets/register", input);
  }

  private toBlob(data: Buffer | Uint8Array, mimeType: string): Blob {
    const copy = new Uint8Array(data.byteLength);
    copy.set(data);
    return new Blob([copy], { type: mimeType });
  }

  public async registerMultipart(input: MultipartRegisterInput): Promise<Record<string, unknown>> {
    const form = new FormData();
    const blob = this.toBlob(
      input.fileBuffer,
      input.mimeType || "application/octet-stream"
    );
    form.append("file", blob, input.fileName);
    form.append("creatorId", input.creatorId);
    if (input.creatorName) form.append("creatorName", input.creatorName);
    if (input.model) form.append("model", input.model);
    if (input.modelVersion) form.append("modelVersion", input.modelVersion);
    if (input.lora) {
      form.append("lora", Array.isArray(input.lora) ? input.lora.join(",") : input.lora);
    }
    if (input.prompt) form.append("prompt", input.prompt);
    if (input.redactPrompt !== undefined) form.append("redactPrompt", String(input.redactPrompt));
    if (input.generationSettings) {
      form.append("generationSettings", JSON.stringify(input.generationSettings));
    }
    if (input.licenseType) form.append("licenseType", input.licenseType);
    if (input.usagePermissions) {
      form.append(
        "usagePermissions",
        Array.isArray(input.usagePermissions)
          ? input.usagePermissions.join(",")
          : input.usagePermissions
      );
    }
    if (input.aiTrainingPolicy) form.append("aiTrainingPolicy", input.aiTrainingPolicy);
    if (input.consent) form.append("consent", JSON.stringify(input.consent));
    if (input.territory) {
      form.append(
        "territory",
        Array.isArray(input.territory) ? input.territory.join(",") : input.territory
      );
    }
    if (input.expiresAt) form.append("expiresAt", input.expiresAt);
    if (input.parentAssets) {
      form.append(
        "parentAssets",
        Array.isArray(input.parentAssets) ? input.parentAssets.join(",") : input.parentAssets
      );
    }
    if (input.copyAsset !== undefined) form.append("copyAsset", String(input.copyAsset));

    return this.request("/api/assets/register/multipart", {
      method: "POST",
      body: form,
    });
  }

  public verifyAsset(assetId: string, input: VerifyAssetInput = {}): Promise<Record<string, unknown>> {
    return this.postJson(`/api/assets/${encodeURIComponent(assetId)}/verify`, input);
  }

  public async verifyMultipart(input: {
    fileBuffer: Buffer | Uint8Array;
    fileName: string;
    mimeType?: string;
    assetId?: string;
    manifestRaw?: string;
    publicKeyPem?: string;
  }): Promise<Record<string, unknown>> {
    const form = new FormData();
    form.append(
      "file",
      this.toBlob(input.fileBuffer, input.mimeType || "application/octet-stream"),
      input.fileName
    );
    if (input.assetId) form.append("assetId", input.assetId);
    if (input.manifestRaw) form.append("manifestRaw", input.manifestRaw);
    if (input.publicKeyPem) form.append("publicKeyPem", input.publicKeyPem);
    return this.request("/api/verify/multipart", {
      method: "POST",
      body: form,
    });
  }

  public verifyStandalone(input: VerifyStandaloneInput): Promise<Record<string, unknown>> {
    return this.postJson("/api/verify/standalone", input);
  }

  public verifyFederated(input: VerifyFederatedInput): Promise<Record<string, unknown>> {
    return this.postJson("/api/verify/federated", input);
  }

  public verifyPromptCommitment(input: {
    assetId?: string;
    manifestRaw?: string;
    prompt: string;
    salt: string;
  }): Promise<Record<string, unknown>> {
    return this.postJson("/api/verify/prompt-commitment", input);
  }

  public inspectMedia(contentBase64: string): Promise<Record<string, unknown>> {
    return this.postJson("/api/inspect-media", { contentBase64 });
  }

  public async inspectMediaMultipart(
    fileBuffer: Buffer | Uint8Array,
    fileName = "media.bin",
    mimeType = "application/octet-stream"
  ): Promise<Record<string, unknown>> {
    const form = new FormData();
    form.append("file", this.toBlob(fileBuffer, mimeType), fileName);
    return this.request("/api/inspect-media/multipart", {
      method: "POST",
      body: form,
    });
  }

  public getTransparencyLog(): Promise<Record<string, unknown>> {
    return this.request("/api/log");
  }

  public getMerkleProof(idOrIndex: string | number): Promise<AssetMerkleProofResponse> {
    return this.request(`/api/log/proof/${encodeURIComponent(String(idOrIndex))}`);
  }

  public exportC2pa(assetId: string): Promise<Record<string, unknown>> {
    return this.request(`/api/assets/${encodeURIComponent(assetId)}/export/c2pa`);
  }

  public exportOfflineBundle(assetId: string): Promise<Record<string, unknown>> {
    return this.request(`/api/assets/${encodeURIComponent(assetId)}/bundle`);
  }

  public cosignAsset(assetId: string, input: CosignInput): Promise<Record<string, unknown>> {
    return this.postJson(`/api/assets/${encodeURIComponent(assetId)}/cosign`, input);
  }

  public requestTimestamp(assetId: string, tsaUrl?: string): Promise<Record<string, unknown>> {
    return this.postJson(`/api/assets/${encodeURIComponent(assetId)}/timestamp`, { tsaUrl });
  }

  public getLineageGraph(assetId: string): Promise<Record<string, unknown>> {
    return this.request(`/api/assets/${encodeURIComponent(assetId)}/lineage/graph`);
  }

  public getRightsCompatibility(assetId: string): Promise<Record<string, unknown>> {
    return this.request(`/api/assets/${encodeURIComponent(assetId)}/rights/compatibility`);
  }

  public findSimilarPng(input: {
    contentBase64?: string;
    dhash?: string;
    maxDistance?: number;
  }): Promise<Record<string, unknown>> {
    return this.postJson("/api/assets/similarity", input);
  }
}
