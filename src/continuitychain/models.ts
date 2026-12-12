import { randomUUID } from "node:crypto";
import { z } from "zod";

export enum AssetType {
  IMAGE = "image",
  VIDEO = "video",
  AUDIO = "audio",
  PROJECT = "project",
  OTHER = "other",
}

export enum RightsStatus {
  DECLARED = "declared",
  VERIFIED = "verified",
  LICENSED = "licensed",
  DISPUTED = "disputed",
  UNKNOWN = "unknown",
}

export enum LicenseType {
  ALL_RIGHTS_RESERVED = "all-rights-reserved",
  CC_BY = "CC-BY-4.0",
  CC_BY_SA = "CC-BY-SA-4.0",
  CC_BY_NC = "CC-BY-NC-4.0",
  CC0 = "CC0-1.0",
  CUSTOM = "custom",
  UNKNOWN = "unknown",
}

export enum AiTrainingPolicy {
  PROHIBITED = "prohibited",
  LICENSED_ONLY = "licensed-only",
  PERMITTED = "permitted",
  UNSPECIFIED = "unspecified",
}

export function utcNowIso(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function generateAssetId(): string {
  return `CC-ASSET-${randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
}

export function generateEventId(): string {
  return `EVT-${randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`;
}

export const CreatorInfoSchema = z.object({
  creator_id: z.string().min(1),
  display_name: z.string().nullable().optional(),
  contact: z.string().nullable().optional(),
});

export const ContributorInfoSchema = z.object({
  contributor_id: z.string().min(1),
  role: z.string().min(1),
  display_name: z.string().nullable().optional(),
  share_percent: z.number().min(0).max(100).nullable().optional(),
});

export const AICreationInfoSchema = z.object({
  model: z.string().min(1),
  model_version: z.string().nullable().optional(),
  lora: z.array(z.string()).default([]),
  prompt: z.string().nullable().optional(),
  negative_prompt: z.string().nullable().optional(),
  generation_settings: z.record(z.unknown()).default({}),
  created_at: z.string().default(utcNowIso),
  seed: z.number().int().nullable().optional(),
  sampler: z.string().nullable().optional(),
  steps: z.number().int().nullable().optional(),
  cfg_scale: z.number().nullable().optional(),
});

export const ConsentInfoSchema = z.object({
  likeness_or_voice_consent: z.boolean().default(false),
  consent_holder: z.string().nullable().optional(),
  consent_reference: z.string().nullable().optional(),
  obtained_at: z.string().nullable().optional(),
});

export const RightsInfoSchema = z.object({
  creator: CreatorInfoSchema,
  contributors: z.array(ContributorInfoSchema).default([]),
  license: z.nativeEnum(LicenseType).default(LicenseType.ALL_RIGHTS_RESERVED),
  license_url: z.string().nullable().optional(),
  ownership_claim: z.string().default("Declared by creator"),
  usage_permissions: z.array(z.string()).default([]),
  ai_training_policy: z.nativeEnum(AiTrainingPolicy).optional(),
  consent: ConsentInfoSchema.optional(),
  territory: z.array(z.string()).optional(),
  expires_at: z.string().nullable().optional(),
  status: z.nativeEnum(RightsStatus).default(RightsStatus.DECLARED),
  notes: z.string().nullable().optional(),
});

export const ProvenanceEventSchema = z.object({
  event_id: z.string().default(generateEventId),
  event_type: z.string().min(1),
  timestamp: z.string().default(utcNowIso),
  actor: z.string().nullable().optional(),
  description: z.string().nullable().optional(),
  related_assets: z.array(z.string()).default([]),
});

export const ProvenanceInfoSchema = z.object({
  parent_assets: z.array(z.string()).default([]),
  derivative_of: z.string().nullable().optional(),
  events: z.array(ProvenanceEventSchema).default([]),
});

export const SignatureInfoSchema = z.object({
  algorithm: z.string().default("Ed25519"),
  public_key_id: z.string().min(1),
  value: z.string().min(1),
  signed_at: z.string().default(utcNowIso),
});

export const CoSignatureSchema = z.object({
  cosigner_id: z.string().min(1),
  role: z.string().min(1),
  statement: z.string().nullable().optional(),
  algorithm: z.literal("Ed25519").default("Ed25519"),
  public_key_id: z.string().min(1),
  public_key_pem: z.string().min(1),
  value: z.string().min(1),
  signed_at: z.string().default(utcNowIso),
});

export const AssetInfoSchema = z.object({
  asset_id: z.string().default(generateAssetId),
  asset_type: z.nativeEnum(AssetType),
  file_name: z.string().min(1),
  hash_algorithm: z.string().default("SHA-256"),
  asset_hash: z.string().length(64),
  mime_type: z.string().nullable().optional(),
  file_size_bytes: z.number().int().nullable().optional(),
  registered_at: z.string().default(utcNowIso),
});

export const ContinuityChainManifestSchema = z.object({
  standard: z.string().default("ContinuityChain"),
  version: z.string().default("1.0"),
  asset: AssetInfoSchema,
  creation: AICreationInfoSchema.nullable().optional(),
  rights: RightsInfoSchema,
  provenance: ProvenanceInfoSchema.default({ parent_assets: [], events: [] }),
  signature: SignatureInfoSchema.nullable().optional(),
  cosignatures: z.array(CoSignatureSchema).optional(),
  extra: z.record(z.unknown()).default({}),
});

export type CreatorInfo = z.infer<typeof CreatorInfoSchema>;
export type ContributorInfo = z.infer<typeof ContributorInfoSchema>;
export type AICreationInfo = z.infer<typeof AICreationInfoSchema>;
export type ConsentInfo = z.infer<typeof ConsentInfoSchema>;
export type RightsInfo = z.infer<typeof RightsInfoSchema>;
export type ProvenanceEvent = z.infer<typeof ProvenanceEventSchema>;
export type ProvenanceInfo = z.infer<typeof ProvenanceInfoSchema>;
export type SignatureInfo = z.infer<typeof SignatureInfoSchema>;
export type CoSignature = z.infer<typeof CoSignatureSchema>;
export type AssetInfo = z.infer<typeof AssetInfoSchema>;
export type ContinuityChainManifest = z.infer<typeof ContinuityChainManifestSchema>;

export interface VerificationResult {
  asset_id: string;
  hash_match: boolean;
  signature_valid: boolean;
  manifest_valid: boolean;
  rights_status: string;
  verified_at: string;
  overall_status: "INVALID" | "FAILED" | "VERIFIED_WITH_WARNINGS" | "VERIFIED";
  details: Record<string, unknown>;
  warnings: string[];
  errors: string[];
}

export function computeOverallStatus(
  result: Omit<VerificationResult, "overall_status">
): VerificationResult["overall_status"] {
  if (!result.manifest_valid) return "INVALID";
  if (result.errors.length > 0 || !result.hash_match || !result.signature_valid) {
    return "FAILED";
  }
  if (result.warnings.length > 0) return "VERIFIED_WITH_WARNINGS";
  return "VERIFIED";
}

export function stripNullishDeep<T>(value: T): T {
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

export function toSignableObject(manifest: ContinuityChainManifest): Record<string, unknown> {
  const cleaned = stripNullishDeep(manifest) as Record<string, unknown>;
  delete cleaned.signature;
  delete cleaned.cosignatures;
  return cleaned;
}
