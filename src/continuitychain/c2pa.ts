import { AiTrainingPolicy, ContinuityChainManifest } from "./models.js";

export interface C2paClaimExport {
  "@context": string;
  spec_version: string;
  claim_generator: string;
  title: string;
  format: string;
  instance_id: string;
  issuer: string;
  signature_info: {
    alg: string;
    key_id: string | null;
    time: string | null;
    signature_hex: string | null;
  };
  assertions: Array<{
    label: string;
    data: Record<string, unknown>;
  }>;
  ingredients: Array<{
    title: string;
    relationship: "parentOf" | "componentOf";
    instance_id: string;
  }>;
}

function mapTrainingConstraint(
  policy?: AiTrainingPolicy,
  usagePermissions: string[] = []
): "constrained" | "notAllowed" | "allowed" {
  if (policy === AiTrainingPolicy.PROHIBITED) return "notAllowed";
  if (policy === AiTrainingPolicy.LICENSED_ONLY) return "constrained";
  if (policy === AiTrainingPolicy.PERMITTED) return "allowed";
  if (usagePermissions.some((p) => p.toLowerCase().includes("no-ai-training"))) {
    return "notAllowed";
  }
  return "constrained";
}

export function exportManifestToC2paClaim(
  manifest: ContinuityChainManifest,
  issuer = "ContinuityChain Registry"
): C2paClaimExport {
  const hasAiCreation = Boolean(manifest.creation && manifest.creation.model);
  const trainingConstraint = mapTrainingConstraint(
    manifest.rights.ai_training_policy,
    manifest.rights.usage_permissions
  );

  const actions = manifest.provenance.events.map((evt, idx) => ({
    action:
      evt.event_type === "registration"
        ? idx === 0 && hasAiCreation
          ? "c2pa.created"
          : "c2pa.published"
        : evt.event_type === "derivation"
          ? "c2pa.opened"
          : "c2pa.edited",
    when: evt.timestamp,
    digitalSourceType: hasAiCreation
      ? "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"
      : "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCreation",
    softwareAgent: manifest.creation
      ? `${manifest.creation.model}${manifest.creation.model_version ? " " + manifest.creation.model_version : ""}`
      : "ContinuityChain",
    parameters: {
      continuitychain_event_id: evt.event_id,
      actor: evt.actor ?? manifest.rights.creator.creator_id,
      description: evt.description ?? undefined,
    },
  }));

  const authors = [
    {
      "@type": "Person",
      name: manifest.rights.creator.display_name || manifest.rights.creator.creator_id,
      identifier: manifest.rights.creator.creator_id,
    },
    ...manifest.rights.contributors.map((c) => ({
      "@type": "Person",
      name: c.display_name || c.contributor_id,
      identifier: c.contributor_id,
      role: c.role,
      ...(typeof c.share_percent === "number" ? { sharePercent: c.share_percent } : {}),
    })),
  ];

  return {
    "@context": "https://c2pa.org/specifications/specifications/2.1/specs/C2PA_Specification.html",
    spec_version: "2.1-interop",
    claim_generator: "ContinuityChain/1.0 (Cloud Dynasty)",
    title: manifest.asset.file_name,
    format: manifest.asset.mime_type || "application/octet-stream",
    instance_id: `urn:continuitychain:${manifest.asset.asset_id}`,
    issuer,
    signature_info: {
      alg: manifest.signature?.algorithm === "Ed25519" ? "EdDSA-Ed25519" : manifest.signature?.algorithm || "none",
      key_id: manifest.signature?.public_key_id ?? null,
      time: manifest.signature?.signed_at ?? null,
      signature_hex: manifest.signature?.value ?? null,
      ...(manifest.extra?.tsa_timestamp ? { tsa_timestamp: manifest.extra.tsa_timestamp } : {}),
    },
    assertions: [
      {
        label: "c2pa.hash.data",
        data: {
          alg: "sha256",
          hash_hex: manifest.asset.asset_hash,
          name: "ContinuityChain asset payload",
          exclusions: manifest.asset.mime_type === "image/png"
            ? [{ chunk: "iTXt:continuitychain:manifest" }]
            : [],
        },
      },
      {
        label: "c2pa.actions",
        data: { actions },
      },
      {
        label: "stds.schema-org.CreativeWork",
        data: {
          "@context": "https://schema.org",
          "@type": "CreativeWork",
          name: manifest.asset.file_name,
          author: authors,
          license: manifest.rights.license,
          dateCreated: manifest.asset.registered_at,
          rightsStatus: manifest.rights.status,
          ...(manifest.rights.territory?.length ? { spatialCoverage: manifest.rights.territory } : {}),
          ...(manifest.rights.expires_at ? { expires: manifest.rights.expires_at } : {}),
          ...(manifest.rights.consent ? { consentDeclaration: manifest.rights.consent } : {}),
        },
      },
      {
        label: "cawg.training-mining",
        data: {
          entries: {
            "cawg.ai_generative_training": {
              use: trainingConstraint,
              constraint_info:
                manifest.rights.ai_training_policy ||
                `Derived from license=${manifest.rights.license}`,
            },
            "cawg.data_mining": {
              use: trainingConstraint,
            },
          },
        },
      },
      {
        label: "org.continuitychain.manifest",
        data: manifest as unknown as Record<string, unknown>,
      },
    ],
    ingredients: manifest.provenance.parent_assets.map((pid) => ({
      title: pid,
      relationship: "parentOf",
      instance_id: `urn:continuitychain:${pid}`,
    })),
  };
}
