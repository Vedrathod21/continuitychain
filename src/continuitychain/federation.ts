import { lookup } from "node:dns/promises";
import net from "node:net";
import { z } from "zod";
import { keyIdFromPublic, loadPublicKey } from "./crypto.js";
import { ContinuityChainEngine, KeyRecord } from "./engine.js";
import { VerificationResult } from "./models.js";

const ExternalKeyRecordSchema = z.object({
  key_id: z.string().min(1),
  algorithm: z.string().default("Ed25519"),
  public_key_pem: z.string().min(1),
  status: z.enum(["active", "rotated", "revoked"]).default("active"),
  created_at: z.string().optional(),
  rotated_at: z.string().optional(),
  revoked_at: z.string().optional(),
  reason: z.string().optional(),
});

export const WellKnownKeysBundleSchema = z.object({
  standard: z.string().default("ContinuityChain"),
  version: z.string().optional(),
  issuer: z.string().optional(),
  active_key_id: z.string().optional(),
  keys: z.array(ExternalKeyRecordSchema).min(1),
});

export type WellKnownKeysBundle = z.infer<typeof WellKnownKeysBundleSchema>;

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map((n) => Number(n));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // Multicast / reserved
    return false;
  }
  if (net.isIPv6(clean)) {
    const norm = clean.toLowerCase();
    if (norm === "::" || norm === "::1") return true;
    if (norm.startsWith("fe80:") || norm.startsWith("fc") || norm.startsWith("fd")) return true;
    return false;
  }
  return true;
}

export async function validateSafeIssuerOrigin(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid issuer URL");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Issuer URL must use https:// or http://");
  }
  const hostname = parsed.hostname.toLowerCase();
  if (
    !hostname ||
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new Error("Loopback and internal hostnames are blocked for federated lookup");
  }
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error("Private or loopback IP addresses are blocked for federated lookup");
    }
    return parsed;
  }

  const resolved = await lookup(hostname, { all: true });
  if (!resolved.length) {
    throw new Error(`Could not resolve host: ${hostname}`);
  }
  for (const addr of resolved) {
    if (isPrivateOrReservedIp(addr.address)) {
      throw new Error("Resolved host points to a private or loopback IP address");
    }
  }
  return parsed;
}

export async function fetchWellKnownKeys(issuerUrl: string): Promise<WellKnownKeysBundle> {
  const safeUrl = await validateSafeIssuerOrigin(issuerUrl);
  const endpoint = `${safeUrl.origin}/.well-known/continuitychain-keys.json`;

  const response = await fetch(endpoint, {
    method: "GET",
    headers: { Accept: "application/json" },
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });

  if (!response.ok) {
    throw new Error(`Federated keyring endpoint returned HTTP ${response.status}`);
  }

  const text = await response.text();
  if (text.length > 512 * 1024) {
    throw new Error("Federated keyring response exceeded 512 KB limit");
  }

  return WellKnownKeysBundleSchema.parse(JSON.parse(text));
}

export function verifyManifestWithWellKnownBundle(
  engine: ContinuityChainEngine,
  rawManifestText: string,
  bundle: WellKnownKeysBundle,
  options?: { fileBuffer?: Buffer; assetHash?: string }
): VerificationResult & {
  federation: {
    issuer: string | null;
    matched_key_id: string | null;
    remote_key_status: KeyRecord["status"] | "missing";
  };
} {
  let keyId: string | undefined;
  try {
    const parsed = JSON.parse(rawManifestText) as { signature?: { public_key_id?: string } };
    keyId = parsed.signature?.public_key_id;
  } catch {
    // let engine.verifyStandaloneManifest report invalid JSON
  }

  const matchedKey = keyId
    ? bundle.keys.find((k) => k.key_id === keyId)
    : bundle.keys.find((k) => k.status === "active") || bundle.keys[0];

  const baseResult = engine.verifyStandaloneManifest(rawManifestText, {
    fileBuffer: options?.fileBuffer,
    assetHash: options?.assetHash,
    publicKeyPem: matchedKey?.public_key_pem,
  });

  const errors = [...baseResult.errors];
  const warnings = [...baseResult.warnings];
  const details = { ...baseResult.details };

  if (!matchedKey) {
    errors.push(
      `Signing key ${keyId || "(none)"} was not found in federated keyring (${bundle.issuer || "external node"}).`
    );
  } else {
    const pub = loadPublicKey(matchedKey.public_key_pem);
    const computedId = keyIdFromPublic(pub);
    details.federated_issuer = bundle.issuer || null;
    details.remote_key_status = matchedKey.status;
    if (computedId !== matchedKey.key_id) {
      errors.push(`Federated key ${matchedKey.key_id} does not match its public key fingerprint.`);
    }
    if (matchedKey.status === "revoked") {
      errors.push(
        `Federated signing key ${matchedKey.key_id} is REVOKED (${matchedKey.reason || "revoked"}).`
      );
    } else if (matchedKey.status === "rotated") {
      warnings.push(`Signed with rotated historical federated key ${matchedKey.key_id}.`);
    }
  }

  const overall_status: VerificationResult["overall_status"] = !baseResult.manifest_valid
    ? "INVALID"
    : errors.length > 0 || !baseResult.hash_match || !baseResult.signature_valid
      ? "FAILED"
      : warnings.length > 0
        ? "VERIFIED_WITH_WARNINGS"
        : "VERIFIED";

  return {
    ...baseResult,
    errors,
    warnings,
    details,
    overall_status,
    federation: {
      issuer: bundle.issuer || null,
      matched_key_id: matchedKey?.key_id ?? null,
      remote_key_status: matchedKey?.status ?? "missing",
    },
  };
}
