import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canonicalJson, sha256Buffer } from "./crypto.js";
import { utcNowIso } from "./models.js";

export interface TransparencyLogEntry {
  log_index: number;
  timestamp: string;
  asset_id: string;
  event_type: string;
  manifest_sha256: string;
  prev_entry_hash: string;
  entry_hash: string;
}

export interface TransparencyAuditResult {
  valid: boolean;
  total_entries: number;
  head_hash: string;
  merkle_root: string;
  errors: string[];
}

export interface MerkleProofStep {
  position: "left" | "right";
  hash: string;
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

const GENESIS_HASH = "0".repeat(64);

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

export function computeMerkleRootFromEntries(entries: TransparencyLogEntry[]): string {
  if (entries.length === 0) return GENESIS_HASH;
  let level = entries.map((e) => merkleLeafHash(e.entry_hash));
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(merkleNodeHash(level[i], level[i + 1]));
      } else {
        // RFC 6962 odd-node promotion (no duplication to prevent second-preimage ambiguity)
        next.push(level[i]);
      }
    }
    level = next;
  }
  return level[0];
}

export function buildMerkleInclusionProof(
  entries: TransparencyLogEntry[],
  targetIndex: number
): MerkleInclusionProof {
  if (targetIndex < 0 || targetIndex >= entries.length) {
    throw new Error(`Transparency log index out of bounds: ${targetIndex}`);
  }

  let level = entries.map((e) => merkleLeafHash(e.entry_hash));
  const leafHash = level[targetIndex];
  const auditPath: MerkleProofStep[] = [];
  let idx = targetIndex;

  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    if (siblingIdx < level.length) {
      auditPath.push({
        position: isRight ? "left" : "right",
        hash: level[siblingIdx],
      });
    }

    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(merkleNodeHash(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
    idx = Math.floor(idx / 2);
  }

  const merkleRoot = level[0];
  const entry = entries[targetIndex];
  const proof: MerkleInclusionProof = {
    algorithm: "SHA-256-Merkle-RFC6962",
    tree_size: entries.length,
    merkle_root: merkleRoot,
    leaf_index: targetIndex,
    leaf_hash: leafHash,
    entry,
    audit_path: auditPath,
    verified: false,
  };
  proof.verified = verifyMerkleInclusionProof(entry.entry_hash, proof);
  return proof;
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

export class TransparencyLog {
  private readonly logPath: string;
  private entries: TransparencyLogEntry[] = [];

  constructor(registryDir: string) {
    this.logPath = path.join(path.resolve(registryDir), "transparency_log.json");
    this.load();
  }

  private load(): void {
    if (fs.existsSync(this.logPath)) {
      const raw = fs.readFileSync(this.logPath, "utf-8");
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        this.entries = parsed as TransparencyLogEntry[];
      }
    }
  }

  private save(): void {
    fs.writeFileSync(this.logPath, JSON.stringify(this.entries, null, 2), "utf-8");
  }

  private computeEntryHash(payload: Omit<TransparencyLogEntry, "entry_hash">): string {
    return sha256Buffer(Buffer.from(canonicalJson(payload), "utf-8"));
  }

  public append(
    assetId: string,
    eventType: string,
    manifestSha256: string
  ): TransparencyLogEntry {
    const prevHash =
      this.entries.length > 0
        ? this.entries[this.entries.length - 1].entry_hash
        : GENESIS_HASH;
    const base: Omit<TransparencyLogEntry, "entry_hash"> = {
      log_index: this.entries.length,
      timestamp: utcNowIso(),
      asset_id: assetId,
      event_type: eventType,
      manifest_sha256: manifestSha256,
      prev_entry_hash: prevHash,
    };
    const entry: TransparencyLogEntry = {
      ...base,
      entry_hash: this.computeEntryHash(base),
    };
    this.entries.push(entry);
    this.save();
    return entry;
  }

  public getAllEntries(): TransparencyLogEntry[] {
    return [...this.entries];
  }

  public getEntriesForAsset(assetId: string): TransparencyLogEntry[] {
    return this.entries.filter((e) => e.asset_id === assetId);
  }

  public getMerkleRoot(): string {
    return computeMerkleRootFromEntries(this.entries);
  }

  public getMerkleProof(idOrIndex: string | number): AssetMerkleProofResponse {
    if (this.entries.length === 0) {
      throw new Error("Transparency log is empty");
    }

    const raw = String(idOrIndex).trim();
    if (/^\d+$/.test(raw)) {
      const idx = Number(raw);
      const proof = buildMerkleInclusionProof(this.entries, idx);
      return {
        query: raw,
        tree_size: this.entries.length,
        merkle_root: proof.merkle_root,
        proof,
        all_proofs: [proof],
      };
    }

    const matchingIndices = this.entries
      .map((e, i) => (e.asset_id === raw ? i : -1))
      .filter((i) => i !== -1);

    if (matchingIndices.length === 0) {
      throw new Error(`No transparency log entry found for: ${raw}`);
    }

    const allProofs = matchingIndices.map((idx) => buildMerkleInclusionProof(this.entries, idx));
    const latestProof = allProofs[allProofs.length - 1];
    return {
      query: raw,
      tree_size: this.entries.length,
      merkle_root: latestProof.merkle_root,
      proof: latestProof,
      all_proofs: allProofs,
    };
  }

  public verifyChain(): TransparencyAuditResult {
    const errors: string[] = [];
    let expectedPrev = GENESIS_HASH;

    for (let i = 0; i < this.entries.length; i++) {
      const e = this.entries[i];
      if (e.log_index !== i) {
        errors.push(`Entry ${i} has mismatched log_index=${e.log_index}`);
      }
      if (e.prev_entry_hash !== expectedPrev) {
        errors.push(`Entry ${i} (${e.asset_id}) broken prev_entry_hash link`);
      }
      const recomputed = this.computeEntryHash({
        log_index: e.log_index,
        timestamp: e.timestamp,
        asset_id: e.asset_id,
        event_type: e.event_type,
        manifest_sha256: e.manifest_sha256,
        prev_entry_hash: e.prev_entry_hash,
      });
      if (recomputed !== e.entry_hash) {
        errors.push(`Entry ${i} (${e.asset_id}) entry_hash mismatch (tampered log entry)`);
      }
      expectedPrev = e.entry_hash;
    }

    return {
      valid: errors.length === 0,
      total_entries: this.entries.length,
      head_hash:
        this.entries.length > 0
          ? this.entries[this.entries.length - 1].entry_hash
          : GENESIS_HASH,
      merkle_root: this.getMerkleRoot(),
      errors,
    };
  }
}
