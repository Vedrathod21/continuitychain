import crypto, { KeyObject } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export function sha256Buffer(data: Buffer | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function sha256File(filePath: string): string {
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    throw new Error(`Asset not found: ${filePath}`);
  }
  const data = fs.readFileSync(path.resolve(filePath));
  return sha256Buffer(data);
}

/**
 * Canonical JSON serialization matching Python's:
 * json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const entries: string[] = [];
  for (const key of keys) {
    const val = record[key];
    if (val === undefined) continue;
    entries.push(`${JSON.stringify(key)}:${canonicalJson(val)}`);
  }
  return `{${entries.join(",")}}`;
}

/**
 * Raw JSON canonicalizer that preserves exact numeric lexemes (e.g. `7.0` vs `7`)
 * from files signed by Python's `json.dumps(..., sort_keys=True, separators=(",", ":"))`,
 * optionally excluding the top-level `"signature"` field.
 */
export function canonicalJsonFromRaw(rawText: string, excludeTopLevelSignature = true): string {
  let idx = 0;
  const len = rawText.length;

  function skipWs(): void {
    while (idx < len && /\s/.test(rawText[idx])) idx++;
  }

  function parseString(): string {
    const start = idx;
    idx++; // skip opening quote
    while (idx < len) {
      const ch = rawText[idx];
      if (ch === "\\") {
        idx += 2;
      } else if (ch === '"') {
        idx++;
        return rawText.slice(start, idx);
      } else {
        idx++;
      }
    }
    throw new Error("Unterminated JSON string");
  }

  function parsePrimitive(): string {
    const start = idx;
    while (idx < len && !/[\s,\]}]/.test(rawText[idx])) {
      idx++;
    }
    return rawText.slice(start, idx);
  }

  function parseValue(isRoot = false): string {
    skipWs();
    if (idx >= len) throw new Error("Unexpected end of JSON");
    const ch = rawText[idx];
    if (ch === '"') {
      // Decode & re-encode string to normalize any \uXXXX vs UTF-8 differences while matching ensure_ascii=False
      const rawStr = parseString();
      return JSON.stringify(JSON.parse(rawStr));
    }
    if (ch === "{") {
      idx++; // skip {
      skipWs();
      const props: Array<[string, string]> = [];
      if (rawText[idx] === "}") {
        idx++;
        return "{}";
      }
      while (idx < len) {
        skipWs();
        const keyRaw = parseString();
        const keyDecoded = JSON.parse(keyRaw) as string;
        skipWs();
        if (rawText[idx] !== ":") throw new Error("Expected ':' in JSON object");
        idx++;
        const valCanonical = parseValue(false);
        if (!(isRoot && excludeTopLevelSignature && keyDecoded === "signature")) {
          if (valCanonical !== "null") {
            props.push([keyDecoded, valCanonical]);
          }
        }
        skipWs();
        if (rawText[idx] === ",") {
          idx++;
        } else if (rawText[idx] === "}") {
          idx++;
          break;
        } else {
          throw new Error("Expected ',' or '}' in JSON object");
        }
      }
      props.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
      return `{${props.map(([k, v]) => `${JSON.stringify(k)}:${v}`).join(",")}}`;
    }
    if (ch === "[") {
      idx++; // skip [
      skipWs();
      const items: string[] = [];
      if (rawText[idx] === "]") {
        idx++;
        return "[]";
      }
      while (idx < len) {
        items.push(parseValue(false));
        skipWs();
        if (rawText[idx] === ",") {
          idx++;
        } else if (rawText[idx] === "]") {
          idx++;
          break;
        } else {
          throw new Error("Expected ',' or ']' in JSON array");
        }
      }
      return `[${items.join(",")}]`;
    }
    return parsePrimitive();
  }

  return parseValue(true);
}

export function sha256JsonCanonical(obj: Record<string, unknown>): string {
  return sha256Buffer(Buffer.from(canonicalJson(obj), "utf-8"));
}

export function generateKeypair(): { privateKey: KeyObject; publicKey: KeyObject } {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  return { privateKey, publicKey };
}

export function serializePrivateKey(privateKey: KeyObject): string {
  return privateKey.export({ type: "pkcs8", format: "pem" }).toString();
}

export function serializePublicKey(publicKey: KeyObject): string {
  return publicKey.export({ type: "spki", format: "pem" }).toString();
}

export function loadPrivateKey(pemData: string | Buffer): KeyObject {
  return crypto.createPrivateKey(pemData);
}

export function loadPublicKey(pemData: string | Buffer): KeyObject {
  return crypto.createPublicKey(pemData);
}

export function publicKeyFingerprint(publicKey: KeyObject): string {
  const spki = publicKey.export({ type: "spki", format: "der" });
  const raw = spki.subarray(spki.length - 32);
  return sha256Buffer(raw);
}

export function keyIdFromPublic(publicKey: KeyObject): string {
  const fp = publicKeyFingerprint(publicKey);
  return `key-${fp.slice(0, 16)}`;
}

export function signManifest(
  manifestWithoutSig: Record<string, unknown>,
  privateKey: KeyObject
): string {
  const payload = Buffer.from(canonicalJson(manifestWithoutSig), "utf-8");
  const signature = crypto.sign(null, payload, privateKey);
  return signature.toString("hex");
}

export function verifySignature(
  manifestWithoutSig: Record<string, unknown>,
  signatureHex: string,
  publicKey: KeyObject,
  rawManifestText?: string
): boolean {
  try {
    const sigBuf = Buffer.from(signatureHex, "hex");
    if (sigBuf.length !== 64) return false;

    const payload = Buffer.from(canonicalJson(manifestWithoutSig), "utf-8");
    if (crypto.verify(null, payload, publicKey, sigBuf)) {
      return true;
    }

    if (rawManifestText) {
      const rawPayload = Buffer.from(canonicalJsonFromRaw(rawManifestText, true), "utf-8");
      if (crypto.verify(null, rawPayload, publicKey, sigBuf)) {
        return true;
      }
    }

    return false;
  } catch {
    return false;
  }
}

export function generateSaltHex(byteLength = 32): string {
  return crypto.randomBytes(byteLength).toString("hex");
}

export function createPromptCommitment(prompt: string, saltHex?: string): {
  algorithm: "HMAC-SHA256";
  commitment: string;
  salt: string;
} {
  const salt = saltHex || generateSaltHex(32);
  const commitment = crypto
    .createHmac("sha256", Buffer.from(salt, "hex"))
    .update(prompt, "utf-8")
    .digest("hex");
  return {
    algorithm: "HMAC-SHA256",
    commitment,
    salt,
  };
}

export function verifyPromptCommitment(
  prompt: string,
  saltHex: string,
  expectedCommitmentHex: string
): boolean {
  try {
    if (!/^[0-9a-fA-F]{64}$/.test(saltHex) || !/^[0-9a-fA-F]{64}$/.test(expectedCommitmentHex)) {
      return false;
    }
    const actual = crypto
      .createHmac("sha256", Buffer.from(saltHex, "hex"))
      .update(prompt, "utf-8")
      .digest();
    const expected = Buffer.from(expectedCommitmentHex, "hex");
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

