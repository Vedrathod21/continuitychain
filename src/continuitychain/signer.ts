import crypto, { KeyObject } from "node:crypto";
import {
  keyIdFromPublic,
  loadPublicKey,
  serializePublicKey,
} from "./crypto.js";
import { validateSafeIssuerOrigin } from "./federation.js";

export interface ManifestSigner {
  readonly algorithm: "Ed25519";
  readonly provider: "local-pem" | "external-kms" | "webhook-kms";
  getKeyId(): string;
  getPublicKeyPem(): string;
  signCanonicalBytes(canonicalPayload: Buffer): Promise<string> | string;
}

export class LocalEd25519Signer implements ManifestSigner {
  public readonly algorithm = "Ed25519" as const;
  public readonly provider = "local-pem" as const;
  private privateKey: KeyObject;
  private publicKey: KeyObject;
  private cachedKeyId: string;
  private cachedPem: string;

  constructor(privateKey: KeyObject, publicKey: KeyObject) {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.cachedKeyId = keyIdFromPublic(publicKey);
    this.cachedPem = serializePublicKey(publicKey);
  }

  public updateKeypair(privateKey: KeyObject, publicKey: KeyObject): void {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
    this.cachedKeyId = keyIdFromPublic(publicKey);
    this.cachedPem = serializePublicKey(publicKey);
  }

  public getKeyId(): string {
    return this.cachedKeyId;
  }

  public getPublicKeyPem(): string {
    return this.cachedPem;
  }

  public signCanonicalBytes(canonicalPayload: Buffer): string {
    return crypto.sign(null, canonicalPayload, this.privateKey).toString("hex");
  }
}

export class CallbackKmsSigner implements ManifestSigner {
  public readonly algorithm = "Ed25519" as const;
  public readonly provider = "external-kms" as const;
  private readonly publicKey: KeyObject;
  private readonly publicKeyPem: string;
  private readonly keyId: string;
  private readonly signFn: (payload: Buffer) => Promise<string> | string;

  constructor(options: {
    publicKeyPem: string;
    sign: (payload: Buffer) => Promise<string> | string;
  }) {
    this.publicKey = loadPublicKey(options.publicKeyPem);
    this.publicKeyPem = serializePublicKey(this.publicKey);
    this.keyId = keyIdFromPublic(this.publicKey);
    this.signFn = options.sign;
  }

  public getKeyId(): string {
    return this.keyId;
  }

  public getPublicKeyPem(): string {
    return this.publicKeyPem;
  }

  public async signCanonicalBytes(canonicalPayload: Buffer): Promise<string> {
    const signatureHex = (await this.signFn(canonicalPayload)).trim();
    const ok = crypto.verify(
      null,
      canonicalPayload,
      this.publicKey,
      Buffer.from(signatureHex, "hex")
    );
    if (!ok) {
      throw new Error("KMS signer returned an Ed25519 signature that failed public key verification");
    }
    return signatureHex;
  }
}

export class HttpKmsSigner implements ManifestSigner {
  public readonly algorithm = "Ed25519" as const;
  public readonly provider = "webhook-kms" as const;
  private readonly endpointUrl: string;
  private readonly authToken?: string;
  private readonly publicKey: KeyObject;
  private readonly publicKeyPem: string;
  private readonly keyId: string;
  private readonly allowUnsafeLocalhost: boolean;

  constructor(options: {
    endpointUrl: string;
    publicKeyPem: string;
    authToken?: string;
    allowUnsafeLocalhost?: boolean;
  }) {
    this.endpointUrl = options.endpointUrl.trim();
    this.authToken = options.authToken?.trim() || undefined;
    this.publicKey = loadPublicKey(options.publicKeyPem);
    this.publicKeyPem = serializePublicKey(this.publicKey);
    this.keyId = keyIdFromPublic(this.publicKey);
    this.allowUnsafeLocalhost = Boolean(options.allowUnsafeLocalhost);
  }

  public getKeyId(): string {
    return this.keyId;
  }

  public getPublicKeyPem(): string {
    return this.publicKeyPem;
  }

  public async signCanonicalBytes(canonicalPayload: Buffer): Promise<string> {
    let targetUrl = this.endpointUrl;
    if (!this.allowUnsafeLocalhost) {
      const safe = await validateSafeIssuerOrigin(this.endpointUrl);
      targetUrl = `${safe.toString().replace(/\/$/, "")}${new URL(this.endpointUrl).pathname}`;
    }

    const res = await fetch(targetUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(this.authToken ? { Authorization: `Bearer ${this.authToken}` } : {}),
      },
      body: JSON.stringify({
        algorithm: "Ed25519",
        key_id: this.keyId,
        payload_base64: canonicalPayload.toString("base64"),
      }),
      signal: AbortSignal.timeout(10000),
    });

    if (!res.ok) {
      throw new Error(`External KMS endpoint returned HTTP ${res.status}`);
    }

    const json = (await res.json()) as { signature_hex?: string; signature?: string };
    const signatureHex = (json.signature_hex || json.signature || "").trim();
    if (!signatureHex) {
      throw new Error("External KMS response missing signature_hex");
    }

    const valid = crypto.verify(
      null,
      canonicalPayload,
      this.publicKey,
      Buffer.from(signatureHex, "hex")
    );
    if (!valid) {
      throw new Error("External KMS returned signature failed Ed25519 verification");
    }
    return signatureHex;
  }
}
