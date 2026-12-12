import crypto from "node:crypto";
import { validateSafeIssuerOrigin } from "./federation.js";
import { utcNowIso } from "./models.js";

export interface Rfc3161TimestampRecord {
  tsa_url: string;
  digest_sha256: string;
  nonce_hex: string;
  pki_status: number;
  status_name: string;
  has_token: boolean;
  token_sha256: string | null;
  gen_time: string | null;
  request_der_base64: string;
  response_der_base64: string;
  obtained_at: string;
}

const SHA256_OID_DER = Buffer.from("0609608648016503040201", "hex"); // 2.16.840.1.101.3.4.2.1
const ASN1_NULL = Buffer.from([0x05, 0x00]);

function encodeDerLength(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(content.length), content]);
}

function derInteger(buf: Buffer): Buffer {
  // Prepend 0x00 if MSB is set so DER integer stays positive
  const padded = buf[0] & 0x80 ? Buffer.concat([Buffer.from([0x00]), buf]) : buf;
  return derTag(0x02, padded);
}

export function buildRfc3161Request(
  digestHex: string,
  nonceHex?: string
): { der: Buffer; nonceHex: string } {
  const cleanDigest = digestHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanDigest)) {
    throw new Error("RFC 3161 TimeStampReq requires a valid 64-char SHA-256 hex digest");
  }

  const nonceBuf = nonceHex
    ? Buffer.from(nonceHex, "hex")
    : crypto.randomBytes(8);
  const effectiveNonceHex = nonceBuf.toString("hex");

  const versionDer = derInteger(Buffer.from([0x01]));
  const algIdDer = derTag(0x30, Buffer.concat([SHA256_OID_DER, ASN1_NULL]));
  const digestDer = derTag(0x04, Buffer.from(cleanDigest, "hex"));
  const messageImprintDer = derTag(0x30, Buffer.concat([algIdDer, digestDer]));
  const nonceDer = derInteger(nonceBuf);
  const certReqDer = derTag(0x01, Buffer.from([0xff]));

  const reqDer = derTag(
    0x30,
    Buffer.concat([versionDer, messageImprintDer, nonceDer, certReqDer])
  );

  return { der: reqDer, nonceHex: effectiveNonceHex };
}

function readDerElement(
  buf: Buffer,
  offset: number
): { tag: number; contentStart: number; contentEnd: number; nextOffset: number } | null {
  if (offset + 2 > buf.length) return null;
  const tag = buf[offset];
  const lenByte = buf[offset + 1];
  let len = 0;
  let headerLen = 2;

  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const octets = lenByte & 0x7f;
    if (octets === 0 || octets > 4 || offset + 2 + octets > buf.length) {
      return null;
    }
    headerLen = 2 + octets;
    for (let i = 0; i < octets; i++) {
      len = (len << 8) | buf[offset + 2 + i];
    }
  }

  const contentStart = offset + headerLen;
  const contentEnd = contentStart + len;
  if (contentEnd > buf.length) return null;
  return { tag, contentStart, contentEnd, nextOffset: contentEnd };
}

const PKI_STATUS_NAMES: Record<number, string> = {
  0: "granted",
  1: "grantedWithMods",
  2: "rejection",
  3: "waiting",
  4: "revocationWarning",
  5: "revocationNotification",
};

function scanGeneralizedTime(buf: Buffer): string | null {
  const text = buf.toString("latin1");
  const match = text.match(/\x18[\x0f-\x19](20\d{12}(?:\.\d+)?Z)/);
  return match ? match[1] : null;
}

export function parseRfc3161Response(der: Buffer): {
  pki_status: number;
  status_name: string;
  has_token: boolean;
  token_sha256: string | null;
  gen_time: string | null;
} {
  const outer = readDerElement(der, 0);
  if (!outer || outer.tag !== 0x30) {
    throw new Error("Invalid RFC 3161 TimeStampResp: missing outer SEQUENCE");
  }

  const statusInfo = readDerElement(der, outer.contentStart);
  if (!statusInfo || statusInfo.tag !== 0x30) {
    throw new Error("Invalid RFC 3161 TimeStampResp: missing PKIStatusInfo");
  }

  const pkiStatusEl = readDerElement(der, statusInfo.contentStart);
  if (!pkiStatusEl || pkiStatusEl.tag !== 0x02) {
    throw new Error("Invalid RFC 3161 TimeStampResp: missing PKIStatus integer");
  }

  let pkiStatus = 0;
  for (let i = pkiStatusEl.contentStart; i < pkiStatusEl.contentEnd; i++) {
    pkiStatus = (pkiStatus << 8) | der[i];
  }

  const tokenEl =
    statusInfo.nextOffset < outer.contentEnd
      ? readDerElement(der, statusInfo.nextOffset)
      : null;

  const hasToken = Boolean(tokenEl && tokenEl.tag === 0x30);
  const tokenBytes = hasToken && tokenEl ? der.subarray(tokenEl.contentStart - 2, tokenEl.contentEnd) : null;

  return {
    pki_status: pkiStatus,
    status_name: PKI_STATUS_NAMES[pkiStatus] || `unknown(${pkiStatus})`,
    has_token: hasToken,
    token_sha256: tokenBytes ? crypto.createHash("sha256").update(tokenBytes).digest("hex") : null,
    gen_time: scanGeneralizedTime(der),
  };
}

export function buildSyntheticRfc3161GrantResponse(genTime?: string): Buffer {
  const statusDer = derTag(0x30, derInteger(Buffer.from([0x00])));
  const stamp =
    genTime ||
    new Date().toISOString().replace(/[-:T]/g, "").replace(/\.\d+Z$/, "Z");
  const genTimeDer = derTag(0x18, Buffer.from(stamp, "ascii"));
  const tstInfoStub = derTag(0x30, genTimeDer);
  const contentInfo = derTag(0x30, tstInfoStub);
  return derTag(0x30, Buffer.concat([statusDer, contentInfo]));
}

export async function requestRfc3161Timestamp(
  digestHex: string,
  tsaUrl: string,
  options?: { allowUnsafeLocalhost?: boolean; timeoutMs?: number }
): Promise<Rfc3161TimestampRecord> {
  const rawUrl = tsaUrl.trim();
  if (!rawUrl) {
    throw new Error("TSA URL is required");
  }
  const parsed = new URL(rawUrl);
  if (!options?.allowUnsafeLocalhost) {
    await validateSafeIssuerOrigin(rawUrl);
  } else if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Unsupported TSA protocol");
  }

  const { der, nonceHex } = buildRfc3161Request(digestHex);
  const res = await fetch(parsed.toString(), {
    method: "POST",
    headers: {
      "Content-Type": "application/timestamp-query",
      Accept: "application/timestamp-reply",
    },
    body: new Uint8Array(der),
    signal: AbortSignal.timeout(options?.timeoutMs ?? 10000),
  });

  if (!res.ok) {
    throw new Error(`RFC 3161 TSA server returned HTTP ${res.status}`);
  }

  const respDer = Buffer.from(await res.arrayBuffer());
  const parsedResp = parseRfc3161Response(respDer);

  if (parsedResp.pki_status !== 0 && parsedResp.pki_status !== 1) {
    throw new Error(`TSA rejected timestamp request (status=${parsedResp.status_name})`);
  }

  return {
    tsa_url: parsed.toString(),
    digest_sha256: digestHex.trim().toLowerCase(),
    nonce_hex: nonceHex,
    pki_status: parsedResp.pki_status,
    status_name: parsedResp.status_name,
    has_token: parsedResp.has_token,
    token_sha256: parsedResp.token_sha256,
    gen_time: parsedResp.gen_time,
    request_der_base64: der.toString("base64"),
    response_der_base64: respDer.toString("base64"),
    obtained_at: utcNowIso(),
  };
}
