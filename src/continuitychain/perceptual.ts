import zlib from "node:zlib";
import { isPngBuffer } from "./metadata.js";

const MAX_PNG_DIM = 16384;
const MAX_DECODED_BYTES = 64 * 1024 * 1024;

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

function channelsForColorType(colorType: number): number {
  switch (colorType) {
    case 0:
      return 1; // Grayscale
    case 2:
      return 3; // RGB
    case 4:
      return 2; // Grayscale + Alpha
    case 6:
      return 4; // RGBA
    default:
      return 0; // Palette/unsupported for direct pixel dHash
  }
}

/**
 * Pure-TypeScript PNG perceptual difference hash (dHash-64, 16 hex chars).
 * Decodes non-interlaced 8-bit Grayscale/RGB/GA/RGBA PNG scanlines and computes
 * horizontal luminance gradient comparisons across a 9x8 grid.
 * Returns null gracefully when input is not a supported/decodable PNG.
 */
export function computePngDHash(buffer: Buffer): string | null {
  try {
    if (!isPngBuffer(buffer)) return null;

    let width = 0;
    let height = 0;
    let bitDepth = 0;
    let colorType = 0;
    let interlace = 0;
    const idatParts: Buffer[] = [];

    let offset = 8;
    while (offset + 12 <= buffer.length) {
      const length = buffer.readUInt32BE(offset);
      const type = buffer.toString("ascii", offset + 4, offset + 8);
      const dataStart = offset + 8;
      const dataEnd = dataStart + length;
      if (dataEnd + 4 > buffer.length) break;

      if (type === "IHDR" && length >= 13) {
        width = buffer.readUInt32BE(dataStart);
        height = buffer.readUInt32BE(dataStart + 4);
        bitDepth = buffer[dataStart + 8];
        colorType = buffer[dataStart + 9];
        interlace = buffer[dataStart + 12];
      } else if (type === "IDAT") {
        idatParts.push(buffer.subarray(dataStart, dataEnd));
      } else if (type === "IEND") {
        break;
      }
      offset = dataEnd + 4;
    }

    const channels = channelsForColorType(colorType);
    if (
      width <= 0 ||
      height <= 0 ||
      width > MAX_PNG_DIM ||
      height > MAX_PNG_DIM ||
      bitDepth !== 8 ||
      channels === 0 ||
      interlace !== 0 ||
      idatParts.length === 0
    ) {
      return null;
    }

    const stride = width * channels;
    const expectedRawBytes = height * (1 + stride);
    if (expectedRawBytes > MAX_DECODED_BYTES) {
      return null;
    }

    const inflated = zlib.inflateSync(Buffer.concat(idatParts), {
      maxOutputLength: expectedRawBytes + 1024,
    });
    if (inflated.length < expectedRawBytes) {
      return null;
    }

    const pixels = Buffer.allocUnsafe(height * stride);
    for (let y = 0; y < height; y++) {
      const rowIn = y * (1 + stride);
      const filterType = inflated[rowIn];
      const rowOut = y * stride;
      const prevRowOut = (y - 1) * stride;

      for (let x = 0; x < stride; x++) {
        const rawByte = inflated[rowIn + 1 + x];
        const left = x >= channels ? pixels[rowOut + x - channels] : 0;
        const up = y > 0 ? pixels[prevRowOut + x] : 0;
        const upLeft = y > 0 && x >= channels ? pixels[prevRowOut + x - channels] : 0;

        let val: number;
        switch (filterType) {
          case 0:
            val = rawByte;
            break;
          case 1:
            val = (rawByte + left) & 0xff;
            break;
          case 2:
            val = (rawByte + up) & 0xff;
            break;
          case 3:
            val = (rawByte + ((left + up) >> 1)) & 0xff;
            break;
          case 4:
            val = (rawByte + paethPredictor(left, up, upLeft)) & 0xff;
            break;
          default:
            return null;
        }
        pixels[rowOut + x] = val;
      }
    }

    // Downsample to 9x8 luminance grid
    const gridW = 9;
    const gridH = 8;
    const lumaGrid: number[] = [];
    for (let gy = 0; gy < gridH; gy++) {
      const py = Math.min(height - 1, Math.floor(((gy + 0.5) * height) / gridH));
      for (let gx = 0; gx < gridW; gx++) {
        const px = Math.min(width - 1, Math.floor(((gx + 0.5) * width) / gridW));
        const idx = (py * width + px) * channels;
        let luma: number;
        if (channels === 1 || channels === 2) {
          luma = pixels[idx];
        } else {
          luma = 0.299 * pixels[idx] + 0.587 * pixels[idx + 1] + 0.114 * pixels[idx + 2];
        }
        lumaGrid.push(luma);
      }
    }

    // Build 64-bit dHash
    let bits = 0n;
    for (let y = 0; y < gridH; y++) {
      for (let x = 0; x < 8; x++) {
        const left = lumaGrid[y * gridW + x];
        const right = lumaGrid[y * gridW + x + 1];
        bits = (bits << 1n) | (left < right ? 1n : 0n);
      }
    }
    return bits.toString(16).padStart(16, "0");
  } catch {
    return null;
  }
}

export function hammingDistanceHex(hashA: string, hashB: string): number {
  const aClean = hashA.trim().toLowerCase();
  const bClean = hashB.trim().toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(aClean) || !/^[0-9a-f]{16}$/.test(bClean)) {
    throw new Error("Both perceptual dHashes must be 16-character hex strings");
  }
  let xor = BigInt(`0x${aClean}`) ^ BigInt(`0x${bClean}`);
  let dist = 0;
  while (xor > 0n) {
    dist += Number(xor & 1n);
    xor >>= 1n;
  }
  return dist;
}

export function similarityPercentFromDistance(distance: number): number {
  const clamped = Math.max(0, Math.min(64, distance));
  return Math.round(((64 - clamped) / 64) * 1000) / 10;
}
