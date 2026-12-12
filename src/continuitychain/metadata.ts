import zlib from "node:zlib";
import { sha256Buffer } from "./crypto.js";

export const PNG_MANIFEST_CHUNK_KEY = "continuitychain:manifest";

export interface ExtractedAiMetadata {
  container?: "png" | "mp4" | "unknown";
  source: "comfyui" | "a1111" | "png-text" | "mp4-atom" | "mp4-xmp" | "none";
  model: string | null;
  loras: string[];
  prompt: string | null;
  negative_prompt: string | null;
  generation_settings: Record<string, unknown>;
  raw_keys: string[];
  embedded_manifest?: string | null;
  stripped_sha256?: string | null;
  mp4_atoms?: Record<string, string>;
}

const PNG_SIGNATURE = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const MP4_XMP_UUID = Buffer.from("be7acfcb97a942e89c71999491e3afac", "hex");

// Standard IEEE 802.3 CRC-32 table used by PNG chunk specification
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

export function pngCrc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function isPngBuffer(buffer: Buffer): boolean {
  return buffer.length >= 8 && buffer.subarray(0, 8).equals(PNG_SIGNATURE);
}

export function isMp4Buffer(buffer: Buffer): boolean {
  if (buffer.length < 12) return false;
  const boxType = buffer.toString("ascii", 4, 8);
  if (boxType === "ftyp") return true;
  if (boxType === "moov" || boxType === "wide" || boxType === "mdat") return true;
  return false;
}

function buildPngChunk(type: string, data: Buffer): Buffer {
  const lengthBuf = Buffer.alloc(4);
  lengthBuf.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, "ascii");
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(pngCrc32(crcInput), 0);
  return Buffer.concat([lengthBuf, typeBuf, data, crcBuf]);
}

function buildITXtChunk(keyword: string, text: string): Buffer {
  const data = Buffer.concat([
    Buffer.from(keyword, "latin1"),
    Buffer.from([0, 0, 0, 0, 0]),
    Buffer.from(text, "utf8"),
  ]);
  return buildPngChunk("iTXt", data);
}

function parseChunkKeyword(type: string, chunkData: Buffer): string | null {
  if (type !== "tEXt" && type !== "iTXt" && type !== "zTXt") return null;
  const sep = chunkData.indexOf(0);
  if (sep <= 0) return null;
  return chunkData.toString("latin1", 0, sep);
}

export function stripContinuityChainPngChunks(buffer: Buffer): Buffer {
  if (!isPngBuffer(buffer)) {
    throw new Error("Input buffer is not a valid PNG");
  }
  const chunks: Buffer[] = [PNG_SIGNATURE];
  let offset = 8;
  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString("ascii", offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const chunkEnd = dataEnd + 4;
    if (chunkEnd > buffer.length) break;

    const chunkData = buffer.subarray(dataStart, dataEnd);
    const key = parseChunkKeyword(type, chunkData);
    if (key !== PNG_MANIFEST_CHUNK_KEY) {
      chunks.push(buffer.subarray(offset, chunkEnd));
    }

    offset = chunkEnd;
    if (type === "IEND") break;
  }
  return Buffer.concat(chunks);
}

export function embedManifestIntoPng(pngBuffer: Buffer, manifestJson: string): Buffer {
  if (!isPngBuffer(pngBuffer)) {
    throw new Error("Asset is not a valid PNG image");
  }
  const outChunks: Buffer[] = [PNG_SIGNATURE];
  const manifestChunk = buildITXtChunk(PNG_MANIFEST_CHUNK_KEY, manifestJson);
  let inserted = false;

  let offset = 8;
  while (offset + 12 <= pngBuffer.length) {
    const length = pngBuffer.readUInt32BE(offset);
    const type = pngBuffer.toString("ascii", offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const chunkEnd = dataEnd + 4;
    if (chunkEnd > pngBuffer.length) {
      throw new Error("Corrupt or truncated PNG chunk stream");
    }

    const chunkData = pngBuffer.subarray(dataStart, dataEnd);
    const key = parseChunkKeyword(type, chunkData);
    if (key === PNG_MANIFEST_CHUNK_KEY) {
      offset = chunkEnd;
      continue;
    }

    if (type === "IEND" && !inserted) {
      outChunks.push(manifestChunk);
      inserted = true;
    }

    outChunks.push(pngBuffer.subarray(offset, chunkEnd));
    offset = chunkEnd;
    if (type === "IEND") break;
  }

  if (!inserted) {
    throw new Error("PNG is missing IEND terminator chunk");
  }

  return Buffer.concat(outChunks);
}

export function extractEmbeddedManifestFromPng(buffer: Buffer): {
  manifestRaw: string;
  strippedBuffer: Buffer;
  strippedSha256: string;
} | null {
  if (!isPngBuffer(buffer)) return null;
  const chunks = extractPngTextChunks(buffer);
  const manifestRaw = chunks[PNG_MANIFEST_CHUNK_KEY];
  if (!manifestRaw) return null;
  const strippedBuffer = stripContinuityChainPngChunks(buffer);
  return {
    manifestRaw,
    strippedBuffer,
    strippedSha256: sha256Buffer(strippedBuffer),
  };
}

export function extractPngTextChunks(buffer: Buffer): Record<string, string> {
  const result: Record<string, string> = {};
  if (!isPngBuffer(buffer)) {
    return result;
  }

  let offset = 8;
  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.toString("ascii", offset + 4, offset + 8);
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > buffer.length) break;

    const chunkData = buffer.subarray(dataStart, dataEnd);
    if (type === "tEXt") {
      const sep = chunkData.indexOf(0);
      if (sep > 0) {
        const key = chunkData.toString("latin1", 0, sep);
        const val = chunkData.toString("utf8", sep + 1);
        result[key] = val;
      }
    } else if (type === "zTXt") {
      const sep = chunkData.indexOf(0);
      if (sep > 0 && sep + 2 <= chunkData.length) {
        const key = chunkData.toString("latin1", 0, sep);
        const method = chunkData[sep + 1];
        if (method === 0) {
          try {
            result[key] = zlib.inflateSync(chunkData.subarray(sep + 2)).toString("utf8");
          } catch {
            // ignore corrupt compressed chunk
          }
        }
      }
    } else if (type === "iTXt") {
      const sep = chunkData.indexOf(0);
      if (sep > 0 && sep + 3 <= chunkData.length) {
        const key = chunkData.toString("utf8", 0, sep);
        const compFlag = chunkData[sep + 1];
        const compMethod = chunkData[sep + 2];
        let pos = sep + 3;
        const langEnd = chunkData.indexOf(0, pos);
        if (langEnd !== -1) {
          pos = langEnd + 1;
          const transEnd = chunkData.indexOf(0, pos);
          if (transEnd !== -1) {
            pos = transEnd + 1;
            const payload = chunkData.subarray(pos);
            if (compFlag === 1 && compMethod === 0) {
              try {
                result[key] = zlib.inflateSync(payload).toString("utf8");
              } catch {
                // ignore corrupt compressed chunk
              }
            } else {
              result[key] = payload.toString("utf8");
            }
          }
        }
      }
    }

    if (type === "IEND") break;
    offset = dataEnd + 4;
  }

  return result;
}

function parseComfyUiPromptGraph(promptJsonText: string): Partial<ExtractedAiMetadata> | null {
  let graph: Record<string, { class_type?: string; inputs?: Record<string, unknown> }>;
  try {
    const parsed = JSON.parse(promptJsonText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const candidate =
      (parsed as { prompt?: unknown }).prompt && typeof (parsed as { prompt?: unknown }).prompt === "object"
        ? (parsed as { prompt: Record<string, { class_type?: string; inputs?: Record<string, unknown> }> }).prompt
        : (parsed as Record<string, { class_type?: string; inputs?: Record<string, unknown> }>);
    const hasNodes = Object.values(candidate).some(
      (n) => n && typeof n === "object" && typeof (n as { class_type?: unknown }).class_type === "string"
    );
    if (!hasNodes) return null;
    graph = candidate;
  } catch {
    return null;
  }

  let model: string | null = null;
  const loras = new Set<string>();
  const settings: Record<string, unknown> = {};
  const textPrompts: Array<{ nodeId: string; text: string }> = [];
  let positiveRef: string | null = null;
  let negativeRef: string | null = null;

  for (const [nodeId, node] of Object.entries(graph)) {
    if (!node || typeof node !== "object") continue;
    const cls = String(node.class_type || "");
    const inputs = node.inputs || {};

    if (!model && (cls.includes("CheckpointLoader") || cls.includes("UNETLoader"))) {
      const ckpt = inputs.ckpt_name || inputs.unet_name;
      if (typeof ckpt === "string" && ckpt.trim()) model = ckpt.trim();
    }

    if (cls.includes("LoraLoader")) {
      const ln = inputs.lora_name;
      if (typeof ln === "string" && ln.trim()) loras.add(ln.trim());
    }

    if (cls.includes("KSampler")) {
      if (inputs.seed !== undefined) settings.seed = inputs.seed;
      if (inputs.noise_seed !== undefined && settings.seed === undefined) {
        settings.seed = inputs.noise_seed;
      }
      if (inputs.steps !== undefined) settings.steps = inputs.steps;
      if (inputs.cfg !== undefined) settings.cfg_scale = inputs.cfg;
      if (inputs.sampler_name !== undefined) settings.sampler = inputs.sampler_name;
      if (inputs.scheduler !== undefined) settings.scheduler = inputs.scheduler;
      if (Array.isArray(inputs.positive) && inputs.positive.length > 0) {
        positiveRef = String(inputs.positive[0]);
      }
      if (Array.isArray(inputs.negative) && inputs.negative.length > 0) {
        negativeRef = String(inputs.negative[0]);
      }
    }

    if (cls.includes("CLIPTextEncode") && typeof inputs.text === "string" && inputs.text.trim()) {
      textPrompts.push({ nodeId, text: inputs.text.trim() });
    }
  }

  const positive =
    (positiveRef ? textPrompts.find((p) => p.nodeId === positiveRef)?.text : null) ??
    textPrompts[0]?.text ??
    null;
  const negative =
    (negativeRef ? textPrompts.find((p) => p.nodeId === negativeRef)?.text : null) ??
    (textPrompts.length > 1 ? textPrompts[1].text : null);

  return {
    source: "comfyui",
    model,
    loras: Array.from(loras),
    prompt: positive,
    negative_prompt: negative,
    generation_settings: settings,
  };
}

function parseA1111Parameters(text: string): Partial<ExtractedAiMetadata> | null {
  if (!text.includes("Steps:")) return null;
  const lines = text.split(/\r?\n/);
  const paramsLineIndex = lines.findIndex((l) => l.includes("Steps:"));
  if (paramsLineIndex === -1) return null;

  const beforeParams = lines.slice(0, paramsLineIndex).join("\n");
  const negSplit = beforeParams.split(/\nNegative prompt:\s*/i);
  const prompt = negSplit[0]?.trim() || null;
  const negative_prompt = negSplit[1]?.trim() || null;
  const paramsStr = lines.slice(paramsLineIndex).join(" ");

  const settings: Record<string, unknown> = {};
  let model: string | null = null;
  const loras: string[] = [];

  const kvPairs = paramsStr.split(",").map((s) => s.trim());
  for (const pair of kvPairs) {
    const idx = pair.indexOf(":");
    if (idx === -1) continue;
    const key = pair.slice(0, idx).trim();
    const val = pair.slice(idx + 1).trim();
    if (key === "Steps") settings.steps = Number(val) || val;
    else if (key === "Sampler") settings.sampler = val;
    else if (key === "CFG scale") settings.cfg_scale = Number(val) || val;
    else if (key === "Seed") settings.seed = Number(val) || val;
    else if (key === "Size") settings.resolution = val;
    else if (key === "Model") model = val;
    else if (key === "Lora hashes") {
      for (const item of val.replace(/^"|"$/g, "").split(",")) {
        const name = item.split(":")[0]?.trim();
        if (name) loras.push(name);
      }
    }
  }

  return {
    source: "a1111",
    model,
    loras,
    prompt,
    negative_prompt,
    generation_settings: settings,
  };
}

export function extractAiMetadataFromPng(buffer: Buffer): ExtractedAiMetadata {
  const chunks = extractPngTextChunks(buffer);
  const raw_keys = Object.keys(chunks);
  const embedded = extractEmbeddedManifestFromPng(buffer);

  if (chunks.prompt) {
    const comfy = parseComfyUiPromptGraph(chunks.prompt);
    if (comfy) {
      return {
        container: "png",
        source: "comfyui",
        model: comfy.model ?? null,
        loras: comfy.loras ?? [],
        prompt: comfy.prompt ?? null,
        negative_prompt: comfy.negative_prompt ?? null,
        generation_settings: comfy.generation_settings ?? {},
        raw_keys,
        embedded_manifest: embedded?.manifestRaw ?? null,
        stripped_sha256: embedded?.strippedSha256 ?? null,
      };
    }
  }

  if (chunks.parameters) {
    const a1111 = parseA1111Parameters(chunks.parameters);
    if (a1111) {
      return {
        container: "png",
        source: "a1111",
        model: a1111.model ?? null,
        loras: a1111.loras ?? [],
        prompt: a1111.prompt ?? null,
        negative_prompt: a1111.negative_prompt ?? null,
        generation_settings: a1111.generation_settings ?? {},
        raw_keys,
        embedded_manifest: embedded?.manifestRaw ?? null,
        stripped_sha256: embedded?.strippedSha256 ?? null,
      };
    }
  }

  return {
    container: isPngBuffer(buffer) ? "png" : "unknown",
    source: raw_keys.length > 0 ? "png-text" : "none",
    model: null,
    loras: [],
    prompt: null,
    negative_prompt: null,
    generation_settings: {},
    raw_keys,
    embedded_manifest: embedded?.manifestRaw ?? null,
    stripped_sha256: embedded?.strippedSha256 ?? null,
  };
}

interface Mp4Box {
  type: string;
  start: number;
  headerSize: number;
  end: number;
}

function readMp4BoxHeader(buf: Buffer, offset: number, limit: number): Mp4Box | null {
  if (offset + 8 > limit) return null;
  const size32 = buf.readUInt32BE(offset);
  const type = buf.toString("latin1", offset + 4, offset + 8);
  let headerSize = 8;
  let totalSize = size32;

  if (size32 === 1) {
    if (offset + 16 > limit) return null;
    const big = buf.readBigUInt64BE(offset + 8);
    totalSize = Number(big);
    headerSize = 16;
  } else if (size32 === 0) {
    totalSize = limit - offset;
  }

  if (totalSize < headerSize || offset + totalSize > limit) {
    return null;
  }
  return {
    type,
    start: offset,
    headerSize,
    end: offset + totalSize,
  };
}

function decodeIlstItemValue(buf: Buffer, itemStart: number, itemEnd: number): {
  key?: string;
  value?: string;
} {
  let offset = itemStart;
  let mean = "";
  let name = "";
  let dataText: string | undefined;

  while (offset + 8 <= itemEnd) {
    const child = readMp4BoxHeader(buf, offset, itemEnd);
    if (!child) break;
    const payload = buf.subarray(child.start + child.headerSize, child.end);

    if (child.type === "mean" && payload.length > 4) {
      mean = payload.subarray(4).toString("utf8");
    } else if (child.type === "name" && payload.length > 4) {
      name = payload.subarray(4).toString("utf8");
    } else if (child.type === "data" && payload.length > 8) {
      const dataType = payload.readUInt32BE(0) & 0x00ffffff;
      const body = payload.subarray(8);
      if (dataType === 1 || dataType === 0) {
        dataText = body.toString("utf8");
      } else if (dataType === 2) {
        dataText = body.toString("utf16le");
      }
    }
    offset = child.end;
  }

  const key = mean && name ? `${mean}:${name}` : name || undefined;
  return { key, value: dataText };
}

function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function extractXmlTagText(xml: string, tag: string): string | null {
  const escaped = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`<${escaped}(?:\\s[^>]*)?>([\\s\\S]*?)</${escaped}>`, "i");
  const m = xml.match(re);
  if (!m) return null;
  const inner = m[1].replace(/<[^>]+>/g, " ").trim();
  return inner ? decodeXmlEntities(inner) : null;
}

export function extractMp4MetadataAtoms(buffer: Buffer): {
  atoms: Record<string, string>;
  xmpXml: string | null;
} {
  const atoms: Record<string, string> = {};
  let xmpXml: string | null = null;
  if (!isMp4Buffer(buffer)) {
    return { atoms, xmpXml };
  }

  const CONTAINER_TYPES = new Set(["moov", "udta", "trak", "mdia", "minf", "stbl"]);

  function walk(start: number, end: number): void {
    let offset = start;
    while (offset + 8 <= end) {
      const box = readMp4BoxHeader(buffer, offset, end);
      if (!box) break;
      const dataStart = box.start + box.headerSize;

      if (CONTAINER_TYPES.has(box.type)) {
        walk(dataStart, box.end);
      } else if (box.type === "meta") {
        // ISO 14496-12 meta is a FullBox (4 bytes version/flags); QuickTime meta sometimes omits flags
        const withFlags = dataStart + 4;
        const firstChildAtFlags = readMp4BoxHeader(buffer, withFlags, box.end);
        const firstChildDirect = readMp4BoxHeader(buffer, dataStart, box.end);
        if (firstChildAtFlags && /^[a-zA-Z0-9\xA9\- ]{4}$/.test(firstChildAtFlags.type)) {
          walk(withFlags, box.end);
        } else if (firstChildDirect) {
          walk(dataStart, box.end);
        }
      } else if (box.type === "ilst") {
        let itemOffset = dataStart;
        while (itemOffset + 8 <= box.end) {
          const itemBox = readMp4BoxHeader(buffer, itemOffset, box.end);
          if (!itemBox) break;
          const decoded = decodeIlstItemValue(
            buffer,
            itemBox.start + itemBox.headerSize,
            itemBox.end
          );
          if (decoded.value !== undefined) {
            const label =
              itemBox.type === "----" && decoded.key
                ? decoded.key
                : itemBox.type;
            atoms[label] = decoded.value;
          }
          itemOffset = itemBox.end;
        }
      } else if (box.type === "uuid" && dataStart + 16 <= box.end) {
        const uuidBytes = buffer.subarray(dataStart, dataStart + 16);
        if (uuidBytes.equals(MP4_XMP_UUID)) {
          xmpXml = buffer.subarray(dataStart + 16, box.end).toString("utf8");
        }
      }

      offset = box.end;
    }
  }

  walk(0, buffer.length);
  return { atoms, xmpXml };
}

export function extractAiMetadataFromMp4(buffer: Buffer): ExtractedAiMetadata {
  const { atoms, xmpXml } = extractMp4MetadataAtoms(buffer);
  const raw_keys = Object.keys(atoms);
  if (xmpXml) raw_keys.push("uuid:xmp");

  const embeddedManifest =
    atoms["com.continuitychain:manifest"] ||
    atoms["continuitychain:manifest"] ||
    null;

  const candidates = [
    atoms["com.comfyui:prompt"],
    atoms["com.comfyui:workflow"],
    atoms["\xA9cmt"],
    atoms["desc"],
    atoms["\xA9too"],
    xmpXml ? extractXmlTagText(xmpXml, "comfyui:prompt") : null,
    xmpXml ? extractXmlTagText(xmpXml, "dc:description") : null,
  ].filter((v): v is string => typeof v === "string" && v.trim().length > 0);

  for (const candidate of candidates) {
    const comfy = parseComfyUiPromptGraph(candidate);
    if (comfy) {
      return {
        container: "mp4",
        source: "comfyui",
        model: comfy.model ?? null,
        loras: comfy.loras ?? [],
        prompt: comfy.prompt ?? null,
        negative_prompt: comfy.negative_prompt ?? null,
        generation_settings: comfy.generation_settings ?? {},
        raw_keys,
        embedded_manifest: embeddedManifest,
        mp4_atoms: atoms,
      };
    }
    const a1111 = parseA1111Parameters(candidate);
    if (a1111) {
      return {
        container: "mp4",
        source: "a1111",
        model: a1111.model ?? null,
        loras: a1111.loras ?? [],
        prompt: a1111.prompt ?? null,
        negative_prompt: a1111.negative_prompt ?? null,
        generation_settings: a1111.generation_settings ?? {},
        raw_keys,
        embedded_manifest: embeddedManifest,
        mp4_atoms: atoms,
      };
    }
    // Check if candidate is structured JSON metadata (e.g., { model, prompt, seed, steps })
    try {
      const parsed = JSON.parse(candidate) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const model = typeof parsed.model === "string" ? parsed.model : null;
        const prompt = typeof parsed.prompt === "string" ? parsed.prompt : null;
        if (model || prompt) {
          return {
            container: "mp4",
            source: xmpXml && !Object.keys(atoms).length ? "mp4-xmp" : "mp4-atom",
            model,
            loras: Array.isArray(parsed.loras) ? parsed.loras.map(String) : [],
            prompt,
            negative_prompt: typeof parsed.negative_prompt === "string" ? parsed.negative_prompt : null,
            generation_settings:
              parsed.generation_settings && typeof parsed.generation_settings === "object"
                ? (parsed.generation_settings as Record<string, unknown>)
                : {},
            raw_keys,
            embedded_manifest: embeddedManifest,
            mp4_atoms: atoms,
          };
        }
      }
    } catch {
      // plain text atom, handled below
    }
  }

  const creatorTool =
    (xmpXml ? extractXmlTagText(xmpXml, "xmp:CreatorTool") : null) ||
    atoms["\xA9too"] ||
    null;
  const descriptionPrompt =
    (xmpXml ? extractXmlTagText(xmpXml, "dc:description") : null) ||
    atoms["\xA9cmt"] ||
    atoms["desc"] ||
    null;

  return {
    container: "mp4",
    source: xmpXml ? "mp4-xmp" : raw_keys.length > 0 ? "mp4-atom" : "none",
    model: creatorTool,
    loras: [],
    prompt: descriptionPrompt,
    negative_prompt: null,
    generation_settings: {},
    raw_keys,
    embedded_manifest: embeddedManifest,
    mp4_atoms: atoms,
  };
}

export function extractAiMetadataFromMedia(buffer: Buffer): ExtractedAiMetadata {
  if (isPngBuffer(buffer)) {
    return extractAiMetadataFromPng(buffer);
  }
  if (isMp4Buffer(buffer)) {
    return extractAiMetadataFromMp4(buffer);
  }
  return {
    container: "unknown",
    source: "none",
    model: null,
    loras: [],
    prompt: null,
    negative_prompt: null,
    generation_settings: {},
    raw_keys: [],
    embedded_manifest: null,
    stripped_sha256: null,
  };
}
