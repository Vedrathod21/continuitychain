import crypto from "node:crypto";
import type { IncomingMessage } from "node:http";
import Busboy from "busboy";

export interface StreamedMultipartFile {
  fieldName: string;
  fileName: string;
  mimeType: string;
  sha256: string;
  sizeBytes: number;
  buffer?: Buffer;
  truncatedToHashOnly: boolean;
}

export interface ParsedMultipartUpload {
  fields: Record<string, string>;
  file?: StreamedMultipartFile;
}

export function parseMultipartMediaRequest(
  req: IncomingMessage,
  options?: {
    maxFileSizeBytes?: number;
    maxBufferedBytes?: number;
  }
): Promise<ParsedMultipartUpload> {
  const maxFileSizeBytes = options?.maxFileSizeBytes ?? 100 * 1024 * 1024;
  const maxBufferedBytes = options?.maxBufferedBytes ?? 25 * 1024 * 1024;

  const contentType = String(req.headers["content-type"] || "");
  if (!contentType.toLowerCase().includes("multipart/form-data")) {
    return Promise.reject(new Error("Expected multipart/form-data Content-Type"));
  }

  return new Promise((resolve, reject) => {
    const fields: Record<string, string> = {};
    let fileResult: StreamedMultipartFile | undefined;
    let settled = false;
    let fileStreamPending = false;
    let busboyFinished = false;

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const maybeComplete = (): void => {
      if (settled) return;
      if (busboyFinished && !fileStreamPending) {
        settled = true;
        resolve({ fields, file: fileResult });
      }
    };

    const bb = Busboy({
      headers: req.headers,
      limits: {
        fileSize: maxFileSizeBytes,
        files: 1,
        fields: 40,
        fieldSize: 2 * 1024 * 1024,
      },
    });

    bb.on("field", (name: string, value: string) => {
      fields[name] = value;
    });

    bb.on("file", (fieldName: string, stream: NodeJS.ReadableStream, info: Busboy.FileInfo) => {
      fileStreamPending = true;
      const hash = crypto.createHash("sha256");
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let bufferExceeded = false;
      let sizeLimitExceeded = false;

      stream.on("data", (chunk: Buffer) => {
        hash.update(chunk);
        totalBytes += chunk.length;
        if (!bufferExceeded) {
          if (totalBytes <= maxBufferedBytes) {
            chunks.push(chunk);
          } else {
            bufferExceeded = true;
            chunks.length = 0;
          }
        }
      });

      stream.on("limit", () => {
        sizeLimitExceeded = true;
        fail(
          new Error(
            `Uploaded file exceeds streaming limit of ${Math.round(maxFileSizeBytes / (1024 * 1024))} MB`
          )
        );
      });

      stream.on("error", (err: Error) => {
        fail(err);
      });

      stream.on("end", () => {
        fileStreamPending = false;
        if (sizeLimitExceeded || settled) return;
        fileResult = {
          fieldName,
          fileName: info.filename || "uploaded_asset.bin",
          mimeType: info.mimeType || "application/octet-stream",
          sha256: hash.digest("hex"),
          sizeBytes: totalBytes,
          buffer: bufferExceeded ? undefined : Buffer.concat(chunks),
          truncatedToHashOnly: bufferExceeded,
        };
        maybeComplete();
      });
    });

    bb.on("filesLimit", () => {
      fail(new Error("Only one asset file per multipart upload request is supported"));
    });

    bb.on("error", (err: unknown) => {
      fail(err instanceof Error ? err : new Error(String(err)));
    });

    bb.on("finish", () => {
      busboyFinished = true;
      maybeComplete();
    });

    req.pipe(bb);
  });
}
