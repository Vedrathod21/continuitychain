import QRCode from "qrcode";

export async function generateVerificationQrBuffer(verificationUrl: string): Promise<Buffer> {
  return QRCode.toBuffer(verificationUrl, {
    errorCorrectionLevel: "M",
    margin: 2,
    scale: 8,
    color: {
      dark: "#000000",
      light: "#FFFFFF",
    },
  });
}

export async function generateVerificationQrDataUrl(verificationUrl: string): Promise<string> {
  return QRCode.toDataURL(verificationUrl, {
    errorCorrectionLevel: "M",
    margin: 2,
    scale: 8,
    color: {
      dark: "#000000",
      light: "#FFFFFF",
    },
  });
}

function compactPayloadString(payload: Record<string, unknown>): string {
  let data = JSON.stringify(payload);
  if (data.length > 1200) {
    const assetHash = typeof payload.asset_hash === "string" ? payload.asset_hash : "";
    data = JSON.stringify({
      s: "CC",
      id: payload.asset_id,
      h: assetHash.slice(0, 32),
      st: payload.overall_status,
    });
  }
  return data;
}

export async function generatePayloadQrBuffer(payload: Record<string, unknown>): Promise<Buffer> {
  const data = compactPayloadString(payload);
  return QRCode.toBuffer(data, {
    errorCorrectionLevel: "M",
    margin: 2,
    scale: 6,
    color: {
      dark: "#030509",
      light: "#F4F3EF",
    },
  });
}

export async function generatePayloadQrDataUrl(payload: Record<string, unknown>): Promise<string> {
  const data = compactPayloadString(payload);
  return QRCode.toDataURL(data, {
    errorCorrectionLevel: "M",
    margin: 2,
    scale: 6,
    color: {
      dark: "#030509",
      light: "#F4F3EF",
    },
  });
}
