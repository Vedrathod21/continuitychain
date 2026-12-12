import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { validateSafeIssuerOrigin } from "./federation.js";
import { utcNowIso } from "./models.js";

export const WebhookEventTypeSchema = z.enum([
  "asset.registered",
  "provenance.event_appended",
  "key.rotated",
  "key.revoked",
]);

export type WebhookEventType = z.infer<typeof WebhookEventTypeSchema>;

interface StoredWebhookRecord {
  id: string;
  url: string;
  events: WebhookEventType[];
  description?: string;
  secret: string;
  active: boolean;
  created_at: string;
  last_delivered_at?: string;
  last_status?: number | null;
  last_error?: string | null;
}

export interface PublicWebhookRecord {
  id: string;
  url: string;
  events: WebhookEventType[];
  description?: string;
  secret_prefix: string;
  active: boolean;
  created_at: string;
  last_delivered_at?: string;
  last_status?: number | null;
  last_error?: string | null;
}

export interface WebhookDeliveryReport {
  webhook_id: string;
  url: string;
  delivered: boolean;
  status_code: number | null;
  error?: string;
}

export function signWebhookPayload(secret: string, bodyText: string): string {
  const digest = crypto.createHmac("sha256", secret).update(bodyText, "utf-8").digest("hex");
  return `sha256=${digest}`;
}

export function verifyWebhookSignature(
  secret: string,
  bodyText: string,
  signatureHeader: string
): boolean {
  const expected = signWebhookPayload(secret, bodyText);
  const bufA = Buffer.from(expected, "utf-8");
  const bufB = Buffer.from(signatureHeader.trim(), "utf-8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function toPublicRecord(rec: StoredWebhookRecord): PublicWebhookRecord {
  return {
    id: rec.id,
    url: rec.url,
    events: rec.events,
    description: rec.description,
    secret_prefix: `${rec.secret.slice(0, 8)}...`,
    active: rec.active,
    created_at: rec.created_at,
    last_delivered_at: rec.last_delivered_at,
    last_status: rec.last_status ?? null,
    last_error: rec.last_error ?? null,
  };
}

export class WebhookRegistry {
  private readonly filePath: string;

  constructor(private readonly registryDir: string) {
    fs.mkdirSync(this.registryDir, { recursive: true });
    this.filePath = path.join(this.registryDir, "webhooks.json");
  }

  private loadAll(): StoredWebhookRecord[] {
    if (!fs.existsSync(this.filePath)) return [];
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf-8"));
      return Array.isArray(raw) ? (raw as StoredWebhookRecord[]) : [];
    } catch {
      return [];
    }
  }

  private saveAll(records: StoredWebhookRecord[]): void {
    fs.writeFileSync(this.filePath, JSON.stringify(records, null, 2), "utf-8");
  }

  public listWebhooks(): PublicWebhookRecord[] {
    return this.loadAll().map(toPublicRecord);
  }

  public async registerWebhook(input: {
    url: string;
    events?: WebhookEventType[];
    description?: string;
    skipNetworkLookup?: boolean;
  }): Promise<{ webhook: PublicWebhookRecord; signing_secret: string }> {
    const cleanUrl = input.url.trim();
    if (input.skipNetworkLookup) {
      const parsed = new URL(cleanUrl);
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        throw new Error("Webhook URL must use https:// or http://");
      }
    } else {
      await validateSafeIssuerOrigin(cleanUrl);
    }

    const events: WebhookEventType[] =
      input.events && input.events.length > 0
        ? Array.from(new Set(input.events))
        : ["asset.registered", "provenance.event_appended", "key.rotated", "key.revoked"];

    const secret = crypto.randomBytes(32).toString("hex");
    const rec: StoredWebhookRecord = {
      id: `WH-${crypto.randomUUID().replace(/-/g, "").slice(0, 10).toUpperCase()}`,
      url: cleanUrl,
      events,
      description: input.description?.trim() || undefined,
      secret,
      active: true,
      created_at: utcNowIso(),
    };

    const all = this.loadAll();
    all.push(rec);
    this.saveAll(all);

    return {
      webhook: toPublicRecord(rec),
      signing_secret: secret,
    };
  }

  public deleteWebhook(id: string): boolean {
    const all = this.loadAll();
    const filtered = all.filter((w) => w.id !== id);
    if (filtered.length === all.length) return false;
    this.saveAll(filtered);
    return true;
  }

  public async dispatchEvent(
    eventType: WebhookEventType,
    data: Record<string, unknown>,
    options?: { allowUnsafeLocalhost?: boolean }
  ): Promise<WebhookDeliveryReport[]> {
    const all = this.loadAll();
    const targets = all.filter((w) => w.active && w.events.includes(eventType));
    if (targets.length === 0) return [];

    const reports: WebhookDeliveryReport[] = [];
    for (const target of targets) {
      const deliveryId = `DLV-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
      const bodyText = JSON.stringify({
        standard: "ContinuityChain",
        event: eventType,
        delivery_id: deliveryId,
        sent_at: utcNowIso(),
        data,
      });
      const signature = signWebhookPayload(target.secret, bodyText);

      let delivered = false;
      let statusCode: number | null = null;
      let errorMsg: string | undefined;

      try {
        if (!options?.allowUnsafeLocalhost) {
          await validateSafeIssuerOrigin(target.url);
        }
        const res = await fetch(target.url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-ContinuityChain-Event": eventType,
            "X-ContinuityChain-Delivery": deliveryId,
            "X-ContinuityChain-Signature": signature,
          },
          body: bodyText,
          redirect: "error",
          signal: AbortSignal.timeout(3000),
        });
        statusCode = res.status;
        delivered = res.ok;
        if (!res.ok) {
          errorMsg = `HTTP ${res.status}`;
        }
      } catch (err) {
        errorMsg = err instanceof Error ? err.message : "Delivery failed";
      }

      target.last_delivered_at = utcNowIso();
      target.last_status = statusCode;
      target.last_error = errorMsg ?? null;
      reports.push({
        webhook_id: target.id,
        url: target.url,
        delivered,
        status_code: statusCode,
        error: errorMsg,
      });
    }

    this.saveAll(all);
    return reports;
  }

  public async sendTestPing(
    id: string,
    options?: { allowUnsafeLocalhost?: boolean }
  ): Promise<WebhookDeliveryReport> {
    const all = this.loadAll();
    const target = all.find((w) => w.id === id);
    if (!target) {
      throw new Error(`Webhook not found: ${id}`);
    }

    const deliveryId = `DLV-${crypto.randomUUID().replace(/-/g, "").slice(0, 12).toUpperCase()}`;
    const bodyText = JSON.stringify({
      standard: "ContinuityChain",
      event: "webhook.test",
      delivery_id: deliveryId,
      sent_at: utcNowIso(),
      data: { webhook_id: target.id, message: "ContinuityChain signed webhook test ping" },
    });
    const signature = signWebhookPayload(target.secret, bodyText);

    let delivered = false;
    let statusCode: number | null = null;
    let errorMsg: string | undefined;

    try {
      if (!options?.allowUnsafeLocalhost) {
        await validateSafeIssuerOrigin(target.url);
      }
      const res = await fetch(target.url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-ContinuityChain-Event": "webhook.test",
          "X-ContinuityChain-Delivery": deliveryId,
          "X-ContinuityChain-Signature": signature,
        },
        body: bodyText,
        redirect: "error",
        signal: AbortSignal.timeout(3000),
      });
      statusCode = res.status;
      delivered = res.ok;
      if (!res.ok) {
        errorMsg = `HTTP ${res.status}`;
      }
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : "Test delivery failed";
    }

    target.last_delivered_at = utcNowIso();
    target.last_status = statusCode;
    target.last_error = errorMsg ?? null;
    this.saveAll(all);

    return {
      webhook_id: target.id,
      url: target.url,
      delivered,
      status_code: statusCode,
      error: errorMsg,
    };
  }
}
