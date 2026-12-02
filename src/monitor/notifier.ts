import crypto from "node:crypto";
import type { AppConfig } from "../config.js";
import type { AlertRecord, SiteRecord } from "../db/repositories.js";
import { validateScanTarget } from "../security/ssrf.js";

export interface DispatchOutcome {
  telegramSent: boolean;
  webhookSent: boolean;
  errors: string[];
}

/**
 * Dispatches 24/7 compliance alerts to the site's configured Telegram chat
 * and/or signed webhook endpoint.
 */
export async function dispatchMonitorAlerts(
  site: SiteRecord,
  alerts: AlertRecord[],
  config: AppConfig,
): Promise<DispatchOutcome> {
  const outcome: DispatchOutcome = {
    telegramSent: false,
    webhookSent: false,
    errors: [],
  };

  if (alerts.length === 0) return outcome;

  const chatId = site.notify_telegram_chat_id.trim();
  if (chatId && config.telegramBotToken) {
    const lines = [
      `⚠️ Щит-152 · Мониторинг ${site.domain}`,
      ...alerts
        .slice(0, 5)
        .map(
          (a) => `• [${a.severity.toUpperCase()}] ${a.title}\n  ${a.details}`,
        ),
    ];
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5_000);
    try {
      const res = await fetch(
        `https://api.telegram.org/bot${config.telegramBotToken}/sendMessage`,
        {
          method: "POST",
          signal: ctrl.signal,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: chatId,
            text: lines.join("\n\n").slice(0, 3900),
            disable_web_page_preview: true,
          }),
        },
      );
      if (res.ok) {
        outcome.telegramSent = true;
      } else {
        outcome.errors.push(`Telegram API status ${res.status}`);
      }
    } catch (err) {
      outcome.errors.push(`Telegram error: ${(err as Error).message}`);
    } finally {
      clearTimeout(timer);
    }
  }

  const webhookUrl = site.notify_webhook_url.trim();
  if (webhookUrl) {
    try {
      await validateScanTarget(webhookUrl, {
        allowLocal: config.allowLocalScanTargets,
      });
      const payload = JSON.stringify({
        event: "shield152.compliance_alert",
        siteId: site.id,
        domain: site.domain,
        alerts: alerts.map((a) => ({
          id: a.id,
          severity: a.severity,
          title: a.title,
          details: a.details,
          createdAt: a.created_at,
        })),
      });
      const sig = crypto
        .createHmac("sha256", site.id)
        .update(payload)
        .digest("hex");

      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 5_000);
      try {
        const res = await fetch(webhookUrl, {
          method: "POST",
          signal: ctrl.signal,
          headers: {
            "Content-Type": "application/json",
            "X-Shield152-Signature": `sha256=${sig}`,
          },
          body: payload,
        });
        if (res.ok) {
          outcome.webhookSent = true;
        } else {
          outcome.errors.push(`Webhook status ${res.status}`);
        }
      } finally {
        clearTimeout(timer);
      }
    } catch (err) {
      outcome.errors.push(`Webhook error: ${(err as Error).message}`);
    }
  }

  return outcome;
}
