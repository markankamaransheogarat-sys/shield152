import crypto from "node:crypto";
import type { AppConfig } from "../config.js";

export interface YooKassaPaymentResult {
  paymentId: string;
  confirmationUrl: string;
  status: string;
}

/**
 * Creates a live YooKassa checkout payment when shop credentials are configured.
 */
export async function createYooKassaPayment(params: {
  config: AppConfig;
  invoiceId: string;
  invoiceNumber: string;
  amountRub: number;
  description: string;
  returnUrl: string;
  customerEmail?: string;
}): Promise<YooKassaPaymentResult> {
  const { config } = params;
  if (!config.yookassaShopId || !config.yookassaSecretKey) {
    throw new Error("YOOKASSA_NOT_CONFIGURED");
  }

  const authHeader = Buffer.from(
    `${config.yookassaShopId}:${config.yookassaSecretKey}`,
  ).toString("base64");

  const body: Record<string, unknown> = {
    amount: {
      value: `${params.amountRub}.00`,
      currency: "RUB",
    },
    capture: true,
    confirmation: {
      type: "redirect",
      return_url: params.returnUrl,
    },
    description: params.description,
    metadata: {
      invoiceId: params.invoiceId,
      invoiceNumber: params.invoiceNumber,
    },
  };

  if (params.customerEmail) {
    body.receipt = {
      customer: { email: params.customerEmail },
      items: [
        {
          description: params.description.slice(0, 128),
          quantity: "1.00",
          amount: {
            value: `${params.amountRub}.00`,
            currency: "RUB",
          },
          vat_code: 1,
          payment_subject: "service",
          payment_mode: "full_payment",
        },
      ],
    };
  }

  const response = await fetch("https://api.yookassa.ru/v3/payments", {
    method: "POST",
    headers: {
      Authorization: `Basic ${authHeader}`,
      "Idempotence-Key": crypto.randomUUID(),
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => "");
    throw new Error(`YooKassa API HTTP ${response.status}: ${errText}`);
  }

  const payload = (await response.json()) as {
    id: string;
    status: string;
    confirmation?: { confirmation_url?: string };
  };

  return {
    paymentId: payload.id,
    status: payload.status,
    confirmationUrl: payload.confirmation?.confirmation_url ?? params.returnUrl,
  };
}

/**
 * Verifies a payment status directly with YooKassa API before marking an invoice paid.
 */
export async function verifyYooKassaPaymentSucceeded(
  config: AppConfig,
  paymentId: string,
): Promise<boolean> {
  if (!config.yookassaShopId || !config.yookassaSecretKey) {
    return false;
  }
  const authHeader = Buffer.from(
    `${config.yookassaShopId}:${config.yookassaSecretKey}`,
  ).toString("base64");

  const response = await fetch(
    `https://api.yookassa.ru/v3/payments/${encodeURIComponent(paymentId)}`,
    {
      method: "GET",
      headers: {
        Authorization: `Basic ${authHeader}`,
      },
    },
  );
  if (!response.ok) return false;
  const payload = (await response.json()) as {
    status?: string;
    paid?: boolean;
  };
  return payload.status === "succeeded" || payload.paid === true;
}
