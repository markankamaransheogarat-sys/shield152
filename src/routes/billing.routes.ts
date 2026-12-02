import type { FastifyInstance } from "fastify";
import { z } from "zod";
import { renderRussianInvoiceHtml } from "../billing/invoice.js";
import {
  computePlanPriceRub,
  getTariffPlan,
  listTariffPlans,
} from "../billing/plans.js";
import {
  createYooKassaPayment,
  verifyYooKassaPaymentSucceeded,
} from "../billing/yookassa.js";
import type { AppConfig } from "../config.js";
import type { ShieldRepository } from "../db/repositories.js";
import { requireWorkspaceAuth } from "../security/auth.js";

const CreateInvoiceSchema = z.object({
  planId: z.enum(["start", "business", "agency"]),
  billingCycle: z.enum(["monthly", "yearly"]).default("monthly"),
  paymentMethod: z.enum(["invoice_b2b", "yookassa"]).default("invoice_b2b"),
  buyerName: z.string().trim().max(240).optional().default(""),
  buyerInn: z.string().trim().max(20).optional().default(""),
  buyerKpp: z.string().trim().max(20).optional().default(""),
  buyerAddress: z.string().trim().max(320).optional().default(""),
  buyerEmail: z.string().trim().max(160).optional().default(""),
});

const YooKassaWebhookSchema = z.object({
  event: z.string(),
  object: z.object({
    id: z.string(),
    status: z.string().optional(),
    metadata: z
      .object({
        invoiceId: z.string().optional(),
      })
      .optional(),
  }),
});

/**
 * Registers tariff plans, B2B Russian invoices, YooKassa checkout, and webhook routes.
 */
export function registerBillingRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
  config: AppConfig,
): void {
  const auth = requireWorkspaceAuth(repo);

  app.get("/api/v1/billing/plans", async () => ({
    plans: listTariffPlans(),
    allowDemoBilling: config.allowDemoBilling,
    yookassaConfigured: Boolean(
      config.yookassaShopId && config.yookassaSecretKey,
    ),
  }));

  app.get(
    "/api/v1/billing/subscription",
    { preHandler: auth },
    async (request) => {
      const workspaceId = request.workspace!.id;
      const subscription = repo.getOrCreateSubscription(workspaceId);
      const sites = repo.listSitesByWorkspace(workspaceId);
      const plan = getTariffPlan(subscription.plan_id);

      return {
        subscription,
        plan,
        usage: {
          sitesUsed: sites.length,
          sitesLimit: subscription.sites_limit,
        },
        allowDemoBilling: config.allowDemoBilling,
        yookassaConfigured: Boolean(
          config.yookassaShopId && config.yookassaSecretKey,
        ),
      };
    },
  );

  app.get("/api/v1/billing/invoices", { preHandler: auth }, async (request) => {
    const invoices = repo.listInvoicesByWorkspace(request.workspace!.id);
    return { invoices };
  });

  app.post(
    "/api/v1/billing/invoices",
    { preHandler: auth },
    async (request, reply) => {
      const parsed = CreateInvoiceSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: "VALIDATION_ERROR",
          message:
            parsed.error.issues[0]?.message ?? "Некорректные параметры счёта",
        });
      }

      const plan = getTariffPlan(parsed.data.planId);
      if (!plan) {
        return reply.code(400).send({ error: "UNKNOWN_PLAN" });
      }

      if (
        parsed.data.paymentMethod === "invoice_b2b" &&
        !parsed.data.buyerName
      ) {
        return reply.code(400).send({
          error: "VALIDATION_ERROR",
          message:
            "Для выставления счёта Б2Б укажите наименование организации или ИП",
        });
      }

      const amountRub = computePlanPriceRub(plan, parsed.data.billingCycle);
      let invoice = repo.createInvoice({
        workspaceId: request.workspace!.id,
        planId: plan.id,
        billingCycle: parsed.data.billingCycle,
        amountRub,
        paymentMethod: parsed.data.paymentMethod,
        buyerName: parsed.data.buyerName,
        buyerInn: parsed.data.buyerInn,
        buyerKpp: parsed.data.buyerKpp,
        buyerAddress: parsed.data.buyerAddress,
        buyerEmail: parsed.data.buyerEmail || request.user?.email || "",
      });

      if (parsed.data.paymentMethod === "yookassa") {
        if (config.yookassaShopId && config.yookassaSecretKey) {
          const payment = await createYooKassaPayment({
            config,
            invoiceId: invoice.id,
            invoiceNumber: invoice.invoice_number,
            amountRub: invoice.amount_rub,
            description: `Подписка Щит-152: тариф «${plan.nameRu}» (${invoice.billing_cycle === "yearly" ? "год" : "месяц"})`,
            returnUrl: `${config.publicBaseUrl}/app`,
            customerEmail: invoice.buyer_email || undefined,
          });
          invoice =
            repo.updateInvoicePaymentMeta(
              invoice.id,
              payment.paymentId,
              payment.confirmationUrl,
            ) ?? invoice;
        } else if (!config.allowDemoBilling) {
          return reply.code(503).send({
            error: "YOOKASSA_NOT_CONFIGURED",
            message:
              "Онлайн-эквайринг ЮKassa не настроен на сервере. Выставьте счёт Б2Б.",
          });
        }
      }

      return reply.code(201).send({
        invoice,
        htmlUrl: `/api/v1/billing/invoices/${invoice.id}/html`,
        allowDemoBilling: config.allowDemoBilling,
      });
    },
  );

  app.get<{ Params: { invoiceId: string } }>(
    "/api/v1/billing/invoices/:invoiceId/html",
    { preHandler: auth },
    async (request, reply) => {
      const invoice = repo.getInvoiceById(request.params.invoiceId);
      if (!invoice || invoice.workspace_id !== request.workspace!.id) {
        return reply.code(404).send({ error: "INVOICE_NOT_FOUND" });
      }
      const html = renderRussianInvoiceHtml(invoice, config);
      return reply.type("text/html; charset=utf-8").send(html);
    },
  );

  app.post<{ Params: { invoiceId: string } }>(
    "/api/v1/billing/invoices/:invoiceId/confirm-demo",
    { preHandler: auth },
    async (request, reply) => {
      if (!config.allowDemoBilling) {
        return reply.code(403).send({
          error: "DEMO_BILLING_DISABLED",
          message: "Демо-подтверждение оплаты отключено в боевом режиме.",
        });
      }

      const invoice = repo.getInvoiceById(request.params.invoiceId);
      if (!invoice || invoice.workspace_id !== request.workspace!.id) {
        return reply.code(404).send({ error: "INVOICE_NOT_FOUND" });
      }

      const result = repo.markInvoicePaid(invoice.id);
      return reply.send({ ok: true, ...result });
    },
  );

  app.post("/api/v1/billing/yookassa-webhook", async (request, reply) => {
    const parsed = YooKassaWebhookSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: "INVALID_WEBHOOK_PAYLOAD" });
    }

    const { event, object } = parsed.data;
    if (event !== "payment.succeeded") {
      return reply.send({ ok: true, ignored: true });
    }

    const invoice =
      (object.metadata?.invoiceId
        ? repo.getInvoiceById(object.metadata.invoiceId)
        : undefined) ?? repo.getInvoiceByExternalPaymentId(object.id);

    if (!invoice) {
      return reply.code(404).send({ error: "INVOICE_NOT_FOUND" });
    }

    if (config.yookassaShopId && config.yookassaSecretKey) {
      const verified = await verifyYooKassaPaymentSucceeded(config, object.id);
      if (!verified) {
        return reply.code(403).send({ error: "PAYMENT_NOT_VERIFIED" });
      }
    } else if (!config.allowDemoBilling) {
      return reply.code(403).send({ error: "WEBHOOK_VERIFICATION_REQUIRED" });
    }

    const result = repo.markInvoicePaid(invoice.id);
    return reply.send({ ok: true, ...result });
  });
}
