import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { ShieldRepository } from "../db/repositories.js";
import { runSiteCheck } from "../monitor/monitor.js";
import { dispatchMonitorAlerts } from "../monitor/notifier.js";
import { buildWordPressPluginZip } from "../plugins/wordpress.js";
import { requireWorkspaceAuth } from "../security/auth.js";
import { SsrfValidationError, validateScanTarget } from "../security/ssrf.js";

const createWorkspaceSchema = z.object({
  name: z.string().min(2).max(120),
});

const widgetConfigPatchSchema = z
  .object({
    primaryColor: z
      .string()
      .regex(/^#[0-9a-fA-F]{6}$/)
      .optional(),
    bannerPosition: z.enum(["bottom", "top"]).optional(),
    enableCookieBanner: z.boolean().optional(),
    enableFormGuard: z.boolean().optional(),
    enableMarketingCheckbox: z.boolean().optional(),
    blockForeignTrackers: z.boolean().optional(),
    autoDetectForms: z.boolean().optional(),
    formSelector: z.string().min(1).max(120).optional(),
    portalUrl: z.string().max(300).optional(),
  })
  .optional();

const createSiteSchema = z.object({
  url: z.string().min(3).max(500),
  companyName: z.string().max(200).optional(),
  inn: z
    .string()
    .regex(/^(\d{10}|\d{12})?$/)
    .optional(),
  ogrn: z
    .string()
    .regex(/^(\d{13}|\d{15})?$/)
    .optional(),
  contactEmail: z.string().email().or(z.literal("")).optional(),
  legalAddress: z.string().max(300).optional(),
  rknRegNumber: z.string().max(80).optional(),
  runInitialScan: z.boolean().optional(),
});

const updateSiteSchema = z.object({
  companyName: z.string().max(200).optional(),
  inn: z
    .string()
    .regex(/^(\d{10}|\d{12})?$/)
    .optional(),
  ogrn: z
    .string()
    .regex(/^(\d{13}|\d{15})?$/)
    .optional(),
  contactEmail: z.string().email().or(z.literal("")).optional(),
  legalAddress: z.string().max(300).optional(),
  rknRegNumber: z.string().max(80).optional(),
  monitoringEnabled: z.boolean().optional(),
  notifyTelegramChatId: z.string().max(64).optional(),
  notifyWebhookUrl: z.string().url().or(z.literal("")).optional(),
  widgetConfig: widgetConfigPatchSchema,
});

export function registerSiteRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
  config: AppConfig,
): void {
  const auth = requireWorkspaceAuth(repo);

  app.post("/api/v1/workspaces", async (request, reply) => {
    const parsed = createWorkspaceSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply
        .code(400)
        .send({ error: "INVALID_INPUT", message: "Укажите название кабинета" });
    }
    const { workspace, apiKey } = repo.createWorkspace(parsed.data.name.trim());
    return reply.code(201).send({
      workspace: {
        id: workspace.id,
        name: workspace.name,
        createdAt: workspace.created_at,
      },
      apiKey,
    });
  });

  app.get("/api/v1/sites", { preHandler: auth }, async (request, reply) => {
    const sites = repo
      .listSitesByWorkspace(request.workspace!.id)
      .map((site) => ({
        ...site,
        widgetConfig: JSON.parse(site.widget_config_json),
        embedSnippet: `<script src="${config.publicBaseUrl}/cdn/shield.js?site_id=${site.id}" defer></script>`,
      }));
    return reply.send({ sites });
  });

  app.post("/api/v1/sites", { preHandler: auth }, async (request, reply) => {
    const parsed = createSiteSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: "INVALID_INPUT",
        message: "Проверьте корректность URL, ИНН (10/12 цифр), ОГРН и email",
      });
    }

    try {
      const subscription = repo.getOrCreateSubscription(request.workspace!.id);
      const existingSites = repo.listSitesByWorkspace(request.workspace!.id);
      if (existingSites.length >= subscription.sites_limit) {
        return reply.code(403).send({
          error: "PLAN_LIMIT_REACHED",
          message: `Достигнут лимит сайтов (${subscription.sites_limit}) на текущем тарифе «${subscription.plan_id}». Перейдите на тариф «Бизнес» или «Агентство».`,
          sitesUsed: existingSites.length,
          sitesLimit: subscription.sites_limit,
          planId: subscription.plan_id,
        });
      }

      const target = await validateScanTarget(parsed.data.url, {
        allowLocal: config.allowLocalScanTargets,
        allowSelfOrigin: config.publicBaseUrl,
      });

      const site = repo.createSite({
        workspaceId: request.workspace!.id,
        domain: target.hostname,
        url: target.normalizedUrl,
        companyName: parsed.data.companyName,
        inn: parsed.data.inn,
        ogrn: parsed.data.ogrn,
        contactEmail: parsed.data.contactEmail,
        legalAddress: parsed.data.legalAddress,
        rknRegNumber: parsed.data.rknRegNumber,
      });

      let initialCheck = null;
      if (parsed.data.runInitialScan) {
        try {
          initialCheck = await runSiteCheck(repo, config, site);
        } catch {
          initialCheck = null;
        }
      }

      const freshSite = repo.getSiteById(site.id)!;
      return reply.code(201).send({
        site: {
          ...freshSite,
          widgetConfig: JSON.parse(freshSite.widget_config_json),
          embedSnippet: `<script src="${config.publicBaseUrl}/cdn/shield.js?site_id=${freshSite.id}" defer></script>`,
        },
        initialReport: initialCheck?.report ?? null,
      });
    } catch (err) {
      if (err instanceof SsrfValidationError) {
        return reply
          .code(400)
          .send({ error: "INVALID_TARGET", message: err.message });
      }
      throw err;
    }
  });

  app.patch<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId",
    { preHandler: auth },
    async (request, reply) => {
      const parsed = updateSiteSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: "INVALID_INPUT",
          message: "Некорректные данные сайта",
        });
      }

      const updated = repo.updateSite(
        request.params.siteId,
        request.workspace!.id,
        parsed.data,
      );
      if (!updated) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }

      return reply.send({
        site: {
          ...updated,
          widgetConfig: JSON.parse(updated.widget_config_json),
          embedSnippet: `<script src="${config.publicBaseUrl}/cdn/shield.js?site_id=${updated.id}" defer></script>`,
        },
      });
    },
  );

  app.post<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId/check",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }

      const result = await runSiteCheck(repo, config, site);
      return reply.send({
        scanId: result.scan.id,
        report: result.report,
        alertsCreated: result.alertsCreated,
      });
    },
  );

  app.get<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId/scans",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const scans = repo.listScansForSite(site.id).map((s) => ({
        id: s.id,
        score: s.score,
        fineMinRub: s.fine_min_rub,
        fineMaxRub: s.fine_max_rub,
        fingerprintHash: s.fingerprint_hash,
        createdAt: s.created_at,
        report: JSON.parse(s.report_json),
      }));
      return reply.send({ scans });
    },
  );

  app.get<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId/alerts",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      return reply.send({ alerts: repo.listAlertsForSite(site.id) });
    },
  );

  app.post<{ Params: { siteId: string; alertId: string } }>(
    "/api/v1/sites/:siteId/alerts/:alertId/ack",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const ok = repo.acknowledgeAlert(request.params.alertId, site.id);
      if (!ok) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Алерт не найден" });
      }
      return reply.send({ ok: true });
    },
  );

  app.get<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId/wordpress-plugin.zip",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const zipBuffer = buildWordPressPluginZip(site, config.publicBaseUrl);
      return reply
        .header("Content-Type", "application/zip")
        .header(
          "Content-Disposition",
          'attachment; filename="shield152-compliance.zip"',
        )
        .send(zipBuffer);
    },
  );

  app.post<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId/alerts/test-notify",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const outcome = await dispatchMonitorAlerts(
        site,
        [
          {
            id: "alrt_test",
            site_id: site.id,
            scan_id: site.last_scan_id ?? "scan_test",
            severity: "medium",
            title: `Тестовое уведомление мониторинга ${site.domain}`,
            details: "Канал оповещений 24/7 Щит-152 подключён и работает.",
            acknowledged: 0,
            created_at: new Date().toISOString(),
          },
        ],
        config,
      );
      return reply.send({ outcome });
    },
  );
}
