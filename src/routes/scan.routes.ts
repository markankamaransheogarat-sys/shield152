import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { ShieldRepository } from "../db/repositories.js";
import { renderAuditReportHtml } from "../docs/audit-report.js";
import { scanWebsite } from "../scanner/scanner.js";
import type { ComplianceReport } from "../scanner/scorer.js";
import { InMemoryRateLimiter } from "../security/auth.js";
import { SsrfValidationError } from "../security/ssrf.js";

const scanRequestSchema = z.object({
  url: z.string().min(3).max(500),
});

export function registerScanRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
  config: AppConfig,
): void {
  const limiter = new InMemoryRateLimiter(20, 60_000);

  app.post("/api/v1/scan", async (request, reply) => {
    const ip = request.ip || "unknown";
    if (!limiter.allow(ip)) {
      return reply.code(429).send({
        error: "RATE_LIMITED",
        message:
          "Слишком много запросов на сканирование. Попробуйте через минуту.",
      });
    }

    const parsed = scanRequestSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: "INVALID_INPUT",
        message: "Укажите корректный URL сайта",
      });
    }

    try {
      const report = await scanWebsite(parsed.data.url, config);
      const saved = repo.saveScan({
        siteId: null,
        url: report.url,
        hostname: report.hostname,
        score: report.score,
        fineMinRub: report.fineMinRub,
        fineMaxRub: report.fineMaxRub,
        fingerprintHash: report.fingerprintHash,
        report,
      });

      return reply.send({ scanId: saved.id, report });
    } catch (err) {
      if (err instanceof SsrfValidationError) {
        return reply
          .code(400)
          .send({ error: "INVALID_TARGET", message: err.message });
      }
      request.log.error(err, "Scan failed");
      return reply.code(502).send({
        error: "SCAN_FAILED",
        message: "Не удалось загрузить или проанализировать указанный сайт",
      });
    }
  });

  app.get<{ Params: { scanId: string } }>(
    "/api/v1/scans/:scanId",
    async (request, reply) => {
      const record = repo.getScanById(request.params.scanId);
      if (!record) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Отчёт не найден" });
      }
      return reply.send({
        scanId: record.id,
        createdAt: record.created_at,
        report: JSON.parse(record.report_json),
      });
    },
  );

  app.get<{
    Params: { scanId: string };
    Querystring: {
      agencyName?: string;
      agencyContacts?: string;
      clientCompany?: string;
      hideBrand?: string;
    };
  }>("/api/v1/scans/:scanId/report", async (request, reply) => {
    const record = repo.getScanById(request.params.scanId);
    if (!record) {
      return reply
        .code(404)
        .send({ error: "NOT_FOUND", message: "Отчёт не найден" });
    }
    const report = JSON.parse(record.report_json) as ComplianceReport;
    const html = renderAuditReportHtml(report, {
      agencyName: request.query.agencyName,
      agencyContacts: request.query.agencyContacts,
      clientCompany: request.query.clientCompany,
      hidePlatformBranding: request.query.hideBrand === "1",
    });
    return reply.type("text/html; charset=utf-8").send(html);
  });
}
