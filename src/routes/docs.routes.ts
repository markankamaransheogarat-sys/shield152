import type { FastifyInstance } from "fastify";
import type { ShieldRepository } from "../db/repositories.js";
import { type DocumentKind, generateSiteDocuments } from "../docs/generator.js";
import type { ComplianceReport } from "../scanner/scorer.js";
import { requireWorkspaceAuth } from "../security/auth.js";

const PUBLIC_KINDS = new Set<DocumentKind>([
  "consent",
  "marketing",
  "privacy",
  "cookies",
]);

export function registerDocsRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
): void {
  const auth = requireWorkspaceAuth(repo);

  app.get<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId/documents",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const latestScan = repo.getLatestScanForSite(site.id);
      const latestReport = latestScan
        ? (JSON.parse(latestScan.report_json) as ComplianceReport)
        : null;

      const documents = generateSiteDocuments({ site, latestReport });
      return reply.send({ documents });
    },
  );

  // Public hosted standalone document URLs linked from shield.js checkboxes & cookie banner
  app.get<{ Params: { siteId: string; kind: string } }>(
    "/docs/:siteId/:kind",
    async (request, reply) => {
      const kind = request.params.kind as DocumentKind;
      if (!PUBLIC_KINDS.has(kind)) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Документ не найден" });
      }
      const site = repo.getSiteById(request.params.siteId);
      if (!site) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const latestScan = repo.getLatestScanForSite(site.id);
      const latestReport = latestScan
        ? (JSON.parse(latestScan.report_json) as ComplianceReport)
        : null;

      const docs = generateSiteDocuments({ site, latestReport });
      return reply.type("text/html; charset=utf-8").send(docs[kind].html);
    },
  );
}
