import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../config.js";
import type { ShieldRepository } from "../db/repositories.js";
import { buildShieldScript } from "../widget/shield.js";

export function registerWidgetRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
  config: AppConfig,
): void {
  app.get<{ Querystring: { site_id?: string } }>(
    "/cdn/shield.js",
    async (request, reply) => {
      const siteId = request.query.site_id?.trim();
      if (!siteId) {
        return reply
          .code(400)
          .type("application/javascript; charset=utf-8")
          .send(`console.warn("[Shield152] Missing site_id parameter");`);
      }

      const site = repo.getSiteById(siteId);
      if (!site) {
        return reply
          .code(404)
          .type("application/javascript; charset=utf-8")
          .send(`console.warn("[Shield152] Unknown site_id");`);
      }

      const script = buildShieldScript(site, config.publicBaseUrl);
      return reply
        .header("Access-Control-Allow-Origin", "*")
        .header("Cache-Control", "public, max-age=60")
        .type("application/javascript; charset=utf-8")
        .send(script);
    },
  );

  app.get<{ Params: { siteId: string } }>(
    "/api/v1/widget-config/:siteId",
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      return reply.header("Access-Control-Allow-Origin", "*").send({
        siteId: site.id,
        domain: site.domain,
        widgetConfig: JSON.parse(site.widget_config_json),
      });
    },
  );
}
