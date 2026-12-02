import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../config.js";
import type { ShieldRepository } from "../db/repositories.js";
import { lookupCompanyAndRknByInn } from "../integrations/egrul-rkn.js";
import { requireWorkspaceAuth } from "../security/auth.js";

export function registerLookupRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
  config: AppConfig,
): void {
  const auth = requireWorkspaceAuth(repo);

  app.get<{ Params: { inn: string } }>(
    "/api/v1/lookup/inn/:inn",
    { preHandler: auth },
    async (request, reply) => {
      const inn = request.params.inn.trim();
      const result = await lookupCompanyAndRknByInn(inn, {
        dadataApiKey: config.dadataApiKey,
      });
      if (!result.validChecksum) {
        return reply.code(400).send({
          error: "INVALID_INN",
          message: result.note,
          lookup: result,
        });
      }
      return reply.send({ lookup: result });
    },
  );
}
