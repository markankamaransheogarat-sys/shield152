import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { ShieldRepository } from "../db/repositories.js";
import { renderConsentProofHtml } from "../docs/proof.js";
import { requireWorkspaceAuth } from "../security/auth.js";
import { sha256 } from "../security/crypto.js";

const consentPayloadSchema = z.object({
  siteId: z.string().min(4).max(80),
  consentType: z.enum(["pdn", "marketing", "cookies"]),
  documentVersionHash: z.string().min(8).max(128),
  subjectHint: z.string().max(160).optional(),
  pageUrl: z.string().max(1000).optional(),
});

export function registerConsentRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
): void {
  const auth = requireWorkspaceAuth(repo);

  app.options("/api/v1/consents", async (_request, reply) => {
    return reply
      .header("Access-Control-Allow-Origin", "*")
      .header("Access-Control-Allow-Methods", "POST, OPTIONS")
      .header("Access-Control-Allow-Headers", "Content-Type")
      .code(204)
      .send();
  });

  // Public ingestion endpoint used by shield.js (including navigator.sendBeacon)
  app.post("/api/v1/consents", async (request, reply) => {
    let rawBody: unknown = request.body;
    if (typeof rawBody === "string") {
      try {
        rawBody = JSON.parse(rawBody);
      } catch {
        return reply.code(400).send({ error: "INVALID_JSON" });
      }
    }

    const parsed = consentPayloadSchema.safeParse(rawBody);
    if (!parsed.success) {
      return reply.code(400).send({
        error: "INVALID_INPUT",
        message: "Некорректные данные согласия",
      });
    }

    const site = repo.getSiteById(parsed.data.siteId);
    if (!site) {
      return reply.code(404).send({ error: "SITE_NOT_FOUND" });
    }

    const ip = request.ip || "0.0.0.0";
    const ua = String(request.headers["user-agent"] ?? "").slice(0, 300);

    const record = repo.appendConsent({
      siteId: site.id,
      consentType: parsed.data.consentType,
      documentVersionHash: parsed.data.documentVersionHash,
      subjectHint: parsed.data.subjectHint ?? "",
      ipHash: sha256(ip),
      userAgent: ua,
      pageUrl: parsed.data.pageUrl ?? site.url,
    });

    return reply.header("Access-Control-Allow-Origin", "*").code(201).send({
      id: record.id,
      recordHash: record.record_hash,
      prevHash: record.prev_hash,
      createdAt: record.created_at,
    });
  });

  app.get<{ Params: { siteId: string } }>(
    "/api/v1/sites/:siteId/consents",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const verification = repo.verifyConsentChain(site.id);
      const consents = repo.listConsentsForSite(site.id, 100);
      return reply.send({ verification, consents });
    },
  );

  app.get<{ Params: { siteId: string; consentId: string } }>(
    "/api/v1/sites/:siteId/consents/:consentId/proof",
    { preHandler: auth },
    async (request, reply) => {
      const site = repo.getSiteById(request.params.siteId);
      if (!site || site.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Сайт не найден" });
      }
      const consent = repo.getConsentById(request.params.consentId);
      if (!consent || consent.site_id !== site.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Запись согласия не найдена" });
      }
      const verification = repo.verifyConsentChain(site.id);
      return reply
        .type("text/html; charset=utf-8")
        .send(renderConsentProofHtml(consent, site, verification.valid));
    },
  );
}
