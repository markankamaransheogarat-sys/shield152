import path from "node:path";
import { fileURLToPath } from "node:url";
import fastifyMultipart from "@fastify/multipart";
import fastifyStatic from "@fastify/static";
import Fastify, { type FastifyInstance } from "fastify";
import type { AppConfig } from "./config.js";
import { openDatabase } from "./db/database.js";
import { ShieldRepository } from "./db/repositories.js";
import { MAX_PORTAL_FILE_BYTES } from "./portal/vault.js";
import { registerAuthRoutes } from "./routes/auth.routes.js";
import { registerBillingRoutes } from "./routes/billing.routes.js";
import { registerConsentRoutes } from "./routes/consents.routes.js";
import { registerDocsRoutes } from "./routes/docs.routes.js";
import { registerLookupRoutes } from "./routes/lookup.routes.js";
import { registerPortalRoutes } from "./routes/portal.routes.js";
import { registerScanRoutes } from "./routes/scan.routes.js";
import { registerSiteRoutes } from "./routes/sites.routes.js";
import { registerWidgetRoutes } from "./routes/widget.routes.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface AppContext {
  app: FastifyInstance;
  repo: ShieldRepository;
  close: () => Promise<void>;
}

/**
 * Builds and configures the Shield152 Fastify server, SQLite repository, and static UI.
 */
export async function buildApp(config: AppConfig): Promise<AppContext> {
  const db = openDatabase(config.dbPath);
  const repo = new ShieldRepository(db);

  const app = Fastify({
    logger: process.env.NODE_ENV !== "test",
    trustProxy: true,
    bodyLimit: 1_048_576,
  });

  await app.register(fastifyMultipart, {
    limits: {
      fileSize: MAX_PORTAL_FILE_BYTES,
      files: 1,
    },
  });

  const publicDir = path.resolve(__dirname, "../public");
  await app.register(fastifyStatic, {
    root: publicDir,
    prefix: "/",
  });

  // Security headers for UI and API responses
  app.addHook("onSend", async (_request, reply) => {
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Referrer-Policy", "strict-origin-when-cross-origin");
  });

  app.get("/api/health", async () => ({
    status: "ok",
    service: "shield152",
    timestamp: new Date().toISOString(),
  }));

  app.get("/app", async (_request, reply) => {
    return reply.sendFile("app.html");
  });

  registerAuthRoutes(app, repo, config);
  registerBillingRoutes(app, repo, config);
  registerScanRoutes(app, repo, config);
  registerSiteRoutes(app, repo, config);
  registerWidgetRoutes(app, repo, config);
  registerConsentRoutes(app, repo);
  registerDocsRoutes(app, repo);
  registerLookupRoutes(app, repo, config);
  registerPortalRoutes(app, repo, config);

  const close = async () => {
    await app.close();
    db.close();
  };

  return { app, repo, close };
}
