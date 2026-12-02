import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { ShieldRepository } from "../db/repositories.js";
import {
  InMemoryRateLimiter,
  extractApiKey,
  requireWorkspaceAuth,
  resolveAuthContext,
} from "../security/auth.js";

const RequestCodeSchema = z.object({
  email: z.string().trim().email("Укажите корректный email"),
});

const VerifyCodeSchema = z.object({
  email: z.string().trim().email("Укажите корректный email"),
  code: z
    .string()
    .trim()
    .regex(/^\d{6}$/, "Введите 6-значный цифровой код"),
  fullName: z.string().trim().max(120).optional(),
});

/**
 * Registers 149-FZ compliant passwordless Email OTP auth routes (zero foreign OAuth).
 */
export function registerAuthRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
  config: AppConfig,
): void {
  const otpRequestLimiter = new InMemoryRateLimiter(5, 10 * 60_000);
  const otpVerifyLimiter = new InMemoryRateLimiter(12, 10 * 60_000);
  const auth = requireWorkspaceAuth(repo);

  app.post("/api/v1/auth/request-code", async (request, reply) => {
    const parsed = RequestCodeSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: "VALIDATION_ERROR",
        message: parsed.error.issues[0]?.message ?? "Некорректный email адрес",
      });
    }

    const email = parsed.data.email.toLowerCase();
    const bucketKey = `${request.ip}:${email}`;
    if (!otpRequestLimiter.allow(bucketKey)) {
      return reply.code(429).send({
        error: "RATE_LIMITED",
        message: "Слишком много запросов кода. Повторите через 10 минут.",
      });
    }

    const created = repo.createAuthCode(email, 600);

    return reply.send({
      ok: true,
      email,
      expiresAt: created.expiresAt,
      delivery: config.allowDemoAuthCode ? "demo" : "email",
      ...(config.allowDemoAuthCode ? { devCode: created.code } : {}),
    });
  });

  app.post("/api/v1/auth/verify-code", async (request, reply) => {
    const parsed = VerifyCodeSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        error: "VALIDATION_ERROR",
        message:
          parsed.error.issues[0]?.message ?? "Неверный формат email или кода",
      });
    }

    const email = parsed.data.email.toLowerCase();
    if (!otpVerifyLimiter.allow(`${request.ip}:${email}`)) {
      return reply.code(429).send({
        error: "RATE_LIMITED",
        message: "Превышен лимит попыток входа. Попробуйте позже.",
      });
    }

    const verification = repo.verifyAndConsumeAuthCode(email, parsed.data.code);
    if (!verification.ok) {
      const errorMessages: Record<typeof verification.reason, string> = {
        NOT_FOUND: "Активный код не найден. Запросите новый код.",
        EXPIRED: "Срок действия кода истёк. Запросите новый код.",
        TOO_MANY_ATTEMPTS:
          "Превышено число неверных попыток. Запросите новый код.",
        INVALID_CODE: "Неверный одноразовый код.",
      };
      return reply.code(401).send({
        error: verification.reason,
        message: errorMessages[verification.reason],
      });
    }

    // Attach current anonymous workspace if caller already holds a valid workspace API key
    const existingKey = extractApiKey(request);
    const existingAuth = existingKey
      ? resolveAuthContext(repo, existingKey)
      : null;

    const { user, workspace, apiKey, createdNewWorkspace } =
      repo.findOrCreateUserWithWorkspace({
        email,
        fullName: parsed.data.fullName,
        attachWorkspaceId: existingAuth?.workspace.id,
      });

    const { token, session } = repo.createSession(user.id, workspace.id, 30);

    return reply.send({
      ok: true,
      sessionToken: token,
      expiresAt: session.expires_at,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.full_name,
      },
      workspace: {
        id: workspace.id,
        name: workspace.name,
      },
      createdNewWorkspace,
      ...(apiKey ? { workspaceApiKey: apiKey } : {}),
    });
  });

  app.get("/api/v1/auth/me", { preHandler: auth }, async (request) => {
    const workspace = request.workspace!;
    const user =
      request.user ?? repo.findUserByWorkspaceId(workspace.id) ?? null;
    const subscription = repo.getOrCreateSubscription(workspace.id);

    return {
      authenticated: true,
      workspace: {
        id: workspace.id,
        name: workspace.name,
        createdAt: workspace.created_at,
      },
      user: user
        ? {
            id: user.id,
            email: user.email,
            fullName: user.full_name,
            lastLoginAt: user.last_login_at,
          }
        : null,
      subscription,
    };
  });

  app.post("/api/v1/auth/logout", { preHandler: auth }, async (request) => {
    if (request.sessionTokenHash) {
      repo.deleteSessionByTokenHash(request.sessionTokenHash);
    }
    return { ok: true };
  });
}
