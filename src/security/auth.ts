import type { FastifyRequest, FastifyReply } from "fastify";
import { sha256 } from "./crypto.js";
import type {
  ShieldRepository,
  UserRecord,
  WorkspaceRecord,
} from "../db/repositories.js";

declare module "fastify" {
  interface FastifyRequest {
    workspace?: WorkspaceRecord;
    user?: UserRecord;
    sessionTokenHash?: string;
  }
}

export type AuthenticatedRequest = FastifyRequest;

/**
 * Extracts bearer token or X-Workspace-Key header and resolves the owning workspace.
 */
export function extractApiKey(request: FastifyRequest): string | null {
  const authHeader = request.headers.authorization;
  if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token) return token;
  }
  const alt = request.headers["x-workspace-key"];
  if (typeof alt === "string" && alt.trim()) {
    return alt.trim();
  }
  return null;
}

/**
 * Resolves workspace and optional user from either a workspace API key (`sh152_*`)
 * or a 149-FZ Email OTP session token (`shs_*`).
 */
export function resolveAuthContext(
  repo: ShieldRepository,
  key: string,
): {
  workspace: WorkspaceRecord;
  user?: UserRecord;
  sessionTokenHash?: string;
} | null {
  const tokenHash = sha256(key);
  if (key.startsWith("shs_")) {
    const active = repo.findActiveSessionByTokenHash(tokenHash);
    if (!active) return null;
    return {
      workspace: active.workspace,
      user: active.user,
      sessionTokenHash: tokenHash,
    };
  }
  const ws = repo.findWorkspaceByKeyHash(tokenHash);
  if (!ws) return null;
  const owner = repo.findUserByWorkspaceId(ws.id);
  return {
    workspace: ws,
    user: owner,
  };
}

/**
 * Builds a Fastify preHandler that verifies workspace ownership via API key or session token.
 */
export function requireWorkspaceAuth(repo: ShieldRepository) {
  return async (request: AuthenticatedRequest, reply: FastifyReply) => {
    const key = extractApiKey(request);
    if (!key) {
      return reply.code(401).send({
        error: "UNAUTHORIZED",
        message:
          "Требуется авторизация (ключ рабочего пространства или токен сессии)",
      });
    }
    const resolved = resolveAuthContext(repo, key);
    if (!resolved) {
      return reply.code(401).send({
        error: "INVALID_KEY",
        message: "Недействительный ключ или истёкшая сессия",
      });
    }
    request.workspace = resolved.workspace;
    request.user = resolved.user;
    request.sessionTokenHash = resolved.sessionTokenHash;
  };
}

/**
 * Simple in-memory sliding-window rate limiter keyed by IP and route bucket.
 */
export class InMemoryRateLimiter {
  private readonly buckets = new Map<string, number[]>();

  constructor(
    private readonly maxRequests: number,
    private readonly windowMs: number,
  ) {}

  allow(key: string, nowMs = Date.now()): boolean {
    const cutoff = nowMs - this.windowMs;
    const timestamps = (this.buckets.get(key) ?? []).filter(
      (ts) => ts > cutoff,
    );
    if (timestamps.length >= this.maxRequests) {
      this.buckets.set(key, timestamps);
      return false;
    }
    timestamps.push(nowMs);
    this.buckets.set(key, timestamps);
    return true;
  }
}
