import type { FastifyRequest, FastifyReply } from "fastify";
import { sha256 } from "./crypto.js";
import type { ShieldRepository, WorkspaceRecord } from "../db/repositories.js";

declare module "fastify" {
  interface FastifyRequest {
    workspace?: WorkspaceRecord;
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
 * Builds a Fastify preHandler that verifies workspace ownership via API key hash.
 */
export function requireWorkspaceAuth(repo: ShieldRepository) {
  return async (request: AuthenticatedRequest, reply: FastifyReply) => {
    const key = extractApiKey(request);
    if (!key) {
      return reply.code(401).send({
        error: "UNAUTHORIZED",
        message:
          "Требуется ключ рабочего пространства (Authorization: Bearer ...)",
      });
    }
    const ws = repo.findWorkspaceByKeyHash(sha256(key));
    if (!ws) {
      return reply.code(401).send({
        error: "INVALID_KEY",
        message: "Недействительный ключ рабочего пространства",
      });
    }
    request.workspace = ws;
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
