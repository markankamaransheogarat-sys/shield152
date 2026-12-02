import fs from "node:fs";
import type { FastifyInstance } from "fastify";
import { z } from "zod";
import type { AppConfig } from "../config.js";
import type { PortalRoomRecord, ShieldRepository } from "../db/repositories.js";
import {
  cleanupExpiredPortalRooms,
  PortalFileValidationError,
  removeRoomVaultDir,
  resolvePortalFilePath,
  savePortalFileToVault,
} from "../portal/vault.js";
import { requireWorkspaceAuth } from "../security/auth.js";
import { generateNumericPin, hashPin, verifyPin } from "../security/crypto.js";

const createRoomSchema = z.object({
  siteId: z.string().optional(),
  title: z.string().min(2).max(160),
  clientName: z.string().min(1).max(120),
  ttlDays: z.number().int().min(1).max(90).optional(),
});

const messageSchema = z.object({
  senderName: z.string().min(1).max(80).optional(),
  body: z.string().min(1).max(4000),
});

function isRoomExpired(room: PortalRoomRecord): boolean {
  return new Date(room.expires_at).getTime() <= Date.now();
}

export function registerPortalRoutes(
  app: FastifyInstance,
  repo: ShieldRepository,
  config: AppConfig,
): void {
  const auth = requireWorkspaceAuth(repo);

  // Operator: create a protected 41-FZ room
  app.post(
    "/api/v1/portal/rooms",
    { preHandler: auth },
    async (request, reply) => {
      const parsed = createRoomSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          error: "INVALID_INPUT",
          message: "Укажите название сделки/комнаты и имя клиента",
        });
      }

      if (parsed.data.siteId) {
        const site = repo.getSiteById(parsed.data.siteId);
        if (!site || site.workspace_id !== request.workspace!.id) {
          return reply
            .code(404)
            .send({ error: "SITE_NOT_FOUND", message: "Сайт не найден" });
        }
      }

      const pin = generateNumericPin();
      const ttlDays = parsed.data.ttlDays ?? 14;
      const expiresAt = new Date(
        Date.now() + ttlDays * 86_400_000,
      ).toISOString();

      const room = repo.createPortalRoom({
        workspaceId: request.workspace!.id,
        siteId: parsed.data.siteId ?? null,
        title: parsed.data.title.trim(),
        clientName: parsed.data.clientName.trim(),
        pinHash: hashPin(pin),
        expiresAt,
      });

      return reply.code(201).send({
        room: {
          id: room.id,
          title: room.title,
          clientName: room.client_name,
          token: room.token,
          portalUrl: `${config.publicBaseUrl}/portal/${room.token}`,
          expiresAt: room.expires_at,
          createdAt: room.created_at,
        },
        pin,
      });
    },
  );

  app.get(
    "/api/v1/portal/rooms",
    { preHandler: auth },
    async (request, reply) => {
      cleanupExpiredPortalRooms(repo, config.vaultDir);
      const rooms = repo
        .listPortalRoomsByWorkspace(request.workspace!.id)
        .map((r) => ({
          id: r.id,
          title: r.title,
          clientName: r.client_name,
          token: r.token,
          portalUrl: `${config.publicBaseUrl}/portal/${r.token}`,
          expiresAt: r.expires_at,
          createdAt: r.created_at,
        }));
      return reply.send({ rooms });
    },
  );

  app.get<{ Params: { roomId: string } }>(
    "/api/v1/portal/rooms/:roomId/details",
    { preHandler: auth },
    async (request, reply) => {
      const room = repo.getPortalRoomById(request.params.roomId);
      if (!room || room.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Комната не найдена" });
      }
      return reply.send({
        room: {
          id: room.id,
          title: room.title,
          clientName: room.client_name,
          portalUrl: `${config.publicBaseUrl}/portal/${room.token}`,
          expiresAt: room.expires_at,
        },
        messages: repo.listPortalMessages(room.id),
        files: repo.listPortalFiles(room.id),
      });
    },
  );

  app.post<{ Params: { roomId: string } }>(
    "/api/v1/portal/rooms/:roomId/messages",
    { preHandler: auth },
    async (request, reply) => {
      const room = repo.getPortalRoomById(request.params.roomId);
      if (!room || room.workspace_id !== request.workspace!.id) {
        return reply
          .code(404)
          .send({ error: "NOT_FOUND", message: "Комната не найдена" });
      }
      const parsed = messageSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply
          .code(400)
          .send({ error: "INVALID_INPUT", message: "Пустое сообщение" });
      }
      const msg = repo.addPortalMessage({
        roomId: room.id,
        senderRole: "operator",
        senderName: parsed.data.senderName?.trim() || "Менеджер компании",
        body: parsed.data.body.trim(),
      });
      return reply.code(201).send({ message: msg });
    },
  );

  app.get<{ Params: { roomId: string; fileId: string } }>(
    "/api/v1/portal/rooms/:roomId/files/:fileId",
    { preHandler: auth },
    async (request, reply) => {
      const room = repo.getPortalRoomById(request.params.roomId);
      if (!room || room.workspace_id !== request.workspace!.id) {
        return reply.code(404).send({ error: "NOT_FOUND" });
      }
      const file = repo.getPortalFileById(request.params.fileId, room.id);
      if (!file) return reply.code(404).send({ error: "FILE_NOT_FOUND" });
      const filePath = resolvePortalFilePath(
        config.vaultDir,
        room.id,
        file.stored_name,
      );
      if (!filePath) return reply.code(404).send({ error: "FILE_MISSING" });

      return reply
        .header("X-Content-Type-Options", "nosniff")
        .header(
          "Content-Disposition",
          `attachment; filename*=UTF-8''${encodeURIComponent(file.original_name)}`,
        )
        .type("application/octet-stream")
        .send(fs.createReadStream(filePath));
    },
  );

  app.delete<{ Params: { roomId: string } }>(
    "/api/v1/portal/rooms/:roomId",
    { preHandler: auth },
    async (request, reply) => {
      const room = repo.getPortalRoomById(request.params.roomId);
      if (!room || room.workspace_id !== request.workspace!.id) {
        return reply.code(404).send({ error: "NOT_FOUND" });
      }
      removeRoomVaultDir(config.vaultDir, room.id);
      repo.deletePortalRoom(room.id);
      return reply.send({ ok: true });
    },
  );

  // --- Client-facing public 41-FZ portal routes (PIN protected) ---

  const verifyClientRoom = (
    token: string,
    pinHeader: string | string[] | undefined,
  ):
    | { ok: true; room: PortalRoomRecord }
    | { ok: false; error: 403 | 404 | 410; message: string } => {
    const room = repo.getPortalRoomByToken(token);
    if (!room) return { ok: false, error: 404, message: "Комната не найдена" };
    if (isRoomExpired(room))
      return { ok: false, error: 410, message: "Срок действия комнаты истёк" };
    const pin = typeof pinHeader === "string" ? pinHeader.trim() : "";
    if (!pin || !verifyPin(pin, room.pin_hash)) {
      return { ok: false, error: 403, message: "Неверный PIN-код доступа" };
    }
    return { ok: true, room };
  };

  app.post<{ Params: { token: string }; Body: { pin?: string } }>(
    "/api/v1/portal/public/:token/auth",
    async (request, reply) => {
      const pin = request.body?.pin ?? "";
      const res = verifyClientRoom(request.params.token, pin);
      if (!res.ok) {
        return reply
          .code(res.error)
          .send({ error: "PORTAL_ACCESS_DENIED", message: res.message });
      }
      return reply.send({
        room: {
          title: res.room.title,
          clientName: res.room.client_name,
          expiresAt: res.room.expires_at,
        },
        messages: repo.listPortalMessages(res.room.id),
        files: repo.listPortalFiles(res.room.id),
      });
    },
  );

  app.post<{ Params: { token: string } }>(
    "/api/v1/portal/public/:token/messages",
    async (request, reply) => {
      const res = verifyClientRoom(
        request.params.token,
        request.headers["x-portal-pin"],
      );
      if (!res.ok) {
        return reply
          .code(res.error)
          .send({ error: "PORTAL_ACCESS_DENIED", message: res.message });
      }
      const parsed = messageSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply
          .code(400)
          .send({ error: "INVALID_INPUT", message: "Введите текст сообщения" });
      }
      const msg = repo.addPortalMessage({
        roomId: res.room.id,
        senderRole: "client",
        senderName: parsed.data.senderName?.trim() || res.room.client_name,
        body: parsed.data.body.trim(),
      });
      return reply.code(201).send({ message: msg });
    },
  );

  app.post<{ Params: { token: string } }>(
    "/api/v1/portal/public/:token/files",
    async (request, reply) => {
      const res = verifyClientRoom(
        request.params.token,
        request.headers["x-portal-pin"],
      );
      if (!res.ok) {
        return reply
          .code(res.error)
          .send({ error: "PORTAL_ACCESS_DENIED", message: res.message });
      }

      const filePart = await request.file();
      if (!filePart) {
        return reply
          .code(400)
          .send({ error: "NO_FILE", message: "Файл не передан" });
      }

      const buffer = await filePart.toBuffer();
      try {
        const saved = savePortalFileToVault(
          config.vaultDir,
          res.room.id,
          filePart.filename,
          buffer,
        );
        const record = repo.addPortalFile({
          roomId: res.room.id,
          senderRole: "client",
          originalName: saved.safeOriginalName,
          storedName: saved.storedName,
          mimeType: filePart.mimetype || "application/octet-stream",
          sizeBytes: saved.sizeBytes,
          sha256Hash: saved.sha256Hash,
        });
        return reply.code(201).send({ file: record });
      } catch (err) {
        if (err instanceof PortalFileValidationError) {
          return reply
            .code(400)
            .send({ error: "INVALID_FILE", message: err.message });
        }
        throw err;
      }
    },
  );

  app.get<{ Params: { token: string; fileId: string } }>(
    "/api/v1/portal/public/:token/files/:fileId",
    async (request, reply) => {
      const res = verifyClientRoom(
        request.params.token,
        request.headers["x-portal-pin"],
      );
      if (!res.ok) {
        return reply
          .code(res.error)
          .send({ error: "PORTAL_ACCESS_DENIED", message: res.message });
      }
      const file = repo.getPortalFileById(request.params.fileId, res.room.id);
      if (!file) return reply.code(404).send({ error: "FILE_NOT_FOUND" });
      const filePath = resolvePortalFilePath(
        config.vaultDir,
        res.room.id,
        file.stored_name,
      );
      if (!filePath) return reply.code(404).send({ error: "FILE_MISSING" });

      return reply
        .header("X-Content-Type-Options", "nosniff")
        .header(
          "Content-Disposition",
          `attachment; filename*=UTF-8''${encodeURIComponent(file.original_name)}`,
        )
        .type("application/octet-stream")
        .send(fs.createReadStream(filePath));
    },
  );

  app.get("/portal/:token", async (_request, reply) => {
    return reply.sendFile("portal.html");
  });
}
