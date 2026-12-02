import fs from "node:fs";
import path from "node:path";
import type { ShieldRepository } from "../db/repositories.js";
import { generateToken, sha256 } from "../security/crypto.js";

const ALLOWED_EXTENSIONS = new Set([
  ".pdf",
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".doc",
  ".docx",
  ".xls",
  ".xlsx",
  ".txt",
]);

export const MAX_PORTAL_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

export class PortalFileValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PortalFileValidationError";
  }
}

/**
 * Sanitizes filename and verifies allowed extension (no HTML/SVG/executables).
 */
export function sanitizePortalFilename(rawName: string): {
  safeOriginalName: string;
  extension: string;
} {
  const base = path
    .basename(rawName)
    .replace(/[^\w.\-\u0400-\u04FF ]+/g, "_")
    .trim();
  const safeOriginalName = base || "document.bin";
  const extension = path.extname(safeOriginalName).toLowerCase();

  if (!ALLOWED_EXTENSIONS.has(extension)) {
    throw new PortalFileValidationError(
      `Недопустимый тип файла (${extension || "без расширения"}). Разрешены: ${Array.from(ALLOWED_EXTENSIONS).join(", ")}`,
    );
  }
  return { safeOriginalName, extension };
}

/**
 * Persists an uploaded file inside a room-scoped directory under vaultDir.
 */
export function savePortalFileToVault(
  vaultDir: string,
  roomId: string,
  rawFilename: string,
  buffer: Buffer,
): {
  safeOriginalName: string;
  storedName: string;
  sizeBytes: number;
  sha256Hash: string;
} {
  if (buffer.length === 0) {
    throw new PortalFileValidationError("Пустой файл не может быть загружен");
  }
  if (buffer.length > MAX_PORTAL_FILE_BYTES) {
    throw new PortalFileValidationError("Размер файла превышает лимит 10 МБ");
  }

  const { safeOriginalName, extension } = sanitizePortalFilename(rawFilename);
  const storedName = `${generateToken(16)}${extension}`;
  const roomDir = path.resolve(vaultDir, roomId);
  const resolvedRoot = path.resolve(vaultDir);

  if (!roomDir.startsWith(resolvedRoot + path.sep)) {
    throw new PortalFileValidationError("Некорректный путь хранения комнаты");
  }

  fs.mkdirSync(roomDir, { recursive: true });
  const targetPath = path.resolve(roomDir, storedName);
  if (!targetPath.startsWith(roomDir + path.sep)) {
    throw new PortalFileValidationError("Некорректный путь файла");
  }

  fs.writeFileSync(targetPath, buffer);

  return {
    safeOriginalName,
    storedName,
    sizeBytes: buffer.length,
    sha256Hash: sha256(buffer),
  };
}

/**
 * Resolves a stored file path safely inside vaultDir.
 */
export function resolvePortalFilePath(
  vaultDir: string,
  roomId: string,
  storedName: string,
): string | null {
  const roomDir = path.resolve(vaultDir, roomId);
  const target = path.resolve(roomDir, path.basename(storedName));
  if (!target.startsWith(roomDir + path.sep)) return null;
  if (!fs.existsSync(target)) return null;
  return target;
}

/**
 * Deletes a room directory from disk cleanly.
 */
export function removeRoomVaultDir(vaultDir: string, roomId: string): void {
  const roomDir = path.resolve(vaultDir, roomId);
  const resolvedRoot = path.resolve(vaultDir);
  if (roomDir.startsWith(resolvedRoot + path.sep) && fs.existsSync(roomDir)) {
    fs.rmSync(roomDir, { recursive: true, force: true });
  }
}

/**
 * Purges expired 41-FZ rooms from both disk storage and SQLite.
 */
export function cleanupExpiredPortalRooms(
  repo: ShieldRepository,
  vaultDir: string,
  nowIso = new Date().toISOString(),
): number {
  const expired = repo.listExpiredPortalRooms(nowIso);
  for (const room of expired) {
    removeRoomVaultDir(vaultDir, room.id);
    repo.deletePortalRoom(room.id);
  }
  return expired.length;
}
