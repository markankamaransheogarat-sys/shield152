import crypto from "node:crypto";

/**
 * Computes lowercase hex SHA-256 digest of input text or buffer.
 */
export function sha256(input: string | Buffer): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

/**
 * Generates a URL-safe random token of the given byte length.
 */
export function generateToken(bytes = 24): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

/**
 * Generates a 6-digit numeric PIN for 41-FZ client portal rooms.
 */
export function generateNumericPin(): string {
  return String(crypto.randomInt(100_000, 1_000_000));
}

/**
 * Hashes a portal room PIN with a random salt using scrypt.
 */
export function hashPin(pin: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(pin, salt, 32).toString("hex");
  return `${salt}:${derived}`;
}

/**
 * Verifies a portal room PIN against a stored scrypt hash in constant time.
 */
export function verifyPin(pin: string, storedHash: string): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const actual = crypto.scryptSync(pin, salt, 32);
  const expected = Buffer.from(expectedHex, "hex");
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

/**
 * Computes the chained record hash for the immutable 152-FZ consent ledger.
 */
export function computeConsentRecordHash(payload: {
  id: string;
  siteId: string;
  consentType: string;
  documentVersionHash: string;
  subjectHint: string;
  ipHash: string;
  userAgent: string;
  pageUrl: string;
  createdAt: string;
  prevHash: string;
}): string {
  const canonical = JSON.stringify([
    payload.id,
    payload.siteId,
    payload.consentType,
    payload.documentVersionHash,
    payload.subjectHint,
    payload.ipHash,
    payload.userAgent,
    payload.pageUrl,
    payload.createdAt,
    payload.prevHash,
  ]);
  return sha256(canonical);
}

/**
 * Escapes HTML special characters to prevent XSS in generated documents and proofs.
 */
export function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
