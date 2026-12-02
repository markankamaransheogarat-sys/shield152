import dns from "node:dns/promises";
import net from "node:net";

export class SsrfValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SsrfValidationError";
  }
}

/**
 * Returns true if an IPv4 or IPv6 address belongs to a private, loopback,
 * link-local, multicast, or reserved internal range.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.trim().toLowerCase();

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (cleaned.startsWith("::ffff:")) {
    const v4Part = cleaned.slice(7);
    if (net.isIPv4(v4Part)) {
      return isPrivateOrReservedIp(v4Part);
    }
  }

  if (net.isIPv4(cleaned)) {
    const octets = cleaned.split(".").map(Number);
    if (octets.length !== 4 || octets.some((n) => Number.isNaN(n))) return true;
    const [a, b] = octets as [number, number, number, number];

    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 192 && b === 0 && octets[2] === 0) return true; // 192.0.0.0/24
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  if (net.isIPv6(cleaned)) {
    if (cleaned === "::" || cleaned === "::1") return true;
    if (
      cleaned.startsWith("fe80:") ||
      cleaned.startsWith("fe9") ||
      cleaned.startsWith("fea") ||
      cleaned.startsWith("feb")
    ) {
      return true; // link-local fe80::/10
    }
    if (cleaned.startsWith("fc") || cleaned.startsWith("fd")) {
      return true; // unique local fc00::/7
    }
    if (cleaned.startsWith("ff")) {
      return true; // multicast
    }
    return false;
  }

  return true;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "ip6-localhost",
  "ip6-loopback",
]);

export interface ValidatedTarget {
  normalizedUrl: string;
  hostname: string;
  resolvedIps: string[];
}

/**
 * Normalizes a user-supplied URL/domain and verifies it does not target
 * internal or private infrastructure (unless explicitly allowed for local demos/tests).
 */
export async function validateScanTarget(
  rawInput: string,
  options: {
    allowLocal?: boolean;
    allowSelfOrigin?: string;
    allowSelfOrigins?: string[];
  } = {},
): Promise<ValidatedTarget> {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new SsrfValidationError("Укажите URL или домен сайта");
  }

  const withScheme = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new SsrfValidationError("Некорректный формат URL");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfValidationError(
      "Поддерживаются только протоколы http и https",
    );
  }

  if (parsed.username || parsed.password) {
    throw new SsrfValidationError("Учетные данные в URL запрещены");
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    throw new SsrfValidationError("Отсутствует имя хоста");
  }

  // Allow scanning the local built-in demo paths when explicitly pointing to own public/interface origin
  const parsedOrigin = parsed.origin.toLowerCase();
  const isSelfDemo =
    parsed.pathname.startsWith("/demo/") &&
    ((options.allowSelfOrigin &&
      parsedOrigin === options.allowSelfOrigin.toLowerCase()) ||
      (options.allowSelfOrigins?.some(
        (o) => o.toLowerCase() === parsedOrigin,
      ) ??
        false));

  if (options.allowLocal || isSelfDemo) {
    return {
      normalizedUrl: parsed.toString(),
      hostname,
      resolvedIps: net.isIP(hostname) ? [hostname] : ["127.0.0.1"],
    };
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new SsrfValidationError(
      "Сканирование локальных и внутренних адресов запрещено",
    );
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new SsrfValidationError(
        "Сканирование приватных IP-адресов запрещено",
      );
    }
    return {
      normalizedUrl: parsed.toString(),
      hostname,
      resolvedIps: [hostname],
    };
  }

  let records: Array<{ address: string }>;
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch {
    throw new SsrfValidationError(
      `Не удалось разрешить DNS для домена ${hostname}`,
    );
  }

  if (records.length === 0) {
    throw new SsrfValidationError(
      `Для домена ${hostname} не найдены DNS-записи`,
    );
  }

  const ips = records.map((r) => r.address);
  if (ips.some((ip) => isPrivateOrReservedIp(ip))) {
    throw new SsrfValidationError(
      `Домен ${hostname} указывает на приватный или зарезервированный IP-адрес`,
    );
  }

  return {
    normalizedUrl: parsed.toString(),
    hostname,
    resolvedIps: ips,
  };
}
