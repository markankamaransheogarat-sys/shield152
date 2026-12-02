import * as cheerio from "cheerio";

const HIGH_PRIORITY_PATTERNS: Array<{ pattern: RegExp; weight: number }> = [
  { pattern: /(privacy|politika|policy|confiden|pdn|personal)/i, weight: 100 },
  { pattern: /(consent|soglasi)/i, weight: 95 },
  {
    pattern: /(contact|kontakty|rekvizit|requisites|about|o-nas)/i,
    weight: 85,
  },
  {
    pattern: /(login|signin|auth|register|signup|cabinet|lk\b|profile)/i,
    weight: 80,
  },
  {
    pattern: /(cart|checkout|order|zakaz|zapis|booking|appointment|form)/i,
    weight: 75,
  },
  { pattern: /(oferta|terms|agreement|dogovor)/i, weight: 65 },
];

const SKIP_EXTENSIONS =
  /\.(pdf|jpg|jpeg|png|webp|gif|svg|css|js|woff2?|ttf|ico|xml|json|zip|rar|mp4|mp3)$/i;

/**
 * Extracts and ranks same-origin internal page URLs most likely to hold
 * forms, privacy policies, OAuth buttons, or operator requisites.
 */
export function selectPriorityInternalUrls(
  html: string,
  baseUrl: string,
  maxExtraPages = 4,
): string[] {
  const $ = cheerio.load(html);
  const base = new URL(baseUrl);
  const scored = new Map<string, number>();

  $("a[href]").each((_, el) => {
    const rawHref = ($(el).attr("href") ?? "").trim();
    if (
      !rawHref ||
      rawHref.startsWith("#") ||
      rawHref.startsWith("mailto:") ||
      rawHref.startsWith("tel:") ||
      rawHref.startsWith("javascript:")
    ) {
      return;
    }

    let resolved: URL;
    try {
      resolved = new URL(rawHref, baseUrl);
    } catch {
      return;
    }

    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return;
    if (resolved.hostname.toLowerCase() !== base.hostname.toLowerCase()) return;

    // Strip hash and ignore identical base page
    resolved.hash = "";
    const normalized = resolved.toString();
    if (normalized === base.toString()) return;
    if (SKIP_EXTENSIONS.test(resolved.pathname)) return;

    const anchorText = $(el).text().trim();
    const signal = `${resolved.pathname} ${anchorText}`;

    let weight = 10;
    for (const rule of HIGH_PRIORITY_PATTERNS) {
      if (rule.pattern.test(signal)) {
        weight = Math.max(weight, rule.weight);
      }
    }

    const prev = scored.get(normalized) ?? 0;
    if (weight > prev) {
      scored.set(normalized, weight);
    }
  });

  return Array.from(scored.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, maxExtraPages)
    .map(([url]) => url);
}
