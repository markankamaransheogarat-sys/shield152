import dns from "node:dns/promises";
import fs from "node:fs";
import os from "node:os";
import { chromium } from "playwright-core";
import type { AppConfig } from "../config.js";
import { isPrivateOrReservedIp, validateScanTarget } from "../security/ssrf.js";
import { selectPriorityInternalUrls } from "./crawler.js";
import { analyzeHtmlDom, type DomAnalysisResult } from "./dom-analyzer.js";
import {
  FOREIGN_HOSTING_HEADER_HINTS,
  FOREIGN_SCRIPT_SIGNATURES,
  matchForeignHostname,
  type ForeignSignature,
} from "./foreign-signatures.js";
import {
  auditPrivacyPolicyHtml,
  type PolicyAuditResult,
} from "./policy-auditor.js";
import {
  buildComplianceReport,
  type ComplianceReport,
  type ScanTelemetry,
} from "./scorer.js";

export interface ScanOptions {
  allowLocal?: boolean;
  timeoutMs?: number;
  maxExtraPages?: number;
}

function mergeDomResults(results: DomAnalysisResult[]): DomAnalysisResult {
  const first = results[0]!;
  let formCounter = 0;
  const forms = results.flatMap((r) =>
    r.forms.map((f) => ({ ...f, index: formCounter++ })),
  );

  const privacyUrl =
    results.find((r) => r.privacyPolicyUrl)?.privacyPolicyUrl ?? null;

  return {
    title: first.title,
    hasShieldWidget: results.some((r) => r.hasShieldWidget),
    forms,
    hasPrivacyPolicyLink: results.some((r) => r.hasPrivacyPolicyLink),
    privacyPolicyUrl: privacyUrl,
    hasSeparateConsentPageLink: results.some(
      (r) => r.hasSeparateConsentPageLink,
    ),
    hasCookieBannerMarkup: results.some((r) => r.hasCookieBannerMarkup),
    hasCookieRejectOption: results.some((r) => r.hasCookieRejectOption),
    hasGoogleRecaptchaUrl: results.some((r) => r.hasGoogleRecaptchaUrl),
    detectedInns: Array.from(new Set(results.flatMap((r) => r.detectedInns))),
    detectedOgrns: Array.from(new Set(results.flatMap((r) => r.detectedOgrns))),
    foreignMessengerLinks: results.flatMap((r) => r.foreignMessengerLinks),
    foreignOauthButtons: results.flatMap((r) => r.foreignOauthButtons),
    staticResourceHostnames: Array.from(
      new Set(results.flatMap((r) => r.staticResourceHostnames)),
    ),
  };
}

/**
 * Performs a multi-page compliance scan + Privacy Policy content audit
 * using Playwright Chromium (with HTTP/Cheerio fallback).
 */
export async function scanWebsite(
  rawUrl: string,
  config: AppConfig,
  options: ScanOptions = {},
): Promise<ComplianceReport> {
  const allowLocal = options.allowLocal ?? config.allowLocalScanTargets;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const maxExtraPages = options.maxExtraPages ?? 4;

  const selfOrigins = [
    `http://localhost:${config.port}`,
    `http://127.0.0.1:${config.port}`,
  ];
  for (const entries of Object.values(os.networkInterfaces())) {
    for (const entry of entries ?? []) {
      if (entry.family === "IPv4") {
        selfOrigins.push(`http://${entry.address}:${config.port}`);
      }
    }
  }

  const target = await validateScanTarget(rawUrl, {
    allowLocal,
    allowSelfOrigin: config.publicBaseUrl,
    allowSelfOrigins: selfOrigins,
  });

  // Resolve MX records best-effort
  let mxHosts: string[] = [];
  if (!allowLocal && !/^\d+\.\d+\.\d+\.\d+$/.test(target.hostname)) {
    try {
      const mx = await dns.resolveMx(target.hostname);
      mxHosts = mx.map((entry) => entry.exchange.toLowerCase());
    } catch {
      mxHosts = [];
    }
  }

  let serverHeader = "";
  let cookiesBeforeConsent: Array<{ name: string; domain: string }> = [];
  const foreignRequestMap = new Map<
    string,
    { hostname: string; signature: ForeignSignature }
  >();
  const domResults: DomAnalysisResult[] = [];
  const htmlByUrl = new Map<string, string>();
  const pagesScanned: string[] = [];
  let engine: "playwright" | "http-fallback" = "http-fallback";

  const configuredPath = config.chromiumPath;
  const resolvedExecutablePath =
    configuredPath && fs.existsSync(configuredPath)
      ? configuredPath
      : fs.existsSync(chromium.executablePath())
        ? chromium.executablePath()
        : undefined;

  const canUsePlaywright =
    config.enablePlaywright && Boolean(resolvedExecutablePath);

  if (canUsePlaywright) {
    try {
      const browser = await chromium.launch({
        executablePath: resolvedExecutablePath,
        headless: true,
        args: [
          "--no-sandbox",
          "--disable-setuid-sandbox",
          "--disable-dev-shm-usage",
        ],
      });

      try {
        const context = await browser.newContext({
          ignoreHTTPSErrors: true,
          userAgent:
            "Shield152-ComplianceScanner/1.0 (+https://shield152.local; Russian 152-FZ Audit)",
        });

        const page = await context.newPage();

        await page.route("**/*", async (route) => {
          const reqUrl = route.request().url();
          try {
            const parsed = new URL(reqUrl);
            if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
              return route.abort();
            }
            const reqHost = parsed.hostname.toLowerCase();
            if (
              !allowLocal &&
              reqHost !== target.hostname &&
              isPrivateOrReservedIp(reqHost)
            ) {
              return route.abort();
            }
            const sig = matchForeignHostname(reqHost);
            if (sig && !foreignRequestMap.has(reqHost)) {
              foreignRequestMap.set(reqHost, {
                hostname: reqHost,
                signature: sig,
              });
            }
            if (/google\.com\/recaptcha/i.test(reqUrl)) {
              const recaptchaSig = FOREIGN_SCRIPT_SIGNATURES.find(
                (s) => s.id === "google_recaptcha",
              );
              if (
                recaptchaSig &&
                !foreignRequestMap.has("www.google.com/recaptcha")
              ) {
                foreignRequestMap.set("www.google.com/recaptcha", {
                  hostname: "www.google.com/recaptcha",
                  signature: recaptchaSig,
                });
              }
            }
          } catch {
            return route.abort();
          }
          return route.continue();
        });

        const mainResponse = await page.goto(target.normalizedUrl, {
          waitUntil: "domcontentloaded",
          timeout: timeoutMs,
        });

        if (mainResponse) {
          const headers = mainResponse.headers();
          serverHeader = [
            headers["server"],
            headers["via"],
            headers["cf-ray"] ? "cloudflare" : "",
          ]
            .filter(Boolean)
            .join(" ");
        }

        await page.waitForTimeout(700);
        const primaryHtml = await page.content();
        htmlByUrl.set(target.normalizedUrl, primaryHtml);
        pagesScanned.push(target.normalizedUrl);
        domResults.push(analyzeHtmlDom(primaryHtml, target.normalizedUrl));

        const rawCookies = await context.cookies();
        cookiesBeforeConsent = rawCookies.map((c) => ({
          name: c.name,
          domain: c.domain,
        }));

        // Multi-page crawl of high-priority internal pages
        const extraUrls = selectPriorityInternalUrls(
          primaryHtml,
          target.normalizedUrl,
          maxExtraPages,
        );
        for (const extraUrl of extraUrls) {
          try {
            await page.goto(extraUrl, {
              waitUntil: "domcontentloaded",
              timeout: 6_000,
            });
            await page.waitForTimeout(250);
            const subHtml = await page.content();
            htmlByUrl.set(extraUrl, subHtml);
            pagesScanned.push(extraUrl);
            domResults.push(analyzeHtmlDom(subHtml, extraUrl));
          } catch {
            // Skip unreachable subpage cleanly
          }
        }

        engine = "playwright";
      } finally {
        await browser.close();
      }
    } catch {
      engine = "http-fallback";
      domResults.length = 0;
      pagesScanned.length = 0;
      htmlByUrl.clear();
    }
  }

  if (engine === "http-fallback") {
    const fetchPage = async (urlToFetch: string, isPrimary: boolean) => {
      const controller = new AbortController();
      const timer = setTimeout(
        () => controller.abort(),
        isPrimary ? timeoutMs : 6_000,
      );
      try {
        const response = await fetch(urlToFetch, {
          signal: controller.signal,
          headers: {
            "User-Agent": "Shield152-ComplianceScanner/1.0",
            Accept: "text/html,application/xhtml+xml",
          },
          redirect: "follow",
        });
        if (isPrimary) {
          serverHeader = [
            response.headers.get("server"),
            response.headers.get("via"),
            response.headers.get("cf-ray") ? "cloudflare" : "",
          ]
            .filter(Boolean)
            .join(" ");

          const setCookie = response.headers.get("set-cookie");
          if (setCookie) {
            const cookieName = setCookie.split("=")[0]?.trim();
            if (cookieName) {
              cookiesBeforeConsent.push({
                name: cookieName,
                domain: target.hostname,
              });
            }
          }
        }
        return await response.text();
      } finally {
        clearTimeout(timer);
      }
    };

    const primaryHtml = await fetchPage(target.normalizedUrl, true);
    htmlByUrl.set(target.normalizedUrl, primaryHtml);
    pagesScanned.push(target.normalizedUrl);
    domResults.push(analyzeHtmlDom(primaryHtml, target.normalizedUrl));

    const extraUrls = selectPriorityInternalUrls(
      primaryHtml,
      target.normalizedUrl,
      maxExtraPages,
    );
    for (const extraUrl of extraUrls) {
      try {
        const subHtml = await fetchPage(extraUrl, false);
        htmlByUrl.set(extraUrl, subHtml);
        pagesScanned.push(extraUrl);
        domResults.push(analyzeHtmlDom(subHtml, extraUrl));
      } catch {
        // Ignore individual subpage fetch failure
      }
    }
  }

  const dom = mergeDomResults(domResults);

  // Check static resource hostnames across all crawled pages
  for (const resHost of dom.staticResourceHostnames) {
    const sig = matchForeignHostname(resHost);
    if (sig && !foreignRequestMap.has(resHost)) {
      foreignRequestMap.set(resHost, { hostname: resHost, signature: sig });
    }
  }
  if (
    dom.hasGoogleRecaptchaUrl &&
    !foreignRequestMap.has("www.google.com/recaptcha")
  ) {
    const recaptchaSig = FOREIGN_SCRIPT_SIGNATURES.find(
      (s) => s.id === "google_recaptcha",
    );
    if (recaptchaSig) {
      foreignRequestMap.set("www.google.com/recaptcha", {
        hostname: "www.google.com/recaptcha",
        signature: recaptchaSig,
      });
    }
  }

  // Audit Privacy Policy page text if discovered (reuse already crawled HTML or fetch same-origin policy URL)
  let policyAudit: PolicyAuditResult | null = null;
  if (
    dom.privacyPolicyUrl &&
    !dom.privacyPolicyUrl.startsWith("http://#") &&
    !dom.privacyPolicyUrl.endsWith("#")
  ) {
    try {
      const policyParsed = new URL(dom.privacyPolicyUrl);
      if (
        policyParsed.hostname.toLowerCase() === target.hostname.toLowerCase()
      ) {
        let policyHtml = htmlByUrl.get(dom.privacyPolicyUrl);
        if (!policyHtml) {
          const ctrl = new AbortController();
          const t = setTimeout(() => ctrl.abort(), 5_000);
          try {
            const pRes = await fetch(dom.privacyPolicyUrl, {
              signal: ctrl.signal,
              headers: { "User-Agent": "Shield152-ComplianceScanner/1.0" },
            });
            if (pRes.ok) {
              policyHtml = await pRes.text();
              pagesScanned.push(dom.privacyPolicyUrl);
            }
          } finally {
            clearTimeout(t);
          }
        }
        if (policyHtml) {
          policyAudit = auditPrivacyPolicyHtml(
            policyHtml,
            dom.privacyPolicyUrl,
            dom.detectedInns,
          );
        }
      }
    } catch {
      policyAudit = null;
    }
  }

  const hintMatch = FOREIGN_HOSTING_HEADER_HINTS.find((h) =>
    h.pattern.test(serverHeader),
  );

  const telemetry: ScanTelemetry = {
    url: target.normalizedUrl,
    hostname: target.hostname,
    resolvedIps: target.resolvedIps,
    mxHosts,
    serverHeader,
    foreignHostHint: hintMatch?.provider ?? null,
    engine,
    pagesScanned: Array.from(new Set(pagesScanned)),
    cookiesBeforeConsent,
    foreignRequests: Array.from(foreignRequestMap.values()),
    dom,
    policyAudit,
    hasEsiaDomainReminder: /\.(ru|su|xn--p1ai)$/i.test(target.hostname),
  };

  return buildComplianceReport(telemetry);
}
