import dns from "node:dns/promises";
import fs from "node:fs";
import os from "node:os";
import { chromium } from "playwright-core";
import type { AppConfig } from "../config.js";
import { isPrivateOrReservedIp, validateScanTarget } from "../security/ssrf.js";
import { analyzeHtmlDom } from "./dom-analyzer.js";
import {
  FOREIGN_HOSTING_HEADER_HINTS,
  FOREIGN_SCRIPT_SIGNATURES,
  matchForeignHostname,
  type ForeignSignature,
} from "./foreign-signatures.js";
import {
  buildComplianceReport,
  type ComplianceReport,
  type ScanTelemetry,
} from "./scorer.js";

export interface ScanOptions {
  allowLocal?: boolean;
  timeoutMs?: number;
}

/**
 * Performs a real compliance scan on a target URL using DNS checks,
 * Playwright Chromium network/cookie/DOM inspection (with HTTP fallback).
 */
export async function scanWebsite(
  rawUrl: string,
  config: AppConfig,
  options: ScanOptions = {},
): Promise<ComplianceReport> {
  const allowLocal = options.allowLocal ?? config.allowLocalScanTargets;
  const timeoutMs = options.timeoutMs ?? 15_000;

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

  let html = "";
  let serverHeader = "";
  let cookiesBeforeConsent: Array<{ name: string; domain: string }> = [];
  const foreignRequestMap = new Map<
    string,
    { hostname: string; signature: ForeignSignature }
  >();
  let engine: "playwright" | "http-fallback" = "http-fallback";

  const canUsePlaywright =
    config.enablePlaywright && fs.existsSync(config.chromiumPath);

  if (canUsePlaywright) {
    try {
      const browser = await chromium.launch({
        executablePath: config.chromiumPath,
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
            // Block private IPs inside browser requests unless scanning allowed local target on same host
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

        await page.waitForTimeout(800);
        html = await page.content();
        const rawCookies = await context.cookies();
        cookiesBeforeConsent = rawCookies.map((c) => ({
          name: c.name,
          domain: c.domain,
        }));
        engine = "playwright";
      } finally {
        await browser.close();
      }
    } catch {
      // Fallback to HTTP fetch below if Playwright fails on target
      engine = "http-fallback";
    }
  }

  if (engine === "http-fallback") {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(target.normalizedUrl, {
        signal: controller.signal,
        headers: {
          "User-Agent": "Shield152-ComplianceScanner/1.0",
          Accept: "text/html,application/xhtml+xml",
        },
        redirect: "follow",
      });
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
      html = await response.text();
    } finally {
      clearTimeout(timer);
    }
  }

  const dom = analyzeHtmlDom(html, target.normalizedUrl);

  // Also check static resource hostnames from HTML (in case requests didn't fire or fallback mode ran)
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
    cookiesBeforeConsent,
    foreignRequests: Array.from(foreignRequestMap.values()),
    dom,
    hasEsiaDomainReminder: /\.(ru|su|xn--p1ai)$/i.test(target.hostname),
  };

  return buildComplianceReport(telemetry);
}
