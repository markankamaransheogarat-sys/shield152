import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { loadConfig } from "../src/config.js";
import { matchForeignHostname } from "../src/scanner/foreign-signatures.js";
import { scanWebsite } from "../src/scanner/scanner.js";
import { buildComplianceReport } from "../src/scanner/scorer.js";
import { analyzeHtmlDom } from "../src/scanner/dom-analyzer.js";

test("matchForeignHostname identifies foreign trackers and excludes Yandex Metrica", () => {
  assert.equal(
    matchForeignHostname("www.googletagmanager.com")?.id,
    "google_analytics",
  );
  assert.equal(
    matchForeignHostname("fonts.googleapis.com")?.id,
    "google_fonts",
  );
  assert.equal(
    matchForeignHostname("accounts.google.com")?.id,
    "foreign_oauth",
  );
  assert.equal(matchForeignHostname("mc.yandex.ru"), undefined);
});

test("buildComplianceReport computes high risk for vulnerable site and low risk for protected site", () => {
  const vulnDom = analyzeHtmlDom(
    `<form><input type="tel" name="phone" /><input type="checkbox" checked /> Оферта и ПДн</form>
     <a href="https://wa.me/7999000">WA</a>`,
    "https://bad.ru",
  );
  const vulnReport = buildComplianceReport({
    url: "https://bad.ru",
    hostname: "bad.ru",
    resolvedIps: ["1.2.3.4"],
    mxHosts: ["aspmx.l.google.com"],
    serverHeader: "cloudflare",
    foreignHostHint: "Cloudflare (США)",
    engine: "playwright",
    pagesScanned: ["https://bad.ru"],
    cookiesBeforeConsent: [{ name: "_ga", domain: "bad.ru" }],
    foreignRequests: [
      {
        hostname: "fonts.googleapis.com",
        signature: matchForeignHostname("fonts.googleapis.com")!,
      },
    ],
    dom: vulnDom,
    policyAudit: null,
    hasEsiaDomainReminder: true,
  });

  assert.equal(vulnReport.riskLevel, "critical");
  assert.ok(vulnReport.fineMaxRub >= 1_000_000);
  assert.ok(vulnReport.findings.some((f) => f.code === "FORM_PRECHECKED_BOX"));
  assert.ok(
    vulnReport.findings.some((f) => f.code === "FOREIGN_MESSENGERS_41FZ"),
  );

  const channelDom = analyzeHtmlDom(
    `<a href="https://t.me/thesubtext_ru">Наш Telegram</a><a href="/privacy">Политика ПДн</a><footer>ИНН 7701234567</footer>`,
    "https://media.ru",
  );
  const channelReport = buildComplianceReport({
    url: "https://media.ru",
    hostname: "media.ru",
    resolvedIps: ["1.2.3.4"],
    mxHosts: [],
    serverHeader: "nginx",
    foreignHostHint: null,
    engine: "http-fallback",
    pagesScanned: ["https://media.ru"],
    cookiesBeforeConsent: [],
    foreignRequests: [],
    dom: channelDom,
    policyAudit: null,
    hasEsiaDomainReminder: false,
  });
  assert.equal(channelReport.score, 100);
  assert.equal(channelReport.fineMaxRub, 0);
  assert.ok(
    channelReport.findings.some(
      (f) => f.code === "TELEGRAM_PUBLIC_CHANNEL_41FZ" && f.severity === "info",
    ),
  );
});

test("scanWebsite runs live Playwright scan against local test HTML fixture", async () => {
  const server = http.createServer((_req, res) => {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Set-Cookie": "_ga=123; Path=/",
    });
    res.end(`<!doctype html><html><head></head><body>
      <form><input type="tel" name="phone" /></form>
      <a href="https://t.me/myclinic_bot?start=1">Поддержка</a>
    </body></html>`);
  });

  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve()),
  );
  const addr = server.address() as { port: number };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-scan-"));

  try {
    const config = loadConfig({
      dataDir: tmpDir,
      allowLocalScanTargets: true,
      enablePlaywright: true,
    });
    const report = await scanWebsite(`http://127.0.0.1:${addr.port}/`, config);
    assert.equal(report.summary.piiForms, 1);
    assert.equal(report.summary.unprotectedForms, 1);
    assert.ok(report.findings.some((f) => f.code === "FORM_NO_CONSENT"));
    assert.ok(
      report.findings.some((f) => f.code === "FOREIGN_MESSENGERS_41FZ"),
    );
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
