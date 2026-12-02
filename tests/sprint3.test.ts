import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import type { SiteRecord } from "../src/db/repositories.js";
import { renderAuditReportHtml } from "../src/docs/audit-report.js";
import { dispatchMonitorAlerts } from "../src/monitor/notifier.js";
import { buildWordPressPluginZip } from "../src/plugins/wordpress.js";
import { analyzeHtmlDom } from "../src/scanner/dom-analyzer.js";
import { buildComplianceReport } from "../src/scanner/scorer.js";

test("buildWordPressPluginZip produces a valid ZIP archive with preconfigured site_id and Google Fonts blocker", () => {
  const fakeSite: SiteRecord = {
    id: "site_wp_demo1",
    workspace_id: "ws_1",
    domain: "clinic.ru",
    url: "https://clinic.ru",
    company_name: "ООО Клиника",
    inn: "7707083893",
    ogrn: "",
    contact_email: "",
    legal_address: "",
    rkn_reg_number: "",
    monitoring_enabled: 1,
    notify_telegram_chat_id: "",
    notify_webhook_url: "",
    widget_config_json: "{}",
    last_scan_id: null,
    last_score: null,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

  const zipBuf = buildWordPressPluginZip(fakeSite, "https://shield152.ru");
  assert.equal(zipBuf.subarray(0, 2).toString("utf8"), "PK");

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-wp-"));
  const zipPath = path.join(tmpDir, "plugin.zip");
  fs.writeFileSync(zipPath, zipBuf);

  try {
    // Verify integrity via Python zipfile module (standard across Linux)
    const out = execFileSync(
      "python3",
      [
        "-c",
        `import zipfile, sys; z = zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; print("\\n".join(z.namelist())); print("---PHP---"); print(z.read("shield152-compliance/shield152-compliance.php").decode())`,
        zipPath,
      ],
      { encoding: "utf8" },
    );
    assert.ok(out.includes("shield152-compliance/shield152-compliance.php"));
    assert.ok(out.includes("shield152-compliance/readme.txt"));
    assert.ok(out.includes("site_wp_demo1"));
    assert.ok(out.includes("fonts.googleapis.com"));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("dispatchMonitorAlerts sends HMAC-SHA256 signed webhook payload", async () => {
  let receivedBody = "";
  let receivedSig = "";
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      receivedBody = Buffer.concat(chunks).toString("utf8");
      receivedSig = String(req.headers["x-shield152-signature"] ?? "");
      res.writeHead(200);
      res.end("ok");
    });
  });

  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve()),
  );
  const addr = server.address() as { port: number };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-hook-"));

  try {
    const config = loadConfig({ dataDir: tmpDir, allowLocalScanTargets: true });
    const site: SiteRecord = {
      id: "site_hook_1",
      workspace_id: "ws_1",
      domain: "shop.ru",
      url: "https://shop.ru",
      company_name: "",
      inn: "",
      ogrn: "",
      contact_email: "",
      legal_address: "",
      rkn_reg_number: "",
      monitoring_enabled: 1,
      notify_telegram_chat_id: "",
      notify_webhook_url: `http://127.0.0.1:${addr.port}/webhook`,
      widget_config_json: "{}",
      last_scan_id: null,
      last_score: null,
      created_at: "",
      updated_at: "",
    };

    const outcome = await dispatchMonitorAlerts(
      site,
      [
        {
          id: "alrt_1",
          site_id: site.id,
          scan_id: "scan_1",
          severity: "critical",
          title: "Форма без чекбокса",
          details: "Форма #1",
          acknowledged: 0,
          created_at: new Date().toISOString(),
        },
      ],
      config,
    );

    assert.equal(outcome.webhookSent, true);
    assert.ok(receivedSig.startsWith("sha256="));
    const parsed = JSON.parse(receivedBody);
    assert.equal(parsed.event, "shield152.compliance_alert");
    assert.equal(parsed.alerts[0].title, "Форма без чекбокса");
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("renderAuditReportHtml supports White-Label agency branding and escapes XSS", () => {
  const dom = analyzeHtmlDom(
    `<form><input type="tel" name="phone" /></form>`,
    "https://client.ru",
  );
  const report = buildComplianceReport({
    url: "https://client.ru",
    hostname: "client.ru",
    resolvedIps: ["1.2.3.4"],
    mxHosts: [],
    serverHeader: "nginx",
    foreignHostHint: null,
    engine: "http-fallback",
    pagesScanned: ["https://client.ru"],
    cookiesBeforeConsent: [],
    foreignRequests: [],
    dom,
    policyAudit: null,
    hasEsiaDomainReminder: true,
  });

  const html = renderAuditReportHtml(report, {
    agencyName: 'Студия <script>alert(1)</script> "Альфа"',
    agencyContacts: "ceo@alpha.ru",
    clientCompany: "ООО Клиент",
    hidePlatformBranding: true,
  });

  assert.equal(html.includes("<script>alert(1)</script>"), false);
  assert.ok(html.includes("ceo@alpha.ru"));
  assert.ok(html.includes("ООО Клиент"));
  assert.equal(html.includes("Сформировано платформой Щит-152"), false);
});

test("Sprint 3 API endpoints serve WordPress ZIP and White-Label audit report", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-s3-"));
  const config = loadConfig({
    dataDir: tmpDir,
    enablePlaywright: false,
    allowLocalScanTargets: true,
  });
  const ctx = await buildApp(config);

  try {
    const ws = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/workspaces",
      payload: { name: "Agency WS" },
    });
    const { apiKey } = ws.json();

    const siteRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/sites",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: { url: "https://77.88.55.242/", companyName: "ООО Тест" },
    });
    const siteId = siteRes.json().site.id;

    const zipRes = await ctx.app.inject({
      method: "GET",
      url: `/api/v1/sites/${siteId}/wordpress-plugin.zip`,
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    assert.equal(zipRes.statusCode, 200);
    assert.equal(zipRes.headers["content-type"], "application/zip");
    assert.equal(zipRes.rawPayload.subarray(0, 2).toString("utf8"), "PK");

    const scanRecord = ctx.repo.saveScan({
      siteId,
      url: "https://77.88.55.242/",
      hostname: "77.88.55.242",
      score: 75,
      fineMinRub: 10000,
      fineMaxRub: 30000,
      fingerprintHash: "abc123",
      report: buildComplianceReport({
        url: "https://77.88.55.242/",
        hostname: "77.88.55.242",
        resolvedIps: ["77.88.55.242"],
        mxHosts: [],
        serverHeader: "nginx",
        foreignHostHint: null,
        engine: "http-fallback",
        pagesScanned: ["https://77.88.55.242/"],
        cookiesBeforeConsent: [],
        foreignRequests: [],
        dom: analyzeHtmlDom(
          "<html><body></body></html>",
          "https://77.88.55.242/",
        ),
        policyAudit: null,
        hasEsiaDomainReminder: false,
      }),
    });

    const wlRes = await ctx.app.inject({
      method: "GET",
      url: `/api/v1/scans/${scanRecord.id}/report?agencyName=WebStudio&hideBrand=1`,
    });
    assert.equal(wlRes.statusCode, 200);
    assert.ok(wlRes.body.includes("WebStudio"));
  } finally {
    await ctx.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
