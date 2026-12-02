import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig } from "../src/config.js";
import {
  lookupCompanyAndRknByInn,
  validateInnChecksum,
  validateOgrnChecksum,
} from "../src/integrations/egrul-rkn.js";
import { selectPriorityInternalUrls } from "../src/scanner/crawler.js";
import { auditPrivacyPolicyHtml } from "../src/scanner/policy-auditor.js";
import { scanWebsite } from "../src/scanner/scanner.js";

test("selectPriorityInternalUrls prioritizes policy, contacts, and forms while skipping assets and external domains", () => {
  const html = `
    <a href="https://evil.com/privacy">External</a>
    <a href="/catalog/item.pdf">PDF</a>
    <a href="/news">Новости</a>
    <a href="/contacts">Контакты</a>
    <a href="/privacy-policy/">Политика конфиденциальности</a>
    <a href="/checkout">Оформить заказ</a>
    <a href="#top">Наверх</a>
  `;
  const urls = selectPriorityInternalUrls(html, "https://shop.ru/", 3);
  assert.equal(urls.length, 3);
  assert.equal(urls[0], "https://shop.ru/privacy-policy/");
  assert.ok(urls.includes("https://shop.ru/contacts"));
  assert.ok(urls.includes("https://shop.ru/checkout"));
});

test("auditPrivacyPolicyHtml detects template placeholders, INN mismatch, and crossborder contradiction", () => {
  const badPolicyHtml = `<html><body>
    <h1>Политика конфиденциальности</h1>
    <p>Оператор ООО «Ромашка» ИНН 7709999999 заявляет, что трансграничная передача персональных данных не осуществляется.</p>
  </body></html>`;

  const badAudit = auditPrivacyPolicyHtml(
    badPolicyHtml,
    "https://site.ru/privacy",
    ["7707083893"],
  );
  assert.equal(badAudit.hasTemplatePlaceholders, true);
  assert.equal(badAudit.innMatchesSite, false);
  assert.equal(badAudit.hasWithdrawalEmailOrProcedure, false);
  assert.equal(badAudit.hasLocalizationClause, false);
  assert.equal(badAudit.claimsNoCrossBorder, true);

  const goodPolicyHtml = `<html><body>
    <h1>Политика обработки ПДн</h1>
    <p>Оператор ПАО Сбербанк ИНН 7707083893. Хранение осуществляется в базах данных на территории Российской Федерации.</p>
    <p>Порядок отзыва согласия: направьте письмо на privacy@company.ru. Используются файлы cookie.</p>
  </body></html>`;

  const goodAudit = auditPrivacyPolicyHtml(
    goodPolicyHtml,
    "https://company.ru/privacy",
    ["7707083893"],
  );
  assert.equal(goodAudit.hasTemplatePlaceholders, false);
  assert.equal(goodAudit.innMatchesSite, true);
  assert.equal(goodAudit.hasWithdrawalEmailOrProcedure, true);
  assert.equal(goodAudit.hasLocalizationClause, true);
});

test("validateInnChecksum and validateOgrnChecksum validate real Russian tax identifiers", async () => {
  // Real checksum-valid 10-digit INN (7707083893) and OGRN (1027700132195)
  assert.deepEqual(validateInnChecksum("7707083893"), {
    valid: true,
    entityType: "legal",
  });
  assert.deepEqual(validateInnChecksum("7707083894"), {
    valid: false,
    entityType: "invalid",
  });
  assert.equal(validateOgrnChecksum("1027700132195"), true);
  assert.equal(validateOgrnChecksum("1027700132196"), false);

  const lookup = await lookupCompanyAndRknByInn("7707083893", {
    skipNetwork: true,
  });
  assert.equal(lookup.validChecksum, true);
  assert.equal(lookup.entityType, "legal");
});

test("scanWebsite crawls subpages (/contacts and /privacy) and finds hidden unprotected form + policy issues", async () => {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    if (req.url === "/contacts") {
      res.end(`<!doctype html><html><body>
        <form><input type="tel" name="phone" /></form>
      </body></html>`);
    } else if (req.url === "/privacy") {
      res.end(`<!doctype html><html><body>
        <p>Политика ООО «Ромашка». Трансграничная передача не осуществляется.</p>
      </body></html>`);
    } else {
      res.end(`<!doctype html><html><body>
        <h1>Главная без форм</h1>
        <a href="/contacts">Контакты</a>
        <a href="/privacy">Политика конфиденциальности</a>
      </body></html>`);
    }
  });

  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve()),
  );
  const addr = server.address() as { port: number };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-crawl-"));

  try {
    const config = loadConfig({
      dataDir: tmpDir,
      allowLocalScanTargets: true,
      enablePlaywright: false,
    });
    const report = await scanWebsite(`http://127.0.0.1:${addr.port}/`, config);
    assert.equal(report.summary.pagesScanned.length, 3);
    assert.equal(report.summary.unprotectedForms, 1);
    assert.ok(report.findings.some((f) => f.code === "FORM_NO_CONSENT"));
    assert.ok(
      report.findings.some((f) => f.code === "POLICY_TEMPLATE_PLACEHOLDER"),
    );
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
