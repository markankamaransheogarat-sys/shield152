import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { scanWebsite } from "../src/scanner/scanner.js";

test("full E2E API flow + live Playwright scan of vulnerable vs protected demo clinic", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-e2e-"));
  const config = loadConfig({
    dataDir: tmpDir,
    port: 0,
    enablePlaywright: true,
    allowLocalScanTargets: true,
  });

  const ctx = await buildApp(config);
  const address = await ctx.app.listen({ port: 0, host: "127.0.0.1" });
  const runtimeConfig = loadConfig({
    dataDir: tmpDir,
    publicBaseUrl: address,
    enablePlaywright: true,
    allowLocalScanTargets: true,
  });

  try {
    // 1. Health & Auth check
    const health = await ctx.app.inject({ method: "GET", url: "/api/health" });
    assert.equal(health.statusCode, 200);
    const unauth = await ctx.app.inject({
      method: "GET",
      url: "/api/v1/sites",
    });
    assert.equal(unauth.statusCode, 401);

    // 2. Workspace & Site
    const wsRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/workspaces",
      payload: { name: "Клиника E2E" },
    });
    assert.equal(wsRes.statusCode, 201);
    const { apiKey } = wsRes.json();

    const siteRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/sites",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: {
        url: `${address}/demo/vulnerable-clinic.html`,
        companyName: "ООО ТестКлиник",
        inn: "7701234567",
        contactEmail: "privacy@clinic.ru",
      },
    });
    assert.equal(siteRes.statusCode, 201);
    const { site } = siteRes.json();

    // 3. Live Playwright scan of vulnerable demo vs protected demo with shield.js active!
    const vulnReport = await scanWebsite(
      `${address}/demo/vulnerable-clinic.html`,
      runtimeConfig,
    );
    assert.equal(vulnReport.engine, "playwright");
    assert.equal(vulnReport.riskLevel, "critical");
    assert.ok(
      vulnReport.findings.some((f) => f.code === "FORM_PRECHECKED_BOX"),
    );
    assert.ok(
      vulnReport.findings.some((f) => f.code === "FORM_BUNDLED_CONSENT_2025"),
    );
    assert.ok(
      vulnReport.findings.some((f) => f.code === "FOREIGN_OAUTH_LOGIN"),
    );
    assert.ok(
      vulnReport.findings.some((f) => f.code === "FOREIGN_MESSENGERS_41FZ"),
    );

    const protReport = await scanWebsite(
      `${address}/demo/protected-clinic.html?site_id=${site.id}`,
      runtimeConfig,
    );
    assert.equal(protReport.engine, "playwright");
    assert.equal(protReport.summary.hasShieldWidget, true);
    assert.equal(protReport.summary.unprotectedForms, 0);
    assert.equal(protReport.score, 100);

    // 4. Consent ledger & proof HTML
    const consentRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/consents",
      payload: {
        siteId: site.id,
        consentType: "pdn",
        documentVersionHash: "abcdef1234567890",
        subjectHint: "iv***@mail.ru",
        pageUrl: `${address}/demo/protected-clinic.html`,
      },
    });
    assert.equal(consentRes.statusCode, 201);
    const consentId = consentRes.json().id;

    const listConsents = await ctx.app.inject({
      method: "GET",
      url: `/api/v1/sites/${site.id}/consents`,
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    assert.equal(listConsents.json().verification.valid, true);

    const proofRes = await ctx.app.inject({
      method: "GET",
      url: `/api/v1/sites/${site.id}/consents/${consentId}/proof`,
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    assert.equal(proofRes.statusCode, 200);
    assert.ok(
      proofRes.body.includes("Справка о фиксации электронного согласия"),
    );

    // 5. Public docs
    const docRes = await ctx.app.inject({
      method: "GET",
      url: `/docs/${site.id}/consent`,
    });
    assert.equal(docRes.statusCode, 200);
    assert.ok(docRes.body.includes("7701234567"));

    // 6. 41-FZ Portal Room: PIN check, message, multipart file upload & download
    const roomRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/portal/rooms",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: {
        siteId: site.id,
        title: "Договор на лечение",
        clientName: "Иван Петров",
        ttlDays: 7,
      },
    });
    const { room, pin } = roomRes.json();

    const badPin = await ctx.app.inject({
      method: "POST",
      url: `/api/v1/portal/public/${room.token}/auth`,
      payload: { pin: "000000" },
    });
    assert.equal(badPin.statusCode, 403);

    const goodPin = await ctx.app.inject({
      method: "POST",
      url: `/api/v1/portal/public/${room.token}/auth`,
      payload: { pin },
    });
    assert.equal(goodPin.statusCode, 200);

    const boundary = "----Shield152Boundary";
    const multipartBody = Buffer.from(
      `--${boundary}\r\n` +
        `Content-Disposition: form-data; name="file"; filename="passport_scan.pdf"\r\n` +
        `Content-Type: application/pdf\r\n\r\n` +
        `%PDF-1.4-TEST-CONTENT\r\n` +
        `--${boundary}--\r\n`,
    );

    const uploadRes = await ctx.app.inject({
      method: "POST",
      url: `/api/v1/portal/public/${room.token}/files`,
      headers: {
        "X-Portal-Pin": pin,
        "Content-Type": `multipart/form-data; boundary=${boundary}`,
      },
      payload: multipartBody,
    });
    assert.equal(uploadRes.statusCode, 201);
    const fileId = uploadRes.json().file.id;

    const dlRes = await ctx.app.inject({
      method: "GET",
      url: `/api/v1/portal/public/${room.token}/files/${fileId}`,
      headers: { "X-Portal-Pin": pin },
    });
    assert.equal(dlRes.statusCode, 200);
    assert.equal(dlRes.body, "%PDF-1.4-TEST-CONTENT");
  } finally {
    await ctx.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
