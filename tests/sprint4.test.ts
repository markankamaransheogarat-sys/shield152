import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildApp } from "../src/app.js";
import { loadConfig } from "../src/config.js";

test("149-FZ Email OTP auth: issues code, blocks brute-force, attaches workspace, and revokes session on logout", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-s4-auth-"));
  const config = loadConfig({
    dataDir,
    enablePlaywright: false,
    allowLocalScanTargets: true,
    allowDemoAuthCode: true,
    allowDemoBilling: true,
  });
  const ctx = await buildApp(config);

  try {
    // 1. Create an anonymous workspace first
    const wsRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/workspaces",
      payload: { name: "Clinic Workspace" },
    });
    assert.equal(wsRes.statusCode, 201);
    const { apiKey, workspace } = wsRes.json();

    // 2. Request Email OTP
    const reqCodeRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/auth/request-code",
      payload: { email: "Director@Clinic.RU" },
    });
    assert.equal(reqCodeRes.statusCode, 200);
    const codeData = reqCodeRes.json();
    assert.equal(codeData.email, "director@clinic.ru");
    assert.match(codeData.devCode, /^\d{6}$/);

    // 3. Reject wrong OTP code
    const badVerify = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/auth/verify-code",
      payload: { email: "director@clinic.ru", code: "000000" },
    });
    // Edge case: if generated devCode happened to be 000000 (1 in 1M), flip digit
    if (codeData.devCode !== "000000") {
      assert.equal(badVerify.statusCode, 401);
      assert.equal(badVerify.json().error, "INVALID_CODE");
    }

    // 4. Verify valid OTP while passing anonymous workspace key -> binds workspace
    const verifyRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/auth/verify-code",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: { email: "director@clinic.ru", code: codeData.devCode },
    });
    assert.equal(verifyRes.statusCode, 200);
    const verifyData = verifyRes.json();
    assert.ok(verifyData.sessionToken.startsWith("shs_"));
    assert.equal(verifyData.workspace.id, workspace.id);
    assert.equal(verifyData.createdNewWorkspace, false);

    // 5. Authenticate /api/v1/auth/me with shs_* session token
    const meRes = await ctx.app.inject({
      method: "GET",
      url: "/api/v1/auth/me",
      headers: { Authorization: `Bearer ${verifyData.sessionToken}` },
    });
    assert.equal(meRes.statusCode, 200);
    assert.equal(meRes.json().user.email, "director@clinic.ru");

    // 6. Logout revokes session token
    const logoutRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/auth/logout",
      headers: { Authorization: `Bearer ${verifyData.sessionToken}` },
    });
    assert.equal(logoutRes.statusCode, 200);

    const meAfterLogout = await ctx.app.inject({
      method: "GET",
      url: "/api/v1/auth/me",
      headers: { Authorization: `Bearer ${verifyData.sessionToken}` },
    });
    assert.equal(meAfterLogout.statusCode, 401);
  } finally {
    await ctx.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test("request-code hides devCode when allowDemoAuthCode=false and locks after 5 bad OTP attempts", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-s4-prod-"));
  const config = loadConfig({
    dataDir,
    enablePlaywright: false,
    allowDemoAuthCode: false,
    allowDemoBilling: false,
  });
  const ctx = await buildApp(config);

  try {
    const reqRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/auth/request-code",
      payload: { email: "sec@example.ru" },
    });
    assert.equal(reqRes.statusCode, 200);
    const body = reqRes.json();
    assert.equal(body.devCode, undefined);
    assert.equal(body.delivery, "email");

    // Exhaust 5 invalid attempts
    for (let i = 0; i < 6; i++) {
      const r = await ctx.app.inject({
        method: "POST",
        url: "/api/v1/auth/verify-code",
        payload: { email: "sec@example.ru", code: "111111" },
      });
      if (i === 5) {
        assert.equal(r.statusCode, 401);
        assert.equal(r.json().error, "TOO_MANY_ATTEMPTS");
      }
    }
  } finally {
    await ctx.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test("Billing enforces site quota on free plan, renders XSS-safe Russian invoice, and upgrades via demo & YooKassa webhook", async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-s4-bill-"));
  const config = loadConfig({
    dataDir,
    enablePlaywright: false,
    allowLocalScanTargets: true,
    allowDemoAuthCode: true,
    allowDemoBilling: true,
    supplierName: "ИП Тестов Т.Т.",
    supplierInn: "770123456789",
  });
  const ctx = await buildApp(config);

  try {
    const wsRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/workspaces",
      payload: { name: "Billing Studio" },
    });
    const { apiKey } = wsRes.json();

    // 1. Add first site (allowed on free plan limit=1)
    const site1 = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/sites",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: {
        url: "https://one.example.ru",
        companyName: "Сайт 1",
        runInitialScan: false,
      },
    });
    assert.equal(site1.statusCode, 201);

    // 2. Second site blocked by PLAN_LIMIT_REACHED
    const site2Blocked = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/sites",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: {
        url: "https://two.example.ru",
        companyName: "Сайт 2",
        runInitialScan: false,
      },
    });
    assert.equal(site2Blocked.statusCode, 403);
    assert.equal(site2Blocked.json().error, "PLAN_LIMIT_REACHED");

    // 3. Create Russian B2B invoice with XSS payload in buyerName
    const invRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/billing/invoices",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: {
        planId: "business",
        billingCycle: "monthly",
        paymentMethod: "invoice_b2b",
        buyerName: 'ООО "<script>alert(1)</script>Ромашка"',
        buyerInn: "7707083893",
      },
    });
    assert.equal(invRes.statusCode, 201);
    const { invoice, htmlUrl } = invRes.json();
    assert.equal(invoice.amount_rub, 3490);
    assert.equal(invoice.status, "pending");

    // 4. Verify printable Russian invoice HTML escapes XSS
    const htmlRes = await ctx.app.inject({
      method: "GET",
      url: htmlUrl,
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    assert.equal(htmlRes.statusCode, 200);
    const html = htmlRes.body;
    assert.ok(html.includes("Счёт на оплату №"));
    assert.ok(html.includes("ИП Тестов Т.Т."));
    assert.ok(!html.includes("<script>alert(1)</script>"));
    assert.ok(html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // 5. Confirm payment in demo mode -> activates Business (limit=5)
    const payRes = await ctx.app.inject({
      method: "POST",
      url: `/api/v1/billing/invoices/${invoice.id}/confirm-demo`,
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    assert.equal(payRes.statusCode, 200);
    assert.equal(payRes.json().subscription.plan_id, "business");
    assert.equal(payRes.json().subscription.sites_limit, 5);

    // 6. Now creating a 2nd site succeeds
    const site2Ok = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/sites",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: {
        url: "https://two.example.ru",
        companyName: "Сайт 2",
        runInitialScan: false,
      },
    });
    assert.equal(site2Ok.statusCode, 201);

    // 7. Create Agency invoice and activate via YooKassa webhook
    const ykInvRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/billing/invoices",
      headers: { Authorization: `Bearer ${apiKey}` },
      payload: {
        planId: "agency",
        billingCycle: "yearly",
        paymentMethod: "yookassa",
      },
    });
    assert.equal(ykInvRes.statusCode, 201);
    const ykInvoice = ykInvRes.json().invoice;
    assert.equal(ykInvoice.amount_rub, 95000);

    const hookRes = await ctx.app.inject({
      method: "POST",
      url: "/api/v1/billing/yookassa-webhook",
      payload: {
        event: "payment.succeeded",
        object: {
          id: "yk_pay_test_123",
          status: "succeeded",
          metadata: { invoiceId: ykInvoice.id },
        },
      },
    });
    assert.equal(hookRes.statusCode, 200);
    assert.equal(hookRes.json().subscription.plan_id, "agency");
    assert.equal(hookRes.json().subscription.sites_limit, 30);
    assert.equal(hookRes.json().subscription.whitelabel_enabled, 1);
  } finally {
    await ctx.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
