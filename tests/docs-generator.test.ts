import assert from "node:assert/strict";
import test from "node:test";
import type { SiteRecord } from "../src/db/repositories.js";
import { generateSiteDocuments } from "../src/docs/generator.js";

test("generateSiteDocuments builds standalone 01.09.2025 consents and escapes HTML", () => {
  const fakeSite: SiteRecord = {
    id: "site_test1",
    workspace_id: "ws_1",
    domain: "clinic.ru",
    url: "https://clinic.ru",
    company_name: 'ООО <script>alert(1)</script> "Мед"',
    inn: "7701234567",
    ogrn: "1177746000000",
    contact_email: "privacy@clinic.ru",
    legal_address: "г. Москва, ул. Тверская, д. 1",
    rkn_reg_number: "77-25-001122",
    monitoring_enabled: 1,
    widget_config_json: "{}",
    last_scan_id: null,
    last_score: null,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };

  const docs = generateSiteDocuments({ site: fakeSite });
  assert.ok(docs.consent.markdown.includes("самостоятельного документа"));
  assert.ok(docs.consent.markdown.includes("01.09.2025"));
  assert.ok(docs.marketing.markdown.includes("38-ФЗ"));
  assert.ok(docs.privacy.markdown.includes("77-25-001122"));
  assert.ok(docs.rkn_draft.markdown.includes("pd.rkn.gov.ru"));

  // Verify XSS payload is escaped in generated HTML
  assert.equal(docs.consent.html.includes("<script>alert(1)</script>"), false);
  assert.ok(
    docs.consent.html.includes("&lt;script&gt;alert(1)&lt;/script&gt;"),
  );
});
