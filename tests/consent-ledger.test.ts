import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { openDatabase } from "../src/db/database.js";
import { ShieldRepository } from "../src/db/repositories.js";

test("immutable consent ledger maintains valid SHA-256 chain and detects tampering", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-ledger-"));
  const dbPath = path.join(tmpDir, "test.db");
  const db = openDatabase(dbPath);
  const repo = new ShieldRepository(db);

  try {
    const { workspace } = repo.createWorkspace("Test WS");
    const site = repo.createSite({
      workspaceId: workspace.id,
      domain: "clinic.ru",
      url: "https://clinic.ru",
    });

    const c1 = repo.appendConsent({
      siteId: site.id,
      consentType: "pdn",
      documentVersionHash: "hash_v1_abcdef",
      subjectHint: "ma***@mail.ru",
      ipHash: "iphash1",
      userAgent: "TestBrowser/1.0",
      pageUrl: "https://clinic.ru/lead",
    });

    const c2 = repo.appendConsent({
      siteId: site.id,
      consentType: "marketing",
      documentVersionHash: "hash_mkt_123456",
      subjectHint: "ma***@mail.ru",
      ipHash: "iphash1",
      userAgent: "TestBrowser/1.0",
      pageUrl: "https://clinic.ru/lead",
    });

    assert.equal(c2.prev_hash, c1.record_hash);
    const validCheck = repo.verifyConsentChain(site.id);
    assert.deepEqual(validCheck, { valid: true, totalRecords: 2 });

    // Tamper with record #1 in SQLite directly
    db.prepare(
      `UPDATE consents SET subject_hint = 'tampered@evil.com' WHERE id = ?`,
    ).run(c1.id);

    const brokenCheck = repo.verifyConsentChain(site.id);
    assert.equal(brokenCheck.valid, false);
    assert.equal(brokenCheck.brokenAtId, c1.id);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
