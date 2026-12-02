import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig } from "../src/config.js";
import { openDatabase } from "../src/db/database.js";
import { ShieldRepository } from "../src/db/repositories.js";
import { runSiteCheck } from "../src/monitor/monitor.js";

test("24/7 monitor detects regression when marketer removes consent checkbox", async () => {
  let serveVulnerable = false;
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    if (!serveVulnerable && req.url === "/privacy") {
      res.end(`<!doctype html><html><body>
        <h1>Политика ПДн</h1>
        <p>Оператор ИНН 7701234567. Базы данных на территории Российской Федерации. Отзыв согласия: privacy@clinic.ru.</p>
      </body></html>`);
      return;
    }
    if (!serveVulnerable) {
      res.end(`<!doctype html><html><body>
        <form data-shield152-protected="true">
          <input type="tel" name="phone" />
          <label><input type="checkbox" /> Отдельное <a href="/consent">согласие на обработку ПДн</a></label>
        </form>
        <a href="/privacy">Политика ПДн</a>
        <footer>ИНН 7701234567</footer>
      </body></html>`);
    } else {
      res.end(`<!doctype html><html><body>
        <form><input type="tel" name="phone" /></form>
        <a href="https://wa.me/79990001122">WhatsApp</a>
      </body></html>`);
    }
  });

  await new Promise<void>((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve()),
  );
  const addr = server.address() as { port: number };
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-mon-"));
  const db = openDatabase(path.join(tmpDir, "mon.db"));
  const repo = new ShieldRepository(db);

  try {
    const config = loadConfig({
      dataDir: tmpDir,
      enablePlaywright: false,
      allowLocalScanTargets: true,
    });
    const { workspace } = repo.createWorkspace("Monitor WS");
    const site = repo.createSite({
      workspaceId: workspace.id,
      domain: "127.0.0.1",
      url: `http://127.0.0.1:${addr.port}/`,
    });

    const first = await runSiteCheck(repo, config, site);
    assert.equal(first.report.score, 100);
    assert.equal(first.alertsCreated.length, 0);

    // Simulate marketer deploying an unprotected landing page
    serveVulnerable = true;
    const second = await runSiteCheck(repo, config, site);
    assert.ok(second.report.score < 60);
    assert.ok(
      second.alertsCreated.some((a) =>
        a.title.includes("Формы сбора данных без согласия"),
      ),
    );
    assert.ok(second.alertsCreated.some((a) => a.title.includes("WhatsApp")));
  } finally {
    db.close();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
