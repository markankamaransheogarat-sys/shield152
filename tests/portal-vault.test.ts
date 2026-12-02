import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { openDatabase } from "../src/db/database.js";
import { ShieldRepository } from "../src/db/repositories.js";
import {
  cleanupExpiredPortalRooms,
  PortalFileValidationError,
  resolvePortalFilePath,
  savePortalFileToVault,
} from "../src/portal/vault.js";
import { hashPin, verifyPin } from "../src/security/crypto.js";

test("portal vault enforces allowed file types, hashes PIN, and cleans up expired rooms", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shield152-vault-"));
  const db = openDatabase(path.join(tmpDir, "test.db"));
  const vaultDir = path.join(tmpDir, "vault");
  fs.mkdirSync(vaultDir, { recursive: true });
  const repo = new ShieldRepository(db);

  try {
    const pinHash = hashPin("482910");
    assert.equal(verifyPin("482910", pinHash), true);
    assert.equal(verifyPin("000000", pinHash), false);

    // Reject dangerous extensions like .html / .svg / .exe
    assert.throws(
      () =>
        savePortalFileToVault(
          vaultDir,
          "room_1",
          "evil.html",
          Buffer.from("<script>1</script>"),
        ),
      PortalFileValidationError,
    );
    assert.throws(
      () =>
        savePortalFileToVault(vaultDir, "room_1", "empty.pdf", Buffer.alloc(0)),
      PortalFileValidationError,
    );

    const saved = savePortalFileToVault(
      vaultDir,
      "room_1",
      "../../scan_passport.pdf",
      Buffer.from("%PDF-1.4 sample"),
    );
    assert.equal(saved.safeOriginalName, "scan_passport.pdf");
    const resolved = resolvePortalFilePath(
      vaultDir,
      "room_1",
      saved.storedName,
    );
    assert.ok(resolved && fs.existsSync(resolved));

    // Create expired room in DB and verify cleanup removes both DB row and files
    const { workspace } = repo.createWorkspace("WS");
    const expiredRoom = repo.createPortalRoom({
      workspaceId: workspace.id,
      title: "Expired",
      clientName: "Test",
      pinHash,
      expiresAt: new Date(Date.now() - 10_000).toISOString(),
    });
    savePortalFileToVault(
      vaultDir,
      expiredRoom.id,
      "doc.pdf",
      Buffer.from("pdfdata"),
    );

    const purged = cleanupExpiredPortalRooms(repo, vaultDir);
    assert.equal(purged, 1);
    assert.equal(repo.getPortalRoomById(expiredRoom.id), undefined);
    assert.equal(fs.existsSync(path.join(vaultDir, expiredRoom.id)), false);
  } finally {
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
