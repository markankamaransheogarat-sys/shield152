import type { DatabaseSync } from "node:sqlite";
import {
  type BillingCycle,
  type PlanId,
  TARIFF_PLANS,
  getTariffPlan,
} from "../billing/plans.js";
import {
  computeConsentRecordHash,
  generateNumericPin,
  generateToken,
  hashPin,
  sha256,
  verifyPin,
} from "../security/crypto.js";

export interface WorkspaceRecord {
  id: string;
  name: string;
  api_key_hash: string;
  created_at: string;
}

export interface UserRecord {
  id: string;
  email: string;
  workspace_id: string;
  full_name: string;
  created_at: string;
  last_login_at: string | null;
}

export interface AuthCodeRecord {
  id: string;
  email: string;
  code_hash: string;
  attempts: number;
  expires_at: string;
  consumed_at: string | null;
  created_at: string;
}

export interface SessionRecord {
  id: string;
  user_id: string;
  workspace_id: string;
  token_hash: string;
  expires_at: string;
  created_at: string;
}

export interface SubscriptionRecord {
  workspace_id: string;
  plan_id: PlanId;
  billing_cycle: BillingCycle;
  status: "active" | "past_due" | "canceled";
  sites_limit: number;
  portal_enabled: number;
  monitor_enabled: number;
  whitelabel_enabled: number;
  current_period_end: string | null;
  updated_at: string;
}

export interface InvoiceRecord {
  id: string;
  invoice_number: string;
  workspace_id: string;
  plan_id: PlanId;
  billing_cycle: BillingCycle;
  amount_rub: number;
  payment_method: "invoice_b2b" | "yookassa";
  status: "pending" | "paid" | "canceled";
  buyer_name: string;
  buyer_inn: string;
  buyer_kpp: string;
  buyer_address: string;
  buyer_email: string;
  external_payment_id: string;
  payment_url: string;
  paid_at: string | null;
  created_at: string;
}

export interface WidgetConfig {
  primaryColor: string;
  bannerPosition: "bottom" | "top";
  enableCookieBanner: boolean;
  enableFormGuard: boolean;
  enableMarketingCheckbox: boolean;
  blockForeignTrackers: boolean;
  autoDetectForms: boolean;
  formSelector: string;
  portalUrl: string;
}

export const DEFAULT_WIDGET_CONFIG: WidgetConfig = {
  primaryColor: "#10b981",
  bannerPosition: "bottom",
  enableCookieBanner: true,
  enableFormGuard: true,
  enableMarketingCheckbox: true,
  blockForeignTrackers: true,
  autoDetectForms: true,
  formSelector: "form",
  portalUrl: "",
};

export interface SiteRecord {
  id: string;
  workspace_id: string;
  domain: string;
  url: string;
  company_name: string;
  inn: string;
  ogrn: string;
  contact_email: string;
  legal_address: string;
  rkn_reg_number: string;
  monitoring_enabled: number;
  notify_telegram_chat_id: string;
  notify_webhook_url: string;
  widget_config_json: string;
  last_scan_id: string | null;
  last_score: number | null;
  created_at: string;
  updated_at: string;
}

export interface ScanRecord {
  id: string;
  site_id: string | null;
  url: string;
  hostname: string;
  score: number;
  fine_min_rub: number;
  fine_max_rub: number;
  fingerprint_hash: string;
  report_json: string;
  created_at: string;
}

export interface AlertRecord {
  id: string;
  site_id: string;
  scan_id: string;
  severity: "critical" | "high" | "medium";
  title: string;
  details: string;
  acknowledged: number;
  created_at: string;
}

export interface ConsentRecord {
  id: string;
  site_id: string;
  consent_type: "pdn" | "marketing" | "cookies";
  document_version_hash: string;
  subject_hint: string;
  ip_hash: string;
  user_agent: string;
  page_url: string;
  prev_hash: string;
  record_hash: string;
  created_at: string;
}

export interface PortalRoomRecord {
  id: string;
  workspace_id: string;
  site_id: string | null;
  token: string;
  title: string;
  client_name: string;
  pin_hash: string;
  expires_at: string;
  created_at: string;
}

export interface PortalMessageRecord {
  id: string;
  room_id: string;
  sender_role: "operator" | "client";
  sender_name: string;
  body: string;
  created_at: string;
}

export interface PortalFileRecord {
  id: string;
  room_id: string;
  sender_role: "operator" | "client";
  original_name: string;
  stored_name: string;
  mime_type: string;
  size_bytes: number;
  sha256_hash: string;
  created_at: string;
}

export class ShieldRepository {
  constructor(private readonly db: DatabaseSync) {}

  createWorkspace(name: string): {
    workspace: WorkspaceRecord;
    apiKey: string;
  } {
    const id = `ws_${generateToken(10)}`;
    const apiKey = `sh152_${generateToken(24)}`;
    const now = new Date().toISOString();
    const apiKeyHash = sha256(apiKey);

    this.db
      .prepare(
        `INSERT INTO workspaces (id, name, api_key_hash, created_at) VALUES (?, ?, ?, ?)`,
      )
      .run(id, name, apiKeyHash, now);

    return {
      workspace: { id, name, api_key_hash: apiKeyHash, created_at: now },
      apiKey,
    };
  }

  findWorkspaceByKeyHash(apiKeyHash: string): WorkspaceRecord | undefined {
    return this.db
      .prepare(`SELECT * FROM workspaces WHERE api_key_hash = ?`)
      .get(apiKeyHash) as WorkspaceRecord | undefined;
  }

  createSite(input: {
    workspaceId: string;
    domain: string;
    url: string;
    companyName?: string;
    inn?: string;
    ogrn?: string;
    contactEmail?: string;
    legalAddress?: string;
    rknRegNumber?: string;
    notifyTelegramChatId?: string;
    notifyWebhookUrl?: string;
    widgetConfig?: Partial<WidgetConfig>;
  }): SiteRecord {
    const id = `site_${generateToken(10)}`;
    const now = new Date().toISOString();
    const widgetConfig: WidgetConfig = {
      ...DEFAULT_WIDGET_CONFIG,
      ...(input.widgetConfig ?? {}),
    };

    this.db
      .prepare(
        `INSERT INTO sites (
          id, workspace_id, domain, url, company_name, inn, ogrn,
          contact_email, legal_address, rkn_reg_number,
          monitoring_enabled, notify_telegram_chat_id, notify_webhook_url,
          widget_config_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.workspaceId,
        input.domain,
        input.url,
        input.companyName ?? "",
        input.inn ?? "",
        input.ogrn ?? "",
        input.contactEmail ?? "",
        input.legalAddress ?? "",
        input.rknRegNumber ?? "",
        input.notifyTelegramChatId ?? "",
        input.notifyWebhookUrl ?? "",
        JSON.stringify(widgetConfig),
        now,
        now,
      );

    return this.getSiteById(id)!;
  }

  getSiteById(siteId: string): SiteRecord | undefined {
    return this.db.prepare(`SELECT * FROM sites WHERE id = ?`).get(siteId) as
      SiteRecord | undefined;
  }

  listSitesByWorkspace(workspaceId: string): SiteRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM sites WHERE workspace_id = ? ORDER BY created_at DESC`,
      )
      .all(workspaceId) as unknown as SiteRecord[];
  }

  listMonitoredSites(): SiteRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM sites WHERE monitoring_enabled = 1 ORDER BY updated_at ASC`,
      )
      .all() as unknown as SiteRecord[];
  }

  updateSite(
    siteId: string,
    workspaceId: string,
    patch: {
      companyName?: string;
      inn?: string;
      ogrn?: string;
      contactEmail?: string;
      legalAddress?: string;
      rknRegNumber?: string;
      monitoringEnabled?: boolean;
      notifyTelegramChatId?: string;
      notifyWebhookUrl?: string;
      widgetConfig?: Partial<WidgetConfig>;
    },
  ): SiteRecord | undefined {
    const existing = this.getSiteById(siteId);
    if (!existing || existing.workspace_id !== workspaceId) return undefined;

    const currentConfig = JSON.parse(
      existing.widget_config_json,
    ) as WidgetConfig;
    const mergedConfig: WidgetConfig = {
      ...DEFAULT_WIDGET_CONFIG,
      ...currentConfig,
      ...(patch.widgetConfig ?? {}),
    };

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE sites SET
          company_name = ?, inn = ?, ogrn = ?, contact_email = ?,
          legal_address = ?, rkn_reg_number = ?, monitoring_enabled = ?,
          notify_telegram_chat_id = ?, notify_webhook_url = ?,
          widget_config_json = ?, updated_at = ?
        WHERE id = ? AND workspace_id = ?`,
      )
      .run(
        patch.companyName ?? existing.company_name,
        patch.inn ?? existing.inn,
        patch.ogrn ?? existing.ogrn,
        patch.contactEmail ?? existing.contact_email,
        patch.legalAddress ?? existing.legal_address,
        patch.rknRegNumber ?? existing.rkn_reg_number,
        patch.monitoringEnabled !== undefined
          ? patch.monitoringEnabled
            ? 1
            : 0
          : existing.monitoring_enabled,
        patch.notifyTelegramChatId ?? existing.notify_telegram_chat_id,
        patch.notifyWebhookUrl ?? existing.notify_webhook_url,
        JSON.stringify(mergedConfig),
        now,
        siteId,
        workspaceId,
      );

    return this.getSiteById(siteId);
  }

  updateSiteLastScan(siteId: string, scanId: string, score: number): void {
    this.db
      .prepare(
        `UPDATE sites SET last_scan_id = ?, last_score = ?, updated_at = ? WHERE id = ?`,
      )
      .run(scanId, score, new Date().toISOString(), siteId);
  }

  saveScan(input: {
    siteId: string | null;
    url: string;
    hostname: string;
    score: number;
    fineMinRub: number;
    fineMaxRub: number;
    fingerprintHash: string;
    report: unknown;
  }): ScanRecord {
    const id = `scan_${generateToken(10)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO scans (
          id, site_id, url, hostname, score, fine_min_rub, fine_max_rub,
          fingerprint_hash, report_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.siteId,
        input.url,
        input.hostname,
        input.score,
        input.fineMinRub,
        input.fineMaxRub,
        input.fingerprintHash,
        JSON.stringify(input.report),
        now,
      );

    if (input.siteId) {
      this.updateSiteLastScan(input.siteId, id, input.score);
    }

    return this.getScanById(id)!;
  }

  getScanById(scanId: string): ScanRecord | undefined {
    return this.db.prepare(`SELECT * FROM scans WHERE id = ?`).get(scanId) as
      ScanRecord | undefined;
  }

  getLatestScanForSite(siteId: string): ScanRecord | undefined {
    return this.db
      .prepare(
        `SELECT * FROM scans WHERE site_id = ? ORDER BY created_at DESC LIMIT 1`,
      )
      .get(siteId) as ScanRecord | undefined;
  }

  listScansForSite(siteId: string, limit = 20): ScanRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM scans WHERE site_id = ? ORDER BY created_at DESC LIMIT ?`,
      )
      .all(siteId, limit) as unknown as ScanRecord[];
  }

  createAlert(input: {
    siteId: string;
    scanId: string;
    severity: "critical" | "high" | "medium";
    title: string;
    details: string;
  }): AlertRecord {
    const id = `alrt_${generateToken(10)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO alerts (id, site_id, scan_id, severity, title, details, acknowledged, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
      )
      .run(
        id,
        input.siteId,
        input.scanId,
        input.severity,
        input.title,
        input.details,
        now,
      );

    return this.db
      .prepare(`SELECT * FROM alerts WHERE id = ?`)
      .get(id) as unknown as AlertRecord;
  }

  listAlertsForSite(siteId: string, limit = 50): AlertRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM alerts WHERE site_id = ? ORDER BY created_at DESC LIMIT ?`,
      )
      .all(siteId, limit) as unknown as AlertRecord[];
  }

  acknowledgeAlert(alertId: string, siteId: string): boolean {
    const res = this.db
      .prepare(
        `UPDATE alerts SET acknowledged = 1 WHERE id = ? AND site_id = ?`,
      )
      .run(alertId, siteId);
    return Number(res.changes) > 0;
  }

  appendConsent(input: {
    siteId: string;
    consentType: "pdn" | "marketing" | "cookies";
    documentVersionHash: string;
    subjectHint: string;
    ipHash: string;
    userAgent: string;
    pageUrl: string;
  }): ConsentRecord {
    const id = `cns_${generateToken(12)}`;
    const createdAt = new Date().toISOString();

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const last = this.db
        .prepare(
          `SELECT record_hash FROM consents WHERE site_id = ? ORDER BY rowid DESC LIMIT 1`,
        )
        .get(input.siteId) as { record_hash: string } | undefined;

      const prevHash = last?.record_hash ?? "GENESIS_0000000000000000";
      const recordHash = computeConsentRecordHash({
        id,
        siteId: input.siteId,
        consentType: input.consentType,
        documentVersionHash: input.documentVersionHash,
        subjectHint: input.subjectHint,
        ipHash: input.ipHash,
        userAgent: input.userAgent,
        pageUrl: input.pageUrl,
        createdAt,
        prevHash,
      });

      this.db
        .prepare(
          `INSERT INTO consents (
            id, site_id, consent_type, document_version_hash, subject_hint,
            ip_hash, user_agent, page_url, prev_hash, record_hash, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          id,
          input.siteId,
          input.consentType,
          input.documentVersionHash,
          input.subjectHint,
          input.ipHash,
          input.userAgent,
          input.pageUrl,
          prevHash,
          recordHash,
          createdAt,
        );

      this.db.exec("COMMIT;");
      return this.getConsentById(id)!;
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  getConsentById(consentId: string): ConsentRecord | undefined {
    return this.db
      .prepare(`SELECT * FROM consents WHERE id = ?`)
      .get(consentId) as ConsentRecord | undefined;
  }

  listConsentsForSite(siteId: string, limit = 100): ConsentRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM consents WHERE site_id = ? ORDER BY rowid DESC LIMIT ?`,
      )
      .all(siteId, limit) as unknown as ConsentRecord[];
  }

  verifyConsentChain(siteId: string): {
    valid: boolean;
    totalRecords: number;
    brokenAtId?: string;
  } {
    const rows = this.db
      .prepare(`SELECT * FROM consents WHERE site_id = ? ORDER BY rowid ASC`)
      .all(siteId) as unknown as ConsentRecord[];

    let expectedPrev = "GENESIS_0000000000000000";
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, totalRecords: rows.length, brokenAtId: row.id };
      }
      const recomputed = computeConsentRecordHash({
        id: row.id,
        siteId: row.site_id,
        consentType: row.consent_type,
        documentVersionHash: row.document_version_hash,
        subjectHint: row.subject_hint,
        ipHash: row.ip_hash,
        userAgent: row.user_agent,
        pageUrl: row.page_url,
        createdAt: row.created_at,
        prevHash: row.prev_hash,
      });
      if (recomputed !== row.record_hash) {
        return { valid: false, totalRecords: rows.length, brokenAtId: row.id };
      }
      expectedPrev = row.record_hash;
    }
    return { valid: true, totalRecords: rows.length };
  }

  createPortalRoom(input: {
    workspaceId: string;
    siteId?: string | null;
    title: string;
    clientName: string;
    pinHash: string;
    expiresAt: string;
  }): PortalRoomRecord {
    const id = `room_${generateToken(10)}`;
    const token = generateToken(18);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO portal_rooms (
          id, workspace_id, site_id, token, title, client_name, pin_hash, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.workspaceId,
        input.siteId ?? null,
        token,
        input.title,
        input.clientName,
        input.pinHash,
        input.expiresAt,
        now,
      );

    return this.getPortalRoomById(id)!;
  }

  getPortalRoomById(roomId: string): PortalRoomRecord | undefined {
    return this.db
      .prepare(`SELECT * FROM portal_rooms WHERE id = ?`)
      .get(roomId) as PortalRoomRecord | undefined;
  }

  getPortalRoomByToken(token: string): PortalRoomRecord | undefined {
    return this.db
      .prepare(`SELECT * FROM portal_rooms WHERE token = ?`)
      .get(token) as PortalRoomRecord | undefined;
  }

  listPortalRoomsByWorkspace(workspaceId: string): PortalRoomRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM portal_rooms WHERE workspace_id = ? ORDER BY created_at DESC`,
      )
      .all(workspaceId) as unknown as PortalRoomRecord[];
  }

  deletePortalRoom(roomId: string): void {
    this.db.prepare(`DELETE FROM portal_rooms WHERE id = ?`).run(roomId);
  }

  addPortalMessage(input: {
    roomId: string;
    senderRole: "operator" | "client";
    senderName: string;
    body: string;
  }): PortalMessageRecord {
    const id = `msg_${generateToken(10)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO portal_messages (id, room_id, sender_role, sender_name, body, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.roomId,
        input.senderRole,
        input.senderName,
        input.body,
        now,
      );

    return this.db
      .prepare(`SELECT * FROM portal_messages WHERE id = ?`)
      .get(id) as unknown as PortalMessageRecord;
  }

  listPortalMessages(roomId: string): PortalMessageRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM portal_messages WHERE room_id = ? ORDER BY created_at ASC`,
      )
      .all(roomId) as unknown as PortalMessageRecord[];
  }

  addPortalFile(input: {
    roomId: string;
    senderRole: "operator" | "client";
    originalName: string;
    storedName: string;
    mimeType: string;
    sizeBytes: number;
    sha256Hash: string;
  }): PortalFileRecord {
    const id = `file_${generateToken(10)}`;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO portal_files (
          id, room_id, sender_role, original_name, stored_name,
          mime_type, size_bytes, sha256_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.roomId,
        input.senderRole,
        input.originalName,
        input.storedName,
        input.mimeType,
        input.sizeBytes,
        input.sha256Hash,
        now,
      );

    return this.db
      .prepare(`SELECT * FROM portal_files WHERE id = ?`)
      .get(id) as unknown as PortalFileRecord;
  }

  getPortalFileById(
    fileId: string,
    roomId: string,
  ): PortalFileRecord | undefined {
    return this.db
      .prepare(`SELECT * FROM portal_files WHERE id = ? AND room_id = ?`)
      .get(fileId, roomId) as PortalFileRecord | undefined;
  }

  listPortalFiles(roomId: string): PortalFileRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM portal_files WHERE room_id = ? ORDER BY created_at DESC`,
      )
      .all(roomId) as unknown as PortalFileRecord[];
  }

  listExpiredPortalRooms(
    nowIso = new Date().toISOString(),
  ): PortalRoomRecord[] {
    return this.db
      .prepare(`SELECT * FROM portal_rooms WHERE expires_at <= ?`)
      .all(nowIso) as unknown as PortalRoomRecord[];
  }

  // --- 149-FZ Passwordless Email OTP & Sessions ---

  findUserByEmail(email: string): UserRecord | undefined {
    const normalized = email.trim().toLowerCase();
    return this.db
      .prepare(`SELECT * FROM users WHERE email = ?`)
      .get(normalized) as UserRecord | undefined;
  }

  findUserById(userId: string): UserRecord | undefined {
    return this.db.prepare(`SELECT * FROM users WHERE id = ?`).get(userId) as
      UserRecord | undefined;
  }

  findUserByWorkspaceId(workspaceId: string): UserRecord | undefined {
    return this.db
      .prepare(`SELECT * FROM users WHERE workspace_id = ? LIMIT 1`)
      .get(workspaceId) as UserRecord | undefined;
  }

  findOrCreateUserWithWorkspace(input: {
    email: string;
    fullName?: string;
    attachWorkspaceId?: string;
  }): {
    user: UserRecord;
    workspace: WorkspaceRecord;
    apiKey?: string;
    createdNewWorkspace: boolean;
  } {
    const email = input.email.trim().toLowerCase();
    const now = new Date().toISOString();
    const existing = this.findUserByEmail(email);

    if (existing) {
      this.db
        .prepare(`UPDATE users SET last_login_at = ? WHERE id = ?`)
        .run(now, existing.id);
      const updatedUser = this.findUserById(existing.id)!;
      const ws = this.db
        .prepare(`SELECT * FROM workspaces WHERE id = ?`)
        .get(updatedUser.workspace_id) as unknown as WorkspaceRecord;
      return {
        user: updatedUser,
        workspace: ws,
        createdNewWorkspace: false,
      };
    }

    let workspace: WorkspaceRecord | undefined;
    let apiKey: string | undefined;
    let createdNewWorkspace = false;

    if (input.attachWorkspaceId) {
      const candidate = this.db
        .prepare(`SELECT * FROM workspaces WHERE id = ?`)
        .get(input.attachWorkspaceId) as WorkspaceRecord | undefined;
      const owner = candidate
        ? this.findUserByWorkspaceId(candidate.id)
        : undefined;
      if (candidate && !owner) {
        workspace = candidate;
      }
    }

    if (!workspace) {
      const created = this.createWorkspace(
        input.fullName?.trim() || email.split("@")[0] || "Мой проект",
      );
      workspace = created.workspace;
      apiKey = created.apiKey;
      createdNewWorkspace = true;
    }

    const userId = `usr_${generateToken(10)}`;
    this.db
      .prepare(
        `INSERT INTO users (id, email, workspace_id, full_name, created_at, last_login_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(userId, email, workspace.id, input.fullName?.trim() ?? "", now, now);

    this.getOrCreateSubscription(workspace.id);

    return {
      user: this.findUserById(userId)!,
      workspace,
      apiKey,
      createdNewWorkspace,
    };
  }

  createAuthCode(
    email: string,
    ttlSeconds = 600,
  ): { codeId: string; code: string; expiresAt: string } {
    const normalized = email.trim().toLowerCase();
    const code = generateNumericPin();
    const codeHash = hashPin(code);
    const id = `otp_${generateToken(10)}`;
    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttlSeconds * 1000).toISOString();

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      this.db
        .prepare(
          `UPDATE auth_codes SET consumed_at = ? WHERE email = ? AND consumed_at IS NULL`,
        )
        .run(now.toISOString(), normalized);
      this.db
        .prepare(
          `INSERT INTO auth_codes (id, email, code_hash, attempts, expires_at, consumed_at, created_at)
           VALUES (?, ?, ?, 0, ?, NULL, ?)`,
        )
        .run(id, normalized, codeHash, expiresAt, now.toISOString());
      this.db.exec("COMMIT;");
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }

    return { codeId: id, code, expiresAt };
  }

  verifyAndConsumeAuthCode(
    email: string,
    code: string,
  ):
    | { ok: true }
    | {
        ok: false;
        reason: "NOT_FOUND" | "EXPIRED" | "TOO_MANY_ATTEMPTS" | "INVALID_CODE";
      } {
    const normalized = email.trim().toLowerCase();
    const nowIso = new Date().toISOString();

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const record = this.db
        .prepare(
          `SELECT * FROM auth_codes
           WHERE email = ? AND consumed_at IS NULL
           ORDER BY created_at DESC LIMIT 1`,
        )
        .get(normalized) as AuthCodeRecord | undefined;

      if (!record) {
        this.db.exec("COMMIT;");
        return { ok: false, reason: "NOT_FOUND" };
      }

      if (record.expires_at <= nowIso) {
        this.db
          .prepare(`UPDATE auth_codes SET consumed_at = ? WHERE id = ?`)
          .run(nowIso, record.id);
        this.db.exec("COMMIT;");
        return { ok: false, reason: "EXPIRED" };
      }

      if (record.attempts >= 5) {
        this.db
          .prepare(`UPDATE auth_codes SET consumed_at = ? WHERE id = ?`)
          .run(nowIso, record.id);
        this.db.exec("COMMIT;");
        return { ok: false, reason: "TOO_MANY_ATTEMPTS" };
      }

      if (!verifyPin(code.trim(), record.code_hash)) {
        this.db
          .prepare(`UPDATE auth_codes SET attempts = attempts + 1 WHERE id = ?`)
          .run(record.id);
        this.db.exec("COMMIT;");
        return { ok: false, reason: "INVALID_CODE" };
      }

      this.db
        .prepare(`UPDATE auth_codes SET consumed_at = ? WHERE id = ?`)
        .run(nowIso, record.id);
      this.db.exec("COMMIT;");
      return { ok: true };
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  createSession(
    userId: string,
    workspaceId: string,
    ttlDays = 30,
  ): { token: string; session: SessionRecord } {
    const token = `shs_${generateToken(28)}`;
    const tokenHash = sha256(token);
    const id = `ses_${generateToken(10)}`;
    const now = new Date();
    const expiresAt = new Date(
      now.getTime() + ttlDays * 86_400_000,
    ).toISOString();

    this.db
      .prepare(
        `INSERT INTO sessions (id, user_id, workspace_id, token_hash, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(id, userId, workspaceId, tokenHash, expiresAt, now.toISOString());

    const session = this.db
      .prepare(`SELECT * FROM sessions WHERE id = ?`)
      .get(id) as unknown as SessionRecord;
    return { token, session };
  }

  findActiveSessionByTokenHash(tokenHash: string):
    | {
        session: SessionRecord;
        user: UserRecord;
        workspace: WorkspaceRecord;
      }
    | undefined {
    const session = this.db
      .prepare(`SELECT * FROM sessions WHERE token_hash = ?`)
      .get(tokenHash) as SessionRecord | undefined;
    if (!session) return undefined;

    if (session.expires_at <= new Date().toISOString()) {
      this.db.prepare(`DELETE FROM sessions WHERE id = ?`).run(session.id);
      return undefined;
    }

    const user = this.findUserById(session.user_id);
    const workspace = this.db
      .prepare(`SELECT * FROM workspaces WHERE id = ?`)
      .get(session.workspace_id) as WorkspaceRecord | undefined;
    if (!user || !workspace) return undefined;

    return { session, user, workspace };
  }

  deleteSessionByTokenHash(tokenHash: string): void {
    this.db.prepare(`DELETE FROM sessions WHERE token_hash = ?`).run(tokenHash);
  }

  // --- Billing, Subscriptions & Invoices ---

  getOrCreateSubscription(workspaceId: string): SubscriptionRecord {
    const existing = this.db
      .prepare(`SELECT * FROM subscriptions WHERE workspace_id = ?`)
      .get(workspaceId) as SubscriptionRecord | undefined;
    if (existing) return existing;

    const freePlan = TARIFF_PLANS.free;
    const now = new Date().toISOString();
    this.db
      .prepare(
        `INSERT INTO subscriptions (
          workspace_id, plan_id, billing_cycle, status,
          sites_limit, portal_enabled, monitor_enabled, whitelabel_enabled,
          current_period_end, updated_at
        ) VALUES (?, ?, 'monthly', 'active', ?, ?, ?, ?, NULL, ?)`,
      )
      .run(
        workspaceId,
        freePlan.id,
        freePlan.sitesLimit,
        freePlan.portalEnabled ? 1 : 0,
        freePlan.monitorEnabled ? 1 : 0,
        freePlan.whitelabelEnabled ? 1 : 0,
        now,
      );

    return this.db
      .prepare(`SELECT * FROM subscriptions WHERE workspace_id = ?`)
      .get(workspaceId) as unknown as SubscriptionRecord;
  }

  upsertSubscription(input: {
    workspaceId: string;
    planId: PlanId;
    billingCycle: BillingCycle;
    status?: "active" | "past_due" | "canceled";
    currentPeriodEnd?: string | null;
  }): SubscriptionRecord {
    const plan = getTariffPlan(input.planId) ?? TARIFF_PLANS.free;
    const now = new Date().toISOString();
    const status = input.status ?? "active";

    this.db
      .prepare(
        `INSERT INTO subscriptions (
          workspace_id, plan_id, billing_cycle, status,
          sites_limit, portal_enabled, monitor_enabled, whitelabel_enabled,
          current_period_end, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(workspace_id) DO UPDATE SET
          plan_id = excluded.plan_id,
          billing_cycle = excluded.billing_cycle,
          status = excluded.status,
          sites_limit = excluded.sites_limit,
          portal_enabled = excluded.portal_enabled,
          monitor_enabled = excluded.monitor_enabled,
          whitelabel_enabled = excluded.whitelabel_enabled,
          current_period_end = excluded.current_period_end,
          updated_at = excluded.updated_at`,
      )
      .run(
        input.workspaceId,
        plan.id,
        input.billingCycle,
        status,
        plan.sitesLimit,
        plan.portalEnabled ? 1 : 0,
        plan.monitorEnabled ? 1 : 0,
        plan.whitelabelEnabled ? 1 : 0,
        input.currentPeriodEnd ?? null,
        now,
      );

    return this.getOrCreateSubscription(input.workspaceId);
  }

  createInvoice(input: {
    workspaceId: string;
    planId: PlanId;
    billingCycle: BillingCycle;
    amountRub: number;
    paymentMethod: "invoice_b2b" | "yookassa";
    buyerName?: string;
    buyerInn?: string;
    buyerKpp?: string;
    buyerAddress?: string;
    buyerEmail?: string;
  }): InvoiceRecord {
    const id = `inv_${generateToken(10)}`;
    const year = new Date().getUTCFullYear();
    const suffix = generateNumericPin();
    const invoiceNumber = `SH-${year}-${suffix}`;
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO invoices (
          id, invoice_number, workspace_id, plan_id, billing_cycle,
          amount_rub, payment_method, status,
          buyer_name, buyer_inn, buyer_kpp, buyer_address, buyer_email,
          external_payment_id, payment_url, paid_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, '', '', NULL, ?)`,
      )
      .run(
        id,
        invoiceNumber,
        input.workspaceId,
        input.planId,
        input.billingCycle,
        input.amountRub,
        input.paymentMethod,
        input.buyerName ?? "",
        input.buyerInn ?? "",
        input.buyerKpp ?? "",
        input.buyerAddress ?? "",
        input.buyerEmail ?? "",
        now,
      );

    return this.getInvoiceById(id)!;
  }

  getInvoiceById(invoiceId: string): InvoiceRecord | undefined {
    return this.db
      .prepare(`SELECT * FROM invoices WHERE id = ?`)
      .get(invoiceId) as InvoiceRecord | undefined;
  }

  getInvoiceByExternalPaymentId(
    externalPaymentId: string,
  ): InvoiceRecord | undefined {
    if (!externalPaymentId) return undefined;
    return this.db
      .prepare(`SELECT * FROM invoices WHERE external_payment_id = ?`)
      .get(externalPaymentId) as InvoiceRecord | undefined;
  }

  updateInvoicePaymentMeta(
    invoiceId: string,
    externalPaymentId: string,
    paymentUrl: string,
  ): InvoiceRecord | undefined {
    this.db
      .prepare(
        `UPDATE invoices SET external_payment_id = ?, payment_url = ? WHERE id = ?`,
      )
      .run(externalPaymentId, paymentUrl, invoiceId);
    return this.getInvoiceById(invoiceId);
  }

  listInvoicesByWorkspace(workspaceId: string): InvoiceRecord[] {
    return this.db
      .prepare(
        `SELECT * FROM invoices WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 50`,
      )
      .all(workspaceId) as unknown as InvoiceRecord[];
  }

  markInvoicePaid(
    invoiceId: string,
  ): { invoice: InvoiceRecord; subscription: SubscriptionRecord } | undefined {
    const now = new Date();
    const nowIso = now.toISOString();

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const invoice = this.getInvoiceById(invoiceId);
      if (!invoice) {
        this.db.exec("COMMIT;");
        return undefined;
      }

      if (invoice.status !== "paid") {
        this.db
          .prepare(
            `UPDATE invoices SET status = 'paid', paid_at = ? WHERE id = ?`,
          )
          .run(nowIso, invoiceId);
      }

      const days = invoice.billing_cycle === "yearly" ? 365 : 30;
      const periodEnd = new Date(
        now.getTime() + days * 86_400_000,
      ).toISOString();

      const subscription = this.upsertSubscription({
        workspaceId: invoice.workspace_id,
        planId: invoice.plan_id,
        billingCycle: invoice.billing_cycle,
        status: "active",
        currentPeriodEnd: periodEnd,
      });

      this.db.exec("COMMIT;");
      return {
        invoice: this.getInvoiceById(invoiceId)!,
        subscription,
      };
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }
}
