import { DatabaseSync } from "node:sqlite";

/**
 * Initializes SQLite database with WAL mode, foreign keys, and schema migrations.
 */
export function openDatabase(dbPath: string): DatabaseSync {
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA synchronous = NORMAL;");

  db.exec(`
    CREATE TABLE IF NOT EXISTS workspaces (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      api_key_hash TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sites (
      id TEXT PRIMARY KEY,
      workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      url TEXT NOT NULL,
      company_name TEXT NOT NULL DEFAULT '',
      inn TEXT NOT NULL DEFAULT '',
      ogrn TEXT NOT NULL DEFAULT '',
      contact_email TEXT NOT NULL DEFAULT '',
      legal_address TEXT NOT NULL DEFAULT '',
      rkn_reg_number TEXT NOT NULL DEFAULT '',
      monitoring_enabled INTEGER NOT NULL DEFAULT 1,
      notify_telegram_chat_id TEXT NOT NULL DEFAULT '',
      notify_webhook_url TEXT NOT NULL DEFAULT '',
      widget_config_json TEXT NOT NULL,
      last_scan_id TEXT,
      last_score INTEGER,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_sites_workspace ON sites(workspace_id);

    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      site_id TEXT REFERENCES sites(id) ON DELETE CASCADE,
      url TEXT NOT NULL,
      hostname TEXT NOT NULL,
      score INTEGER NOT NULL,
      fine_min_rub INTEGER NOT NULL,
      fine_max_rub INTEGER NOT NULL,
      fingerprint_hash TEXT NOT NULL,
      report_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_scans_site_created ON scans(site_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY,
      site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      details TEXT NOT NULL,
      acknowledged INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_alerts_site ON alerts(site_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS consents (
      id TEXT PRIMARY KEY,
      site_id TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
      consent_type TEXT NOT NULL,
      document_version_hash TEXT NOT NULL,
      subject_hint TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      user_agent TEXT NOT NULL,
      page_url TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      record_hash TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_consents_site_created ON consents(site_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS portal_rooms (
      id TEXT PRIMARY KEY,
      workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
      site_id TEXT REFERENCES sites(id) ON DELETE SET NULL,
      token TEXT NOT NULL UNIQUE,
      title TEXT NOT NULL,
      client_name TEXT NOT NULL,
      pin_hash TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_portal_rooms_workspace ON portal_rooms(workspace_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS portal_messages (
      id TEXT PRIMARY KEY,
      room_id TEXT NOT NULL REFERENCES portal_rooms(id) ON DELETE CASCADE,
      sender_role TEXT NOT NULL,
      sender_name TEXT NOT NULL,
      body TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_portal_messages_room ON portal_messages(room_id, created_at ASC);

    CREATE TABLE IF NOT EXISTS portal_files (
      id TEXT PRIMARY KEY,
      room_id TEXT NOT NULL REFERENCES portal_rooms(id) ON DELETE CASCADE,
      sender_role TEXT NOT NULL,
      original_name TEXT NOT NULL,
      stored_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      sha256_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_portal_files_room ON portal_files(room_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
      full_name TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      last_login_at TEXT
    );

    CREATE TABLE IF NOT EXISTS auth_codes (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0,
      expires_at TEXT NOT NULL,
      consumed_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_auth_codes_email ON auth_codes(email, created_at DESC);

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);

    CREATE TABLE IF NOT EXISTS subscriptions (
      workspace_id TEXT PRIMARY KEY REFERENCES workspaces(id) ON DELETE CASCADE,
      plan_id TEXT NOT NULL DEFAULT 'free',
      billing_cycle TEXT NOT NULL DEFAULT 'monthly',
      status TEXT NOT NULL DEFAULT 'active',
      sites_limit INTEGER NOT NULL DEFAULT 1,
      portal_enabled INTEGER NOT NULL DEFAULT 1,
      monitor_enabled INTEGER NOT NULL DEFAULT 1,
      whitelabel_enabled INTEGER NOT NULL DEFAULT 0,
      current_period_end TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS invoices (
      id TEXT PRIMARY KEY,
      invoice_number TEXT NOT NULL UNIQUE,
      workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
      plan_id TEXT NOT NULL,
      billing_cycle TEXT NOT NULL,
      amount_rub INTEGER NOT NULL,
      payment_method TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending',
      buyer_name TEXT NOT NULL DEFAULT '',
      buyer_inn TEXT NOT NULL DEFAULT '',
      buyer_kpp TEXT NOT NULL DEFAULT '',
      buyer_address TEXT NOT NULL DEFAULT '',
      buyer_email TEXT NOT NULL DEFAULT '',
      external_payment_id TEXT NOT NULL DEFAULT '',
      payment_url TEXT NOT NULL DEFAULT '',
      paid_at TEXT,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_invoices_workspace ON invoices(workspace_id, created_at DESC);
  `);

  // Safe idempotent migrations for existing SQLite databases
  const siteCols = db.prepare(`PRAGMA table_info(sites)`).all() as Array<{
    name: string;
  }>;
  const colNames = new Set(siteCols.map((c) => c.name));
  if (!colNames.has("notify_telegram_chat_id")) {
    db.exec(
      `ALTER TABLE sites ADD COLUMN notify_telegram_chat_id TEXT NOT NULL DEFAULT ''`,
    );
  }
  if (!colNames.has("notify_webhook_url")) {
    db.exec(
      `ALTER TABLE sites ADD COLUMN notify_webhook_url TEXT NOT NULL DEFAULT ''`,
    );
  }

  return db;
}
