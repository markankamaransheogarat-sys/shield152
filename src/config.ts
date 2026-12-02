import path from "node:path";
import fs from "node:fs";

export interface AppConfig {
  port: number;
  host: string;
  publicBaseUrl: string;
  dataDir: string;
  dbPath: string;
  vaultDir: string;
  chromiumPath: string;
  enablePlaywright: boolean;
  allowLocalScanTargets: boolean;
  monitorIntervalMs: number;
  dadataApiKey: string;
  telegramBotToken: string;
}

/**
 * Loads and normalizes application configuration from environment variables.
 */
export function loadConfig(overrides: Partial<AppConfig> = {}): AppConfig {
  const dataDir = path.resolve(
    overrides.dataDir ?? process.env.DATA_DIR ?? "./data",
  );
  const dbPath = overrides.dbPath ?? path.join(dataDir, "shield152.db");
  const vaultDir = overrides.vaultDir ?? path.join(dataDir, "vault");

  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(vaultDir, { recursive: true });

  const port = overrides.port ?? Number(process.env.PORT ?? 3080);
  const host = overrides.host ?? process.env.HOST ?? "0.0.0.0";
  const publicBaseUrl = (
    overrides.publicBaseUrl ??
    process.env.PUBLIC_BASE_URL ??
    `http://localhost:${port}`
  ).replace(/\/+$/, "");

  return {
    port,
    host,
    publicBaseUrl,
    dataDir,
    dbPath,
    vaultDir,
    chromiumPath:
      overrides.chromiumPath ??
      process.env.CHROMIUM_PATH ??
      "/root/.cache/ms-playwright/chromium-1255/chrome-linux64/chrome",
    enablePlaywright:
      overrides.enablePlaywright ??
      (process.env.ENABLE_PLAYWRIGHT ?? "true") !== "false",
    allowLocalScanTargets:
      overrides.allowLocalScanTargets ??
      process.env.ALLOW_LOCAL_SCAN_TARGETS === "true",
    monitorIntervalMs:
      overrides.monitorIntervalMs ??
      Number(process.env.MONITOR_INTERVAL_MS ?? 3_600_000),
    dadataApiKey: overrides.dadataApiKey ?? process.env.DADATA_API_KEY ?? "",
    telegramBotToken:
      overrides.telegramBotToken ?? process.env.TELEGRAM_BOT_TOKEN ?? "",
  };
}
