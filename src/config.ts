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
  allowDemoAuthCode: boolean;
  allowDemoBilling: boolean;
  yookassaShopId: string;
  yookassaSecretKey: string;
  supplierName: string;
  supplierInn: string;
  supplierKpp: string;
  supplierOgrn: string;
  supplierAddress: string;
  supplierBank: string;
  supplierBik: string;
  supplierAccount: string;
  supplierCorrAccount: string;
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

  const isProd = process.env.NODE_ENV === "production";
  const yookassaShopId =
    overrides.yookassaShopId ?? process.env.YOOKASSA_SHOP_ID ?? "";
  const yookassaSecretKey =
    overrides.yookassaSecretKey ?? process.env.YOOKASSA_SECRET_KEY ?? "";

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
    allowDemoAuthCode:
      overrides.allowDemoAuthCode ??
      (process.env.ALLOW_DEMO_AUTH_CODE
        ? process.env.ALLOW_DEMO_AUTH_CODE === "true"
        : !isProd),
    allowDemoBilling:
      overrides.allowDemoBilling ??
      (process.env.ALLOW_DEMO_BILLING
        ? process.env.ALLOW_DEMO_BILLING === "true"
        : !isProd && !yookassaShopId),
    yookassaShopId,
    yookassaSecretKey,
    supplierName:
      overrides.supplierName ??
      process.env.SUPPLIER_NAME ??
      "ИП / ООО «Щит-152» (заполните SUPPLIER_NAME в .env)",
    supplierInn: overrides.supplierInn ?? process.env.SUPPLIER_INN ?? "",
    supplierKpp: overrides.supplierKpp ?? process.env.SUPPLIER_KPP ?? "",
    supplierOgrn: overrides.supplierOgrn ?? process.env.SUPPLIER_OGRN ?? "",
    supplierAddress:
      overrides.supplierAddress ?? process.env.SUPPLIER_ADDRESS ?? "",
    supplierBank: overrides.supplierBank ?? process.env.SUPPLIER_BANK ?? "",
    supplierBik: overrides.supplierBik ?? process.env.SUPPLIER_BIK ?? "",
    supplierAccount:
      overrides.supplierAccount ?? process.env.SUPPLIER_ACCOUNT ?? "",
    supplierCorrAccount:
      overrides.supplierCorrAccount ?? process.env.SUPPLIER_CORR_ACCOUNT ?? "",
  };
}
