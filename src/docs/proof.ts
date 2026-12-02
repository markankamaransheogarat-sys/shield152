import type { ConsentRecord, SiteRecord } from "../db/repositories.js";
import { escapeHtml } from "../security/crypto.js";

/**
 * Renders a printable 152-FZ Consent Proof Certificate for RKN / court inspections.
 */
export function renderConsentProofHtml(
  consent: ConsentRecord,
  site: SiteRecord,
  chainValid: boolean,
): string {
  const typeLabel: Record<ConsentRecord["consent_type"], string> = {
    pdn: "Отдельное согласие на обработку персональных данных (152-ФЗ)",
    marketing:
      "Отдельное согласие на получение рекламных рассылок (38-ФЗ / 152-ФЗ)",
    cookies: "Согласие на использование аналитических файлов Cookie",
  };

  return `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <title>Справка о фиксации согласия ${escapeHtml(consent.id)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 780px; margin: 36px auto; padding: 0 20px; color: #0f172a; background: #f8fafc; }
    .sheet { background: #fff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 32px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: ${chainValid ? "#dcfce7" : "#fee2e2"}; color: ${chainValid ? "#166534" : "#991b1b"}; }
    h1 { font-size: 1.4rem; margin: 12px 0 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 20px; font-size: 14px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { width: 240px; color: #475569; font-weight: 600; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
    .actions { margin-top: 20px; display: flex; gap: 10px; }
    @media print { .actions { display: none; } body { background: #fff; margin: 0; } .sheet { border: none; } }
  </style>
</head>
<body>
  <div class="sheet">
    <span class="badge">${chainValid ? "Хэш-цепочка журнала подтверждена" : "Нарушение целостности цепочки"}</span>
    <h1>Справка о фиксации электронного согласия субъекта ПДн</h1>
    <p style="color:#475569;margin-top:4px;">Выписка из неизменяемого журнала согласий (РФ ЦОД, ч. 5 ст. 18 и ст. 9 № 152-ФЗ)</p>
    <table>
      <tr><th>ID записи согласия</th><td><code>${escapeHtml(consent.id)}</code></td></tr>
      <tr><th>Тип согласия</th><td>${escapeHtml(typeLabel[consent.consent_type])}</td></tr>
      <tr><th>Дата и время (UTC)</th><td>${escapeHtml(consent.created_at)}</td></tr>
      <tr><th>Оператор ПДн</th><td>${escapeHtml(site.company_name || site.domain)} (ИНН: ${escapeHtml(site.inn || "не указан")})</td></tr>
      <tr><th>Ресурс / URL страницы</th><td><code>${escapeHtml(consent.page_url)}</code></td></tr>
      <tr><th>Идентификатор субъекта (маск.)</th><td>${escapeHtml(consent.subject_hint || "не указан")}</td></tr>
      <tr><th>SHA-256 текста документа</th><td><code>${escapeHtml(consent.document_version_hash)}</code></td></tr>
      <tr><th>SHA-256 IP-адреса</th><td><code>${escapeHtml(consent.ip_hash)}</code></td></tr>
      <tr><th>User-Agent браузера</th><td><code>${escapeHtml(consent.user_agent)}</code></td></tr>
      <tr><th>Предыдущий хэш цепочки</th><td><code>${escapeHtml(consent.prev_hash)}</code></td></tr>
      <tr><th>Текущий хэш записи (SHA-256)</th><td><code>${escapeHtml(consent.record_hash)}</code></td></tr>
    </table>
    <div class="actions">
      <button onclick="window.print()" style="padding:10px 16px;background:#0f172a;color:#fff;border:none;border-radius:8px;cursor:pointer;font-weight:600;">Распечатать / Сохранить в PDF</button>
    </div>
  </div>
</body>
</html>`;
}
