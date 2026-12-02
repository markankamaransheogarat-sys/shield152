import type { AppConfig } from "../config.js";
import type { InvoiceRecord } from "../db/repositories.js";
import { escapeHtml } from "../security/crypto.js";
import { getTariffPlan } from "./plans.js";

function formatRuDate(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return escapeHtml(iso);
  return date.toLocaleDateString("ru-RU", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
  });
}

function formatMoney(amountRub: number): string {
  return `${amountRub.toLocaleString("ru-RU")},00`;
}

/**
 * Renders an official printable Russian B2B invoice ("Счёт на оплату") with XSS escaping.
 */
export function renderRussianInvoiceHtml(
  invoice: InvoiceRecord,
  config: AppConfig,
): string {
  const plan = getTariffPlan(invoice.plan_id);
  const planTitle = plan?.nameRu ?? invoice.plan_id;
  const periodLabel =
    invoice.billing_cycle === "yearly" ? "12 месяцев" : "1 месяц";
  const createdDate = formatRuDate(invoice.created_at);
  const paidDate = invoice.paid_at ? formatRuDate(invoice.paid_at) : "";

  const supplierLine = [
    config.supplierName,
    config.supplierInn ? `ИНН ${config.supplierInn}` : "",
    config.supplierKpp ? `КПП ${config.supplierKpp}` : "",
    config.supplierOgrn ? `ОГРН ${config.supplierOgrn}` : "",
    config.supplierAddress,
  ]
    .filter(Boolean)
    .join(", ");

  const buyerLine = [
    invoice.buyer_name || "Покупатель (реквизиты не указаны)",
    invoice.buyer_inn ? `ИНН ${invoice.buyer_inn}` : "",
    invoice.buyer_kpp ? `КПП ${invoice.buyer_kpp}` : "",
    invoice.buyer_address,
    invoice.buyer_email,
  ]
    .filter(Boolean)
    .join(", ");

  const statusBadge =
    invoice.status === "paid"
      ? `<span class="badge paid">ОПЛАЧЕН (${escapeHtml(paidDate)})</span>`
      : `<span class="badge pending">ОЖИДАЕТ ОПЛАТЫ</span>`;

  return `<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8" />
  <title>Счёт на оплату № ${escapeHtml(invoice.invoice_number)}</title>
  <style>
    body { font-family: Arial, Helvetica, sans-serif; color: #111827; margin: 28px auto; max-width: 820px; font-size: 13px; line-height: 1.45; }
    .toolbar { display: flex; justify-content: space-between; align-items: center; padding: 10px 14px; background: #f3f4f6; border-radius: 8px; margin-bottom: 20px; }
    .print-btn { background: #111827; color: #fff; border: 0; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-weight: 700; font-size: 11px; }
    .badge.paid { background: #dcfce7; color: #166534; }
    .badge.pending { background: #fef3c7; color: #92400e; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 16px; }
    th, td { border: 1px solid #111827; padding: 6px 8px; vertical-align: top; text-align: left; }
    th { background: #f9fafb; font-weight: 700; }
    .num { text-align: right; white-space: nowrap; }
    h1 { font-size: 19px; margin: 16px 0 10px; border-bottom: 2px solid #111827; padding-bottom: 6px; }
    .meta-row { margin-bottom: 8px; }
    .meta-label { display: inline-block; width: 110px; color: #4b5563; }
    .totals { width: 320px; margin-left: auto; border: none; }
    .totals td { border: none; padding: 3px 6px; }
    .sign-grid { display: flex; justify-content: space-between; margin-top: 32px; gap: 24px; }
    .sign-box { flex: 1; border-top: 1px solid #111827; padding-top: 6px; font-size: 12px; color: #374151; }
    .note { margin-top: 18px; font-size: 11px; color: #4b5563; }
    @media print { .toolbar { display: none; } body { margin: 0; } }
  </style>
</head>
<body>
  <div class="toolbar">
    <div>Документ для бухгалтерии: <strong>Счёт № ${escapeHtml(invoice.invoice_number)}</strong> ${statusBadge}</div>
    <button class="print-btn" onclick="window.print()">Распечатать / Сохранить PDF</button>
  </div>

  <table>
    <tr>
      <td colspan="2" rowspan="2" style="width: 56%;">
        <div style="font-size: 11px; color: #4b5563;">Банк получателя</div>
        <div>${escapeHtml(config.supplierBank || "Укажите SUPPLIER_BANK в .env")}</div>
      </td>
      <td style="width: 12%;">БИК</td>
      <td>${escapeHtml(config.supplierBik || "—")}</td>
    </tr>
    <tr>
      <td>Сч. №</td>
      <td>${escapeHtml(config.supplierCorrAccount || "—")}</td>
    </tr>
    <tr>
      <td style="width: 28%;">ИНН ${escapeHtml(config.supplierInn || "—")}</td>
      <td style="width: 28%;">КПП ${escapeHtml(config.supplierKpp || "—")}</td>
      <td rowspan="2">Сч. №</td>
      <td rowspan="2">${escapeHtml(config.supplierAccount || "—")}</td>
    </tr>
    <tr>
      <td colspan="2">
        <div style="font-size: 11px; color: #4b5563;">Получатель</div>
        <div>${escapeHtml(config.supplierName)}</div>
      </td>
    </tr>
  </table>

  <h1>Счёт на оплату № ${escapeHtml(invoice.invoice_number)} от ${escapeHtml(createdDate)}</h1>

  <div class="meta-row"><span class="meta-label">Поставщик:</span> <strong>${escapeHtml(supplierLine)}</strong></div>
  <div class="meta-row"><span class="meta-label">Покупатель:</span> <strong>${escapeHtml(buyerLine)}</strong></div>
  <div class="meta-row"><span class="meta-label">Основание:</span> Публичная оферта сервиса «Щит-152» (комплаенс 152-ФЗ, 41-ФЗ, 149-ФЗ)</div>

  <table style="margin-top: 14px;">
    <thead>
      <tr>
        <th style="width: 36px;">№</th>
        <th>Наименование товара (услуги, права)</th>
        <th style="width: 64px;">Кол-во</th>
        <th style="width: 52px;">Ед.</th>
        <th style="width: 110px;">Цена</th>
        <th style="width: 110px;">Сумма</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>1</td>
        <td>
          Доступ к программному комплексу «Щит-152» (SaaS-подписка), тариф «${escapeHtml(planTitle)}» на период ${escapeHtml(periodLabel)}
        </td>
        <td class="num">1</td>
        <td>шт</td>
        <td class="num">${escapeHtml(formatMoney(invoice.amount_rub))}</td>
        <td class="num">${escapeHtml(formatMoney(invoice.amount_rub))}</td>
      </tr>
    </tbody>
  </table>

  <table class="totals">
    <tr>
      <td><strong>Итого:</strong></td>
      <td class="num"><strong>${escapeHtml(formatMoney(invoice.amount_rub))} ₽</strong></td>
    </tr>
    <tr>
      <td>Без налога (НДС, УСН):</td>
      <td class="num">—</td>
    </tr>
    <tr>
      <td><strong>Всего к оплате:</strong></td>
      <td class="num"><strong>${escapeHtml(formatMoney(invoice.amount_rub))} ₽</strong></td>
    </tr>
  </table>

  <div class="note">
    Оплата данного счёта означает согласие с условиями оферты. Назначение платежа:
    «Оплата по счёту № ${escapeHtml(invoice.invoice_number)} от ${escapeHtml(createdDate)} за ПО «Щит-152». Без НДС».
    Учётный ID: ${escapeHtml(invoice.id)}.
  </div>

  <div class="sign-grid">
    <div class="sign-box">Руководитель / ИП _____________________</div>
    <div class="sign-box">Бухгалтер _____________________</div>
  </div>
</body>
</html>`;
}
