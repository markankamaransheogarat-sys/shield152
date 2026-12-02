import type { ComplianceReport } from "../scanner/scorer.js";
import { escapeHtml } from "../security/crypto.js";

export interface WhiteLabelOptions {
  agencyName?: string;
  agencyContacts?: string;
  clientCompany?: string;
  hidePlatformBranding?: boolean;
}

/**
 * Generates an official, print-to-PDF ready White-Label Compliance Audit Report.
 */
export function renderAuditReportHtml(
  report: ComplianceReport,
  opts: WhiteLabelOptions = {},
): string {
  const issuer = opts.agencyName?.trim() || "Щит-152 · Комплаенс-аудит";
  const issuerContacts =
    opts.agencyContacts?.trim() ||
    "Автоматизированный технический аудит (152-ФЗ / 41-ФЗ / 149-ФЗ)";
  const clientLabel = opts.clientCompany?.trim() || report.hostname;

  const formatRub = (n: number) =>
    Number(n || 0).toLocaleString("ru-RU") + " ₽";
  const sevMap: Record<string, { label: string; cls: string }> = {
    critical: { label: "Критично", cls: "sev-critical" },
    high: { label: "Высокий риск", cls: "sev-high" },
    medium: { label: "Средний риск", cls: "sev-medium" },
    info: { label: "Рекомендация", cls: "sev-info" },
  };

  const issueRows = report.findings
    .map((f) => {
      const s = sevMap[f.severity] ?? sevMap.info!;
      return `<tr>
        <td><span class="badge ${s.cls}">${escapeHtml(s.label)}</span></td>
        <td>
          <strong>${escapeHtml(f.title)}</strong>
          <div class="sub">${escapeHtml(f.description)}</div>
          <div class="sub"><em>Артефакт:</em> ${escapeHtml(f.evidence)}</div>
          <div class="fix"><strong>Устранение:</strong> ${escapeHtml(f.fixHint)}</div>
        </td>
        <td class="mono">${escapeHtml(f.lawRef)}</td>
        <td class="num">${f.fineMaxRub > 0 ? `${formatRub(f.fineMinRub)} – ${formatRub(f.fineMaxRub)}` : "—"}</td>
      </tr>`;
    })
    .join("");

  const passedRows = (report.passedChecks || [])
    .map(
      (p) => `<tr>
        <td><span class="badge sev-pass">Выполнено ✓</span></td>
        <td><strong>${escapeHtml(p.title)}</strong><div class="sub">${escapeHtml(p.detail)}</div></td>
        <td class="mono">${escapeHtml(p.lawRef)}</td>
        <td class="num">0 ₽</td>
      </tr>`,
    )
    .join("");

  return `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <title>Отчёт технического аудита — ${escapeHtml(clientLabel)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 28px; color: #111827; background: #f3f4f6; font-size: 13.5px; line-height: 1.5; }
    .page { max-width: 940px; margin: 0 auto; background: #fff; border: 1px solid #d1d5db; border-radius: 10px; padding: 34px 38px; }
    .head { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #111827; padding-bottom: 16px; margin-bottom: 20px; gap: 20px; flex-wrap: wrap; }
    .issuer { font-size: 17px; font-weight: 700; }
    .muted { color: #6b7280; font-size: 12.5px; }
    .kpi { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 22px; }
    .kpi-box { border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px 14px; background: #f9fafb; }
    .kpi-val { font-size: 20px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; margin-top: 12px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #e5e7eb; vertical-align: top; }
    th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #6b7280; background: #f9fafb; }
    .sub { color: #4b5563; font-size: 12.5px; margin-top: 3px; }
    .fix { margin-top: 5px; padding: 5px 8px; background: #f3f4f6; border-radius: 5px; font-size: 12.5px; }
    .mono { font-family: ui-monospace, Menlo, monospace; font-size: 11.5px; }
    .num { font-variant-numeric: tabular-nums; white-space: nowrap; font-weight: 600; }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 600; white-space: nowrap; }
    .sev-critical { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
    .sev-high { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
    .sev-medium { background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe; }
    .sev-info { background: #f3f4f6; color: #374151; border: 1px solid #d1d5db; }
    .sev-pass { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
    .toolbar { max-width: 940px; margin: 0 auto 14px; display: flex; justify-content: flex-end; gap: 10px; }
    .btn { background: #111827; color: #fff; border: none; border-radius: 6px; padding: 9px 16px; cursor: pointer; font-weight: 600; }
    @media print { .toolbar { display: none; } body { background: #fff; padding: 0; } .page { border: none; padding: 0; } }
  </style>
</head>
<body>
  <div class="toolbar">
    <button class="btn" onclick="window.print()">Сохранить в PDF / Распечатать</button>
  </div>
  <div class="page">
    <div class="head">
      <div>
        <div class="issuer">${escapeHtml(issuer)}</div>
        <div class="muted">${escapeHtml(issuerContacts)}</div>
      </div>
      <div style="text-align:right;">
        <div style="font-weight:700;">ПРОТОКОЛ ТЕХНИЧЕСКОГО АУДИТА САЙТА</div>
        <div class="muted">Дата: ${escapeHtml(report.scannedAt.slice(0, 10))} · Объект: ${escapeHtml(clientLabel)}</div>
      </div>
    </div>

    <div class="kpi">
      <div class="kpi-box">
        <div class="muted">Индекс соответствия</div>
        <div class="kpi-val">${report.score} / 100</div>
      </div>
      <div class="kpi-box">
        <div class="muted">Оценка рисков КоАП</div>
        <div class="kpi-val" style="color:#b91c1c;">до ${escapeHtml(formatRub(report.fineMaxRub))}</div>
      </div>
      <div class="kpi-box">
        <div class="muted">Незащищённых форм</div>
        <div class="kpi-val">${report.summary.unprotectedForms} из ${report.summary.piiForms}</div>
      </div>
      <div class="kpi-box">
        <div class="muted">Проверено страниц</div>
        <div class="kpi-val">${report.summary.pagesScanned?.length ?? 1}</div>
      </div>
    </div>

    <div class="muted" style="margin-bottom:14px;">
      <strong>Проверенные URL:</strong> ${escapeHtml((report.summary.pagesScanned ?? [report.url]).join(", "))}<br/>
      <strong>Обнаруженные ИНН:</strong> ${escapeHtml(report.summary.detectedInns.join(", ") || "не найдены")} ·
      <strong>Почтовые MX:</strong> ${escapeHtml(report.summary.mxHosts.join(", ") || "не определены")}
    </div>

    <table>
      <thead>
        <tr>
          <th style="width:110px;">Статус</th>
          <th>Контрольная точка и рекомендации</th>
          <th style="width:190px;">Норма</th>
          <th style="width:140px;">Санкция КоАП</th>
        </tr>
      </thead>
      <tbody>
        ${issueRows}
        ${passedRows}
      </tbody>
    </table>

    <div class="muted" style="margin-top:24px;border-top:1px solid #e5e7eb;padding-top:12px;">
      ${opts.hidePlatformBranding ? escapeHtml(issuer) : "Сформировано платформой Щит-152"} · Отпечаток отчёта: <span class="mono">${escapeHtml(report.fingerprintHash.slice(0, 16))}</span>
    </div>
  </div>
</body>
</html>`;
}
