import type { AppConfig } from "../config.js";
import type {
  AlertRecord,
  ScanRecord,
  ShieldRepository,
  SiteRecord,
} from "../db/repositories.js";
import { scanWebsite } from "../scanner/scanner.js";
import type { ComplianceReport } from "../scanner/scorer.js";
import { dispatchMonitorAlerts } from "./notifier.js";

export interface MonitorRunResult {
  site: SiteRecord;
  scan: ScanRecord;
  report: ComplianceReport;
  alertsCreated: AlertRecord[];
}

/**
 * Runs a compliance check for a monitored site, diffs against the previous
 * snapshot, and creates alerts on regressions or new violations.
 */
export async function runSiteCheck(
  repo: ShieldRepository,
  config: AppConfig,
  site: SiteRecord,
): Promise<MonitorRunResult> {
  const previousScan = repo.getLatestScanForSite(site.id);
  const previousReport = previousScan
    ? (JSON.parse(previousScan.report_json) as ComplianceReport)
    : null;

  const report = await scanWebsite(site.url, config);
  const scan = repo.saveScan({
    siteId: site.id,
    url: report.url,
    hostname: report.hostname,
    score: report.score,
    fineMinRub: report.fineMinRub,
    fineMaxRub: report.fineMaxRub,
    fingerprintHash: report.fingerprintHash,
    report,
  });

  const alertsCreated: AlertRecord[] = [];

  if (previousReport) {
    const prevCodes = new Set(previousReport.findings.map((f) => f.code));
    const newFindings = report.findings.filter(
      (f) => f.severity !== "info" && !prevCodes.has(f.code),
    );

    for (const finding of newFindings) {
      alertsCreated.push(
        repo.createAlert({
          siteId: site.id,
          scanId: scan.id,
          severity: finding.severity === "info" ? "medium" : finding.severity,
          title: `Новое нарушение на ${site.domain}: ${finding.title}`,
          details: `${finding.lawRef}. ${finding.evidence}. ${finding.fixHint}`,
        }),
      );
    }

    if (report.score <= previousReport.score - 10 && newFindings.length === 0) {
      alertsCreated.push(
        repo.createAlert({
          siteId: site.id,
          scanId: scan.id,
          severity: "high",
          title: `Снижение индекса комплаенса ${site.domain} (${previousReport.score} → ${report.score})`,
          details: `Максимальный риск штрафов вырос до ${report.fineMaxRub.toLocaleString("ru-RU")} ₽.`,
        }),
      );
    }

    if (
      report.summary.unprotectedForms >
        previousReport.summary.unprotectedForms &&
      !newFindings.some((f) => f.code.startsWith("FORM_"))
    ) {
      alertsCreated.push(
        repo.createAlert({
          siteId: site.id,
          scanId: scan.id,
          severity: "critical",
          title: `Появились незащищённые формы на ${site.domain}`,
          details: `Незащищённых форм: ${report.summary.unprotectedForms} (было ${previousReport.summary.unprotectedForms}).`,
        }),
      );
    }
  } else if (report.riskLevel === "critical" || report.riskLevel === "high") {
    alertsCreated.push(
      repo.createAlert({
        siteId: site.id,
        scanId: scan.id,
        severity: report.riskLevel === "critical" ? "critical" : "high",
        title: `Первичный аудит ${site.domain}: выявлены риски на сумму до ${report.fineMaxRub.toLocaleString("ru-RU")} ₽`,
        details: `Индекс защиты: ${report.score}/100. Нарушений: ${report.findings.filter((f) => f.severity !== "info").length}.`,
      }),
    );
  }

  if (alertsCreated.length > 0) {
    await dispatchMonitorAlerts(site, alertsCreated, config);
  }

  return { site, scan, report, alertsCreated };
}

/**
 * Iterates over all monitoring-enabled sites and runs sequential checks.
 */
export async function runAllMonitoredChecks(
  repo: ShieldRepository,
  config: AppConfig,
): Promise<{ checked: number; alerts: number; errors: number }> {
  const sites = repo.listMonitoredSites();
  let checked = 0;
  let alerts = 0;
  let errors = 0;

  for (const site of sites) {
    try {
      const res = await runSiteCheck(repo, config, site);
      checked += 1;
      alerts += res.alertsCreated.length;
    } catch {
      errors += 1;
    }
  }

  return { checked, alerts, errors };
}
