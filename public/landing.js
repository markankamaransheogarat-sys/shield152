(function () {
  "use strict";

  let lastReport = null;
  let lastScanId = "";
  let activeFilter = "all";

  const scanForm = document.getElementById("scan-form");
  const scanUrlInput = document.getElementById("scan-url");
  const scanStatus = document.getElementById("scan-status");
  const scanResult = document.getElementById("scan-result");
  const matrixBody = document.getElementById("matrix-tbody");

  const SEVERITY_BADGES = {
    critical: '<span class="badge sev-critical">Критично</span>',
    high: '<span class="badge sev-high">Высокий риск</span>',
    medium: '<span class="badge sev-medium">Средний риск</span>',
    info: '<span class="badge sev-info">Уведомление</span>',
    pass: '<span class="badge sev-pass">Пройдено ✓</span>',
  };

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatRub(val) {
    return Number(val || 0).toLocaleString("ru-RU") + " ₽";
  }

  async function runScan(targetUrl) {
    scanUrlInput.value = targetUrl;
    scanStatus.style.display = "block";
    scanStatus.textContent =
      "Выполняется проверка DOM-структуры, форм сбора ПДн, cookie и сетевых соединений...";
    scanResult.style.display = "none";
    document.getElementById("scan-submit").disabled = true;

    try {
      const res = await fetch("/api/v1/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: targetUrl }),
      });
      const data = await res.json();
      if (!res.ok) {
        scanStatus.textContent = `Ошибка проверки: ${data.message || "не удалось проанализировать сайт"}`;
        return;
      }
      lastReport = data.report;
      lastScanId = data.scanId || "";
      renderPassport(lastReport);
      renderMatrix();
      scanStatus.style.display = "none";
      scanResult.scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      scanStatus.textContent = `Сетевая ошибка: ${err.message}`;
    } finally {
      document.getElementById("scan-submit").disabled = false;
    }
  }

  function renderPassport(report) {
    scanResult.style.display = "block";
    const scoreEl = document.getElementById("res-score");
    scoreEl.textContent = `${report.score} / 100`;
    scoreEl.style.color =
      report.score >= 85
        ? "var(--brand)"
        : report.score >= 55
          ? "var(--warn)"
          : "var(--danger)";

    document.getElementById("res-url-label").textContent = report.url;
    document.getElementById("res-fines").textContent =
      report.fineMaxRub > 0 ? `до ${formatRub(report.fineMaxRub)}` : "0 ₽";

    const issueCount = report.findings.filter(
      (f) => f.severity !== "info",
    ).length;
    const passCount = (report.passedChecks || []).length;
    const pagesCount = report.summary.pagesScanned?.length || 1;
    document.getElementById("res-counts-note").textContent =
      `Страниц: ${pagesCount} · Нарушений: ${issueCount} · Пройдено: ${passCount}`;

    document.getElementById("res-forms").textContent =
      `${report.summary.unprotectedForms} из ${report.summary.piiForms} без защиты`;

    document.getElementById("res-foreign").textContent =
      `${report.summary.foreignDependencies} внешн. / ${report.summary.foreignMessengers} месс.`;
    const scannedList = (report.summary.pagesScanned || [])
      .map((u) => {
        try {
          return new URL(u).pathname || "/";
        } catch {
          return u;
        }
      })
      .slice(0, 5)
      .join(", ");
    document.getElementById("res-mx-note").textContent =
      `Обход: ${scannedList}` +
      (report.summary.mxHosts?.length
        ? ` · MX: ${report.summary.mxHosts[0]}`
        : "");
  }

  function renderMatrix() {
    if (!lastReport) return;

    const rows = [];
    for (const f of lastReport.findings) {
      rows.push({
        kind: f.severity === "info" ? "info" : "issue",
        severity: f.severity,
        title: f.title,
        lawRef: f.lawRef,
        fineText:
          f.fineMaxRub > 0
            ? `${formatRub(f.fineMinRub)} – ${formatRub(f.fineMaxRub)}`
            : "—",
        evidence: f.evidence,
        description: f.description,
        fixHint: f.fixHint,
        autoFixable: f.autoFixableByShield,
      });
    }
    for (const p of lastReport.passedChecks || []) {
      rows.push({
        kind: "passed",
        severity: "pass",
        title: p.title,
        lawRef: p.lawRef,
        fineText: "0 ₽",
        evidence: p.detail,
        description: "Требование выполняется согласно автоматической проверке.",
        fixHint: "",
        autoFixable: false,
      });
    }

    const filtered = rows.filter((r) => {
      if (activeFilter === "all") return true;
      if (activeFilter === "issues") return r.kind === "issue";
      if (activeFilter === "passed") return r.kind === "passed";
      if (activeFilter === "152") return r.lawRef.includes("152-ФЗ");
      if (activeFilter === "41") return r.lawRef.includes("41-ФЗ");
      if (activeFilter === "149") return r.lawRef.includes("149-ФЗ");
      return true;
    });

    if (!filtered.length) {
      matrixBody.innerHTML =
        '<tr><td colspan="4" class="muted">По выбранному фильтру записей нет.</td></tr>';
      return;
    }

    matrixBody.innerHTML = filtered
      .map((row, idx) => {
        const detailId = `detail-row-${idx}`;
        return `
        <tr class="matrix-row" data-toggle="${detailId}">
          <td>${SEVERITY_BADGES[row.severity] || esc(row.severity)}</td>
          <td>
            <div style="font-weight:600;">${esc(row.title)}</div>
            <div class="muted" style="font-size:12px;">${esc(row.evidence)}</div>
          </td>
          <td><span class="mono" style="font-size:12px;">${esc(row.lawRef)}</span></td>
          <td style="font-variant-numeric:tabular-nums;font-weight:600;">${esc(row.fineText)}</td>
        </tr>
        <tr id="${detailId}" style="display:${row.kind === "issue" && idx < 2 ? "table-row" : "none"};">
          <td colspan="4" class="matrix-detail">
            <div>${esc(row.description)}</div>
            ${
              row.fixHint
                ? `<div style="margin-top:6px;color:var(--ink);"><strong>Рекомендация:</strong> ${esc(row.fixHint)} ${
                    row.autoFixable
                      ? '<span class="badge sev-pass" style="margin-left:6px;">Закрывается через shield.js</span>'
                      : ""
                  }</div>`
                : ""
            }
          </td>
        </tr>`;
      })
      .join("");

    matrixBody.querySelectorAll(".matrix-row").forEach((tr) => {
      tr.addEventListener("click", () => {
        const target = document.getElementById(tr.dataset.toggle);
        if (target) {
          target.style.display =
            target.style.display === "none" ? "table-row" : "none";
        }
      });
    });
  }

  document.getElementById("matrix-filters").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".filter-pill");
    if (!btn) return;
    activeFilter = btn.dataset.filter;
    document.querySelectorAll("#matrix-filters .filter-pill").forEach((b) => {
      b.classList.toggle("active", b === btn);
    });
    renderMatrix();
  });

  scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    runScan(scanUrlInput.value.trim());
  });

  document.getElementById("scan-demo-vuln").addEventListener("click", () => {
    runScan(`${window.location.origin}/demo/vulnerable-clinic.html`);
  });

  document.getElementById("btn-print-report").addEventListener("click", () => {
    if (lastScanId) {
      window.open(
        `/api/v1/scans/${encodeURIComponent(lastScanId)}/report`,
        "_blank",
      );
    } else {
      window.print();
    }
  });

  document.getElementById("btn-fix-from-scan").addEventListener("click", () => {
    const u = lastReport?.url || scanUrlInput.value.trim();
    window.location.href = u ? `/app?url=${encodeURIComponent(u)}` : "/app";
  });
})();
