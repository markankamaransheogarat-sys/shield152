(function () {
  "use strict";

  const LS_KEY = "shield152_workspace_key";
  let apiKey = localStorage.getItem(LS_KEY) || "";
  let activeSiteId = "";
  let sitesCache = [];
  let docsCache = null;
  let lastScannedUrl = "";
  let activeRoomId = "";

  // --- Tabs ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
    });
  });

  function switchTab(tabName) {
    document
      .querySelectorAll(".tab-btn")
      .forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    document
      .querySelectorAll(".panel")
      .forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
    if (tabName === "dashboard") loadSites();
    if (tabName === "consents") loadConsents();
    if (tabName === "documents") loadDocuments();
    if (tabName === "portal") loadPortalRooms();
  }

  async function ensureWorkspace() {
    if (apiKey) return apiKey;
    const res = await fetch("/api/v1/workspaces", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Мой кабинет Щит-152" }),
    });
    const data = await res.json();
    apiKey = data.apiKey;
    localStorage.setItem(LS_KEY, apiKey);
    document.getElementById("workspace-badge").textContent =
      "Рабочее пространство активно";
    return apiKey;
  }

  async function authFetch(url, opts = {}) {
    await ensureWorkspace();
    const headers = Object.assign({}, opts.headers || {}, {
      Authorization: `Bearer ${apiKey}`,
    });
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    if (res.status === 401) {
      localStorage.removeItem(LS_KEY);
      apiKey = "";
      await ensureWorkspace();
      headers.Authorization = `Bearer ${apiKey}`;
      return fetch(url, Object.assign({}, opts, { headers }));
    }
    return res;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatRub(val) {
    return Number(val || 0).toLocaleString("ru-RU") + " ₽";
  }

  // --- TAB 1: SCANNER ---
  const scanForm = document.getElementById("scan-form");
  const scanUrlInput = document.getElementById("scan-url");
  const scanStatus = document.getElementById("scan-status");
  const scanResult = document.getElementById("scan-result");

  async function runScan(targetUrl) {
    scanUrlInput.value = targetUrl;
    lastScannedUrl = targetUrl;
    scanStatus.textContent =
      "Выполняется глубокий анализ DOM, форм, cookie и сетевых запросов...";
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
        scanStatus.textContent = `Ошибка: ${data.message || "не удалось проверить сайт"}`;
        return;
      }
      renderReport(data.report);
      scanStatus.textContent = `Проверка завершена (${data.report.engine}). URL: ${data.report.url}`;
    } catch (err) {
      scanStatus.textContent = `Сетевая ошибка: ${err.message}`;
    } finally {
      document.getElementById("scan-submit").disabled = false;
    }
  }

  function renderReport(report) {
    scanResult.style.display = "block";
    const scoreEl = document.getElementById("res-score");
    scoreEl.textContent = `${report.score} / 100`;
    scoreEl.style.color =
      report.score >= 80
        ? "var(--emerald)"
        : report.score >= 50
          ? "var(--amber)"
          : "var(--red)";

    document.getElementById("res-fines").textContent =
      report.fineMaxRub > 0
        ? `до ${formatRub(report.fineMaxRub)}`
        : "0 ₽ (риски низкие)";
    document.getElementById("res-forms").textContent =
      `${report.summary.unprotectedForms} из ${report.summary.piiForms}`;
    document.getElementById("res-foreign").textContent =
      `${report.summary.foreignDependencies} скрипт. / ${report.summary.foreignMessengers} месс.`;

    const box = document.getElementById("res-findings");
    if (!report.findings.length) {
      box.innerHTML =
        '<div class="pill-ok">Критических нарушений не обнаружено</div>';
      return;
    }

    box.innerHTML = report.findings
      .map(
        (f) => `
      <div class="finding-item">
        <div class="finding-head">
          <div class="finding-title">${escapeHtml(f.title)}</div>
          <div>
            <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            ${f.fineMaxRub > 0 ? `<span class="badge sev-critical">${formatRub(f.fineMinRub)} – ${formatRub(f.fineMaxRub)}</span>` : ""}
          </div>
        </div>
        <div class="finding-meta">Норма: <strong>${escapeHtml(f.lawRef)}</strong> • Доказательство: ${escapeHtml(f.evidence)}</div>
        <div>${escapeHtml(f.description)}</div>
        <div class="finding-fix">
          <strong>Решение:</strong> ${escapeHtml(f.fixHint)}
          ${f.autoFixableByShield ? ' <span class="pill-ok" style="margin-left:8px;">Закрывается скриптом shield.js</span>' : ""}
        </div>
      </div>`,
      )
      .join("");
  }

  scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    runScan(scanUrlInput.value.trim());
  });

  document.getElementById("scan-demo-vuln").addEventListener("click", () => {
    runScan(`${window.location.origin}/demo/vulnerable-clinic.html`);
  });

  document.getElementById("btn-fix-from-scan").addEventListener("click", () => {
    if (lastScannedUrl)
      document.getElementById("site-url").value = lastScannedUrl;
    switchTab("dashboard");
  });

  // --- TAB 2: SITES & SHIELD.JS ---
  document
    .getElementById("create-site-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = {
        url: document.getElementById("site-url").value.trim(),
        companyName: document.getElementById("site-company").value.trim(),
        inn: document.getElementById("site-inn").value.trim(),
        ogrn: document.getElementById("site-ogrn").value.trim(),
        contactEmail: document.getElementById("site-email").value.trim(),
        rknRegNumber: document.getElementById("site-rkn").value.trim(),
        runInitialScan: true,
      };
      const res = await authFetch("/api/v1/sites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        alert(data.message || "Ошибка создания сайта");
        return;
      }
      activeSiteId = data.site.id;
      await loadSites();
    });

  async function loadSites() {
    const res = await authFetch("/api/v1/sites");
    const data = await res.json();
    sitesCache = data.sites || [];

    const select = document.getElementById("active-site-select");
    select.innerHTML = sitesCache
      .map(
        (s) =>
          `<option value="${escapeHtml(s.id)}">${escapeHtml(s.domain)} (${s.company_name || "без названия"})</option>`,
      )
      .join("");

    if (!activeSiteId && sitesCache.length > 0) {
      activeSiteId = sitesCache[0].id;
    }
    if (activeSiteId) select.value = activeSiteId;

    renderActiveSiteDetails();
    await loadAlerts();
  }

  document
    .getElementById("active-site-select")
    .addEventListener("change", (e) => {
      activeSiteId = e.target.value;
      renderActiveSiteDetails();
      loadAlerts();
    });

  function renderActiveSiteDetails() {
    const site = sitesCache.find((s) => s.id === activeSiteId);
    const box = document.getElementById("active-site-details");
    if (!site) {
      box.innerHTML =
        "Добавьте сайт слева, чтобы получить скрипт <code>shield.js</code>.";
      return;
    }
    const protectedDemoLink = `${window.location.origin}/demo/protected-clinic.html?site_id=${encodeURIComponent(site.id)}`;
    box.innerHTML = `
      <div style="margin-bottom:10px;">
        <strong>Домен:</strong> ${escapeHtml(site.domain)} ·
        <strong>Индекс:</strong> ${site.last_score !== null ? `${site.last_score}/100` : "не проверен"}
      </div>
      <div class="muted" style="margin-bottom:6px;">Вставьте эту строку перед <code>&lt;/head&gt;</code> на вашем сайте:</div>
      <div class="code-box" id="embed-snippet">${escapeHtml(site.embedSnippet)}</div>
      <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn btn-secondary" type="button" onclick="navigator.clipboard.writeText(document.getElementById('embed-snippet').textContent)">Скопировать скрипт</button>
        <a class="btn" style="text-decoration:none;" href="${protectedDemoLink}" target="_blank">Протестировать на демо-сайте ↗</a>
      </div>
    `;
  }

  async function loadAlerts() {
    if (!activeSiteId) return;
    const res = await authFetch(`/api/v1/sites/${activeSiteId}/alerts`);
    const data = await res.json();
    const list = document.getElementById("alerts-list");
    if (!data.alerts?.length) {
      list.innerHTML = '<span class="muted">Новых алертов пока нет.</span>';
      return;
    }
    list.innerHTML = data.alerts
      .map(
        (a) => `
      <div class="finding-item">
        <div class="finding-head">
          <strong>${escapeHtml(a.title)}</strong>
          <span class="badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
        </div>
        <div class="finding-meta">${escapeHtml(a.created_at)}</div>
        <div>${escapeHtml(a.details)}</div>
      </div>`,
      )
      .join("");
  }

  document
    .getElementById("btn-run-monitor")
    .addEventListener("click", async () => {
      if (!activeSiteId) return alert("Сначала выберите или создайте сайт");
      const btn = document.getElementById("btn-run-monitor");
      btn.disabled = true;
      btn.textContent = "Проверка...";
      try {
        await authFetch(`/api/v1/sites/${activeSiteId}/check`, {
          method: "POST",
        });
        await loadSites();
      } finally {
        btn.disabled = false;
        btn.textContent = "Запустить проверку сейчас";
      }
    });

  // --- TAB 3: CONSENTS ---
  async function loadConsents() {
    await loadSites();
    if (!activeSiteId) return;
    const res = await authFetch(`/api/v1/sites/${activeSiteId}/consents`);
    const data = await res.json();

    const status = document.getElementById("ledger-status");
    status.textContent = data.verification?.valid
      ? `Цепочка SHA-256 валидна (${data.verification.totalRecords} зап.)`
      : "Ошибка целостности цепочки!";

    const tbody = document.getElementById("consents-tbody");
    if (!data.consents?.length) {
      tbody.innerHTML =
        '<tr><td colspan="6" class="muted">Согласий пока не зафиксировано. Откройте демо-сайт с подключённым скриптом и отправьте форму!</td></tr>';
      return;
    }

    tbody.innerHTML = data.consents
      .map(
        (c) => `
      <tr>
        <td>${escapeHtml(c.created_at.replace("T", " ").slice(0, 19))}</td>
        <td><span class="badge sev-info">${escapeHtml(c.consent_type)}</span></td>
        <td>${escapeHtml(c.subject_hint || "—")}</td>
        <td style="max-width:200px;word-break:break-all;">${escapeHtml(c.page_url)}</td>
        <td><code>${escapeHtml(c.record_hash.slice(0, 16))}...</code></td>
        <td><button class="chip-btn" type="button" data-proof-id="${escapeHtml(c.id)}">Справка PDF</button></td>
      </tr>`,
      )
      .join("");

    tbody.querySelectorAll("[data-proof-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const resp = await authFetch(
          `/api/v1/sites/${activeSiteId}/consents/${btn.dataset.proofId}/proof`,
        );
        const html = await resp.text();
        const w = window.open("", "_blank");
        if (w) {
          w.document.write(html);
          w.document.close();
        }
      });
    });
  }

  document
    .getElementById("btn-refresh-consents")
    .addEventListener("click", loadConsents);

  // --- TAB 4: DOCUMENTS ---
  async function loadDocuments() {
    await loadSites();
    if (!activeSiteId) return;
    const res = await authFetch(`/api/v1/sites/${activeSiteId}/documents`);
    const data = await res.json();
    docsCache = data.documents;
    renderSelectedDocument();
  }

  function renderSelectedDocument() {
    if (!docsCache) return;
    const kind = document.getElementById("doc-kind-select").value;
    const doc = docsCache[kind];
    document.getElementById("doc-preview").textContent = doc
      ? doc.markdown
      : "Документ не найден";
  }

  document
    .getElementById("doc-kind-select")
    .addEventListener("change", renderSelectedDocument);
  document.getElementById("btn-open-doc-html").addEventListener("click", () => {
    if (!activeSiteId) return;
    const kind = document.getElementById("doc-kind-select").value;
    if (kind === "rkn_draft")
      return alert("Черновик РКН предназначен для переноса на pd.rkn.gov.ru");
    window.open(`/docs/${activeSiteId}/${kind}`, "_blank");
  });

  // --- TAB 5: 41-FZ PORTAL ---
  document
    .getElementById("create-room-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      const res = await authFetch("/api/v1/portal/rooms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          siteId: activeSiteId || undefined,
          title: document.getElementById("room-title").value.trim(),
          clientName: document.getElementById("room-client").value.trim(),
          ttlDays: Number(document.getElementById("room-ttl").value || 14),
        }),
      });
      const data = await res.json();
      if (!res.ok) return alert(data.message || "Ошибка создания комнаты");

      const banner = document.getElementById("room-created-banner");
      banner.style.display = "block";
      banner.innerHTML = `
      <strong>Комната создана!</strong> Отправьте клиенту ссылку и одноразовый PIN:<br/>
      Ссылка: <a href="${escapeHtml(data.room.portalUrl)}" target="_blank" style="color:#6ee7b7;">${escapeHtml(data.room.portalUrl)}</a><br/>
      PIN-код доступа: <strong style="font-size:1.1rem;">${escapeHtml(data.pin)}</strong>
    `;
      await loadPortalRooms();
    });

  async function loadPortalRooms() {
    const res = await authFetch("/api/v1/portal/rooms");
    const data = await res.json();
    const list = document.getElementById("portal-rooms-list");
    if (!data.rooms?.length) {
      list.innerHTML = "Комнат пока нет.";
      return;
    }
    list.innerHTML = data.rooms
      .map(
        (r) => `
      <div class="finding-item" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
        <div>
          <strong>${escapeHtml(r.title)}</strong> (${escapeHtml(r.clientName)})<br/>
          <span class="muted">До ${escapeHtml(r.expiresAt.slice(0, 10))}</span>
        </div>
        <div style="display:flex;gap:8px;">
          <a class="chip-btn" style="text-decoration:none;" href="${escapeHtml(r.portalUrl)}" target="_blank">Открыть как клиент ↗</a>
          <button class="chip-btn" type="button" data-inspect-room="${escapeHtml(r.id)}">Управлять</button>
        </div>
      </div>`,
      )
      .join("");

    list.querySelectorAll("[data-inspect-room]").forEach((btn) => {
      btn.addEventListener("click", () => inspectRoom(btn.dataset.inspectRoom));
    });
  }

  async function inspectRoom(roomId) {
    activeRoomId = roomId;
    const res = await authFetch(`/api/v1/portal/rooms/${roomId}/details`);
    const data = await res.json();
    document.getElementById("room-inspector").style.display = "block";
    document.getElementById("inspector-title").textContent =
      `${data.room.title} (${data.room.clientName})`;

    const msgBox = document.getElementById("inspector-messages");
    msgBox.textContent = data.messages.length
      ? data.messages
          .map(
            (m) =>
              `[${m.sender_role === "operator" ? "Менеджер" : "Клиент"} ${m.sender_name}]: ${m.body}`,
          )
          .join("\n\n")
      : "Сообщений пока нет.";

    const filesBox = document.getElementById("inspector-files");
    if (!data.files.length) {
      filesBox.innerHTML = '<span class="muted">Файлов нет</span>';
    } else {
      filesBox.innerHTML = data.files
        .map(
          (f) => `
        <div style="margin-bottom:8px;">
          <button class="chip-btn" type="button" data-dl-file="${escapeHtml(f.id)}" data-dl-name="${escapeHtml(f.original_name)}">
            Скачать: ${escapeHtml(f.original_name)} (${Math.round(f.size_bytes / 1024)} КБ)
          </button>
        </div>`,
        )
        .join("");
      filesBox.querySelectorAll("[data-dl-file]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const resp = await authFetch(
            `/api/v1/portal/rooms/${activeRoomId}/files/${btn.dataset.dlFile}`,
          );
          const blob = await resp.blob();
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = btn.dataset.dlName;
          a.click();
        });
      });
    }
  }

  document
    .getElementById("operator-msg-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!activeRoomId) return;
      const body = document.getElementById("operator-msg-body").value.trim();
      await authFetch(`/api/v1/portal/rooms/${activeRoomId}/messages`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ body }),
      });
      document.getElementById("operator-msg-body").value = "";
      await inspectRoom(activeRoomId);
    });

  document
    .getElementById("btn-delete-room")
    .addEventListener("click", async () => {
      if (!activeRoomId) return;
      await authFetch(`/api/v1/portal/rooms/${activeRoomId}`, {
        method: "DELETE",
      });
      document.getElementById("room-inspector").style.display = "none";
      activeRoomId = "";
      await loadPortalRooms();
    });
})();
