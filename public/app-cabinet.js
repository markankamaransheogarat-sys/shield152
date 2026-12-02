(function () {
  "use strict";

  const LS_KEY = "shield152_workspace_key";
  let apiKey = localStorage.getItem(LS_KEY) || "";
  let activeSiteId = "";
  let sitesCache = [];
  let docsCache = null;
  let consentsCache = [];
  let roomsCache = [];
  let activeRoomId = "";
  let activeCms = "html";

  const TAB_TITLES = {
    overview: "Готовность сайта и подключение",
    widget: "Конструктор модуля защиты",
    consents: "Реестр электронных согласий (152-ФЗ)",
    documents: "Локальные нормативные акты и РКН",
    portal: "Защищённый обмен документами (41-ФЗ)",
    monitor: "Мониторинг изменений 24/7",
  };

  const CMS_GUIDES = {
    html: "Вставьте эту строку перед закрывающим тегом <code>&lt;/head&gt;</code> на всех страницах сайта.",
    tilda:
      "Tilda: Настройки сайта → Ещё → HTML-код для вставки внутрь HEAD → вставьте код и переопубликуйте все страницы.",
    wordpress:
      "WordPress: Внешний вид → Редактор тем (<code>header.php</code> перед <code>&lt;/head&gt;</code>) или через плагин WPCode / Insert Headers.",
    bitrix:
      "1С-Битрикс: Настройки → Настройки продукта → Сайты → Шаблоны сайтов → <code>header.php</code> перед <code>&lt;/head&gt;</code>.",
  };

  const params = new URLSearchParams(window.location.search);
  const prefillUrl = params.get("url");
  if (prefillUrl) {
    document.getElementById("site-url").value = prefillUrl;
  }

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function flashBtn(btn, msg) {
    const orig = btn.textContent;
    btn.textContent = msg;
    setTimeout(() => {
      btn.textContent = orig;
    }, 1600);
  }

  async function ensureWorkspace() {
    if (apiKey) return apiKey;
    const res = await fetch("/api/v1/workspaces", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Кабинет Щит-152" }),
    });
    const data = await res.json();
    apiKey = data.apiKey;
    localStorage.setItem(LS_KEY, apiKey);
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

  // --- Tabs ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  function switchTab(tab) {
    document
      .querySelectorAll(".tab-btn")
      .forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document
      .querySelectorAll(".panel")
      .forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    document.getElementById("cab-title").textContent = TAB_TITLES[tab] || "";
    if (tab === "consents") loadConsents();
    if (tab === "documents") loadDocuments();
    if (tab === "portal") loadPortalRooms();
    if (tab === "monitor") loadAlerts();
  }

  // --- Load sites & readiness ---
  async function loadSites() {
    const res = await authFetch("/api/v1/sites");
    const data = await res.json();
    sitesCache = data.sites || [];

    const select = document.getElementById("active-site-select");
    select.innerHTML = sitesCache.length
      ? sitesCache
          .map(
            (s) =>
              `<option value="${esc(s.id)}">${esc(s.domain)} (${esc(s.company_name || "без названия")})</option>`,
          )
          .join("")
      : '<option value="">Сайты не добавлены</option>';

    if (!activeSiteId && sitesCache.length > 0) activeSiteId = sitesCache[0].id;
    if (activeSiteId) select.value = activeSiteId;

    await refreshActiveSiteViews();
  }

  async function refreshActiveSiteViews() {
    const site = sitesCache.find((s) => s.id === activeSiteId);
    if (!site) {
      updateReadinessUI(null);
      renderLivePreview();
      return;
    }

    // Sync widget configurator inputs
    const cfg = site.widgetConfig || {};
    document.getElementById("cfg-color").value = cfg.primaryColor || "#0b5d44";
    document.getElementById("cfg-pos").value = cfg.bannerPosition || "bottom";
    document.getElementById("cfg-selector").value = cfg.formSelector || "form";
    document.getElementById("cfg-cookie").checked =
      cfg.enableCookieBanner !== false;
    document.getElementById("cfg-formguard").checked =
      cfg.enableFormGuard !== false;
    document.getElementById("cfg-marketing").checked =
      cfg.enableMarketingCheckbox !== false;

    document.getElementById("embed-snippet").textContent = site.embedSnippet;
    document.getElementById("notify-tg-chat").value =
      site.notify_telegram_chat_id || "";
    document.getElementById("notify-webhook").value =
      site.notify_webhook_url || "";
    document.getElementById("link-test-demo").href =
      `${window.location.origin}/demo/protected-clinic.html?site_id=${encodeURIComponent(site.id)}`;

    renderLivePreview();

    const [cRes, rRes] = await Promise.all([
      authFetch(`/api/v1/sites/${site.id}/consents`),
      authFetch("/api/v1/portal/rooms"),
    ]);
    const cData = await cRes.json();
    const rData = await rRes.json();
    consentsCache = cData.consents || [];
    roomsCache = rData.rooms || [];

    updateReadinessUI(site);
  }

  function updateReadinessUI(site) {
    const pill = document.getElementById("readiness-pill");
    const pctLabel = document.getElementById("readiness-pct-label");
    const bar = document.getElementById("readiness-bar");
    const list = document.getElementById("readiness-checklist");

    if (!site) {
      pill.textContent = "Готовность: 0%";
      pctLabel.textContent = "0%";
      bar.style.width = "0%";
      list.innerHTML =
        '<div class="muted">Добавьте ресурс справа для расчёта готовности.</div>';
      return;
    }

    const checks = [
      {
        label: "Первичный технический аудит выполнен",
        done: site.last_scan_id !== null,
        tab: "monitor",
      },
      {
        label: "Заполнены реквизиты оператора (ИНН и email)",
        done: Boolean(site.inn && site.contact_email),
        tab: "overview",
      },
      {
        label: "Настроен модуль защиты форм и Cookie",
        done: Boolean(site.widgetConfig?.enableFormGuard),
        tab: "widget",
      },
      {
        label: "Сформированы акты 152-ФЗ (раздельное согласие)",
        done: Boolean(site.company_name || site.inn),
        tab: "documents",
      },
      {
        label: "Зафиксирована первая запись в реестре согласий",
        done: consentsCache.length > 0,
        tab: "consents",
      },
      {
        label: "Создан канал обмена документами 41-ФЗ",
        done: roomsCache.length > 0,
        tab: "portal",
      },
    ];

    const doneCount = checks.filter((c) => c.done).length;
    const pct = Math.round((doneCount / checks.length) * 100);

    pill.textContent = `Готовность: ${pct}%`;
    pctLabel.textContent = `${pct}% (${doneCount}/${checks.length})`;
    bar.style.width = `${pct}%`;

    list.innerHTML = checks
      .map(
        (c) => `
      <div class="checklist-row">
        <div style="display:flex;align-items:center;gap:10px;">
          <span class="badge ${c.done ? "sev-pass" : "sev-info"}">${c.done ? "Готово ✓" : "Ожидает"}</span>
          <span style="font-size:13.5px;">${esc(c.label)}</span>
        </div>
        ${!c.done ? `<button type="button" class="chip-btn" data-jump="${c.tab}">Перейти</button>` : ""}
      </div>`,
      )
      .join("");

    list.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.jump));
    });
  }

  document
    .getElementById("active-site-select")
    .addEventListener("change", (e) => {
      activeSiteId = e.target.value;
      refreshActiveSiteViews();
    });

  document
    .getElementById("btn-lookup-inn")
    .addEventListener("click", async () => {
      const inn = document.getElementById("site-inn").value.trim();
      const noteEl = document.getElementById("inn-lookup-note");
      if (!inn) {
        noteEl.style.display = "block";
        noteEl.textContent = "Введите ИНН (10 или 12 цифр) для проверки.";
        return;
      }
      const btn = document.getElementById("btn-lookup-inn");
      btn.disabled = true;
      btn.textContent = "Проверка...";
      try {
        const res = await authFetch(
          `/api/v1/lookup/inn/${encodeURIComponent(inn)}`,
        );
        const data = await res.json();
        noteEl.style.display = "block";
        if (!res.ok) {
          noteEl.style.color = "var(--danger)";
          noteEl.textContent = data.message || "Некорректный ИНН";
          return;
        }
        const l = data.lookup;
        noteEl.style.color = "var(--ink-secondary)";
        if (l.companyName)
          document.getElementById("site-company").value = l.companyName;
        if (l.ogrn) document.getElementById("site-ogrn").value = l.ogrn;
        if (l.rknRegNumber)
          document.getElementById("site-rkn").value = l.rknRegNumber;
        noteEl.innerHTML = `${esc(l.note)} <a href="${esc(l.rknLookupUrl)}" target="_blank">Реестр РКН ↗</a>`;
      } finally {
        btn.disabled = false;
        btn.textContent = "Проверить";
      }
    });

  document
    .getElementById("create-site-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      const res = await authFetch("/api/v1/sites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: document.getElementById("site-url").value.trim(),
          companyName: document.getElementById("site-company").value.trim(),
          inn: document.getElementById("site-inn").value.trim(),
          ogrn: document.getElementById("site-ogrn").value.trim(),
          contactEmail: document.getElementById("site-email").value.trim(),
          rknRegNumber: document.getElementById("site-rkn").value.trim(),
          runInitialScan: true,
        }),
      });
      const data = await res.json();
      if (!res.ok) return alert(data.message || "Ошибка добавления ресурса");
      activeSiteId = data.site.id;
      await loadSites();
    });

  // --- Widget Configurator + Live Preview ---
  function renderLivePreview() {
    const color = document.getElementById("cfg-color").value;
    const pos = document.getElementById("cfg-pos").value;
    const showCookie = document.getElementById("cfg-cookie").checked;
    const showGuard = document.getElementById("cfg-formguard").checked;
    const showMkt = document.getElementById("cfg-marketing").checked;

    const bannerHtml = showCookie
      ? `<div style="background:#111827;color:#f9fafb;border-radius:8px;padding:10px 12px;font-size:12px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
           <span>Мы используем технические и (с вашего согласия) аналитические cookie.</span>
           <div style="display:flex;gap:6px;">
             <span style="padding:4px 8px;border:1px solid #4b5563;border-radius:5px;">Только необходимые</span>
             <span style="padding:4px 8px;background:${esc(color)};color:#fff;border-radius:5px;font-weight:600;">Принять все</span>
           </div>
         </div>`
      : `<div class="muted" style="font-size:12px;">Cookie-баннер отключён</div>`;

    const formHtml = `
      <div style="background:#fff;border:1px solid var(--border);border-radius:8px;padding:12px;font-size:12.5px;">
        <div style="font-weight:600;margin-bottom:8px;">Пример формы на вашем сайте</div>
        <div style="background:var(--surface-subtle);border:1px solid var(--border);padding:7px 10px;border-radius:5px;margin-bottom:8px;color:var(--muted);">+7 (999) 000-00-00</div>
        ${
          showGuard
            ? `<div style="padding:8px;border:1px solid ${esc(color)}55;background:${esc(color)}10;border-radius:6px;margin-bottom:8px;">
                 <label style="display:flex;gap:6px;align-items:flex-start;margin-bottom:4px;">
                   <input type="checkbox" disabled /> <span>Даю отдельное <u style="color:${esc(color)};">согласие на обработку ПДн</u> (152-ФЗ)</span>
                 </label>
                 ${
                   showMkt
                     ? `<label style="display:flex;gap:6px;align-items:flex-start;">
                          <input type="checkbox" disabled /> <span>Согласие на <u style="color:${esc(color)};">рекламную рассылку</u> (необяз.)</span>
                        </label>`
                     : ""
                 }
               </div>`
            : `<div class="muted" style="margin-bottom:8px;">Автозащита форм отключена</div>`
        }
        <span style="display:inline-block;padding:6px 12px;background:${esc(color)};color:#fff;border-radius:5px;font-weight:600;">Отправить заявку</span>
      </div>`;

    document.getElementById("widget-live-preview").innerHTML =
      pos === "top"
        ? `${bannerHtml}<div style="height:12px;"></div>${formHtml}`
        : `${formHtml}<div style="height:12px;"></div>${bannerHtml}`;
  }

  [
    "cfg-color",
    "cfg-pos",
    "cfg-cookie",
    "cfg-formguard",
    "cfg-marketing",
  ].forEach((id) => {
    document.getElementById(id).addEventListener("input", renderLivePreview);
    document.getElementById(id).addEventListener("change", renderLivePreview);
  });

  document
    .getElementById("widget-config-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!activeSiteId) return alert("Сначала добавьте сайт.");
      const btn = document.getElementById("btn-save-widget");
      const res = await authFetch(`/api/v1/sites/${activeSiteId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          widgetConfig: {
            primaryColor: document.getElementById("cfg-color").value,
            bannerPosition: document.getElementById("cfg-pos").value,
            formSelector:
              document.getElementById("cfg-selector").value.trim() || "form",
            enableCookieBanner: document.getElementById("cfg-cookie").checked,
            enableFormGuard: document.getElementById("cfg-formguard").checked,
            enableMarketingCheckbox:
              document.getElementById("cfg-marketing").checked,
          },
        }),
      });
      if (res.ok) {
        flashBtn(btn, "Сохранено ✓");
        await loadSites();
      }
    });

  document.getElementById("cms-tabs").addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-cms]");
    if (!btn) return;
    activeCms = btn.dataset.cms;
    document
      .querySelectorAll("#cms-tabs [data-cms]")
      .forEach((b) => b.classList.toggle("active", b === btn));
    document.getElementById("cms-guide-text").innerHTML =
      CMS_GUIDES[activeCms] || CMS_GUIDES.html;
  });

  document
    .getElementById("btn-download-wp")
    .addEventListener("click", async () => {
      if (!activeSiteId) return alert("Сначала добавьте сайт.");
      const res = await authFetch(
        `/api/v1/sites/${activeSiteId}/wordpress-plugin.zip`,
      );
      if (!res.ok) return alert("Не удалось скачать плагин");
      const blob = await res.blob();
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "shield152-compliance.zip";
      a.click();
    });

  document
    .getElementById("btn-copy-snippet")
    .addEventListener("click", (ev) => {
      navigator.clipboard.writeText(
        document.getElementById("embed-snippet").textContent || "",
      );
      flashBtn(ev.currentTarget, "Скопировано ✓");
    });

  // --- Consents ---
  async function loadConsents() {
    if (!activeSiteId) return;
    const res = await authFetch(`/api/v1/sites/${activeSiteId}/consents`);
    const data = await res.json();
    consentsCache = data.consents || [];

    const st = document.getElementById("ledger-status");
    st.textContent = data.verification?.valid
      ? `Цепь SHA-256 валидна (${data.verification.totalRecords} зап.)`
      : "Ошибка целостности цепи!";

    const tbody = document.getElementById("consents-tbody");
    if (!consentsCache.length) {
      tbody.innerHTML =
        '<tr><td colspan="6" class="muted">Согласий пока нет. Откройте тестовый стенд и отправьте форму.</td></tr>';
      return;
    }

    tbody.innerHTML = consentsCache
      .map(
        (c) => `
      <tr>
        <td>${esc(c.created_at.replace("T", " ").slice(0, 19))}</td>
        <td><span class="badge sev-info">${esc(c.consent_type.toUpperCase())}</span></td>
        <td>${esc(c.subject_hint || "—")}</td>
        <td style="max-width:200px;word-break:break-all;">${esc(c.page_url)}</td>
        <td><code>${esc(c.record_hash.slice(0, 16))}…</code></td>
        <td><button class="chip-btn" type="button" data-proof-id="${esc(c.id)}">Справка PDF</button></td>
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

  // --- Docs ---
  async function loadDocuments() {
    if (!activeSiteId) return;
    const res = await authFetch(`/api/v1/sites/${activeSiteId}/documents`);
    const data = await res.json();
    docsCache = data.documents;
    renderSelectedDoc();
  }

  function renderSelectedDoc() {
    if (!docsCache) return;
    const kind = document.getElementById("doc-kind-select").value;
    document.getElementById("doc-preview").textContent =
      docsCache[kind]?.markdown || "";
  }

  document
    .getElementById("doc-kind-select")
    .addEventListener("change", renderSelectedDoc);
  document.getElementById("btn-copy-doc").addEventListener("click", (ev) => {
    navigator.clipboard.writeText(
      document.getElementById("doc-preview").textContent || "",
    );
    flashBtn(ev.currentTarget, "Скопировано ✓");
  });
  document.getElementById("btn-open-doc-html").addEventListener("click", () => {
    if (!activeSiteId) return;
    const kind = document.getElementById("doc-kind-select").value;
    if (kind === "rkn_draft")
      return alert("Черновик переносится вручную в форму на pd.rkn.gov.ru.");
    window.open(`/docs/${activeSiteId}/${kind}`, "_blank");
  });

  // --- Portal 41-FZ ---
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
      banner.innerHTML = `<strong>Комната создана.</strong><br/>Ссылка: <a href="${esc(data.room.portalUrl)}" target="_blank">${esc(data.room.portalUrl)}</a><br/>PIN-код: <strong>${esc(data.pin)}</strong>`;
      await loadPortalRooms();
    });

  async function loadPortalRooms() {
    const res = await authFetch("/api/v1/portal/rooms");
    const data = await res.json();
    roomsCache = data.rooms || [];
    const list = document.getElementById("portal-rooms-list");
    if (!roomsCache.length) {
      list.innerHTML = "Активных комнат нет.";
      return;
    }
    list.innerHTML = roomsCache
      .map(
        (r) => `
      <div class="checklist-row">
        <div>
          <strong>${esc(r.title)}</strong> · ${esc(r.clientName)}
          <div class="muted" style="font-size:12px;">До ${esc(r.expiresAt.slice(0, 10))}</div>
        </div>
        <div style="display:flex;gap:6px;">
          <a class="chip-btn" href="${esc(r.portalUrl)}" target="_blank">Как клиент ↗</a>
          <button class="chip-btn" type="button" data-inspect-room="${esc(r.id)}">Открыть</button>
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
      `${data.room.title} — ${data.room.clientName}`;
    document.getElementById("inspector-messages").textContent = data.messages
      .length
      ? data.messages
          .map(
            (m) =>
              `[${m.sender_role === "operator" ? "Представитель" : "Клиент"}]: ${m.body}`,
          )
          .join("\n\n")
      : "Сообщений пока нет.";

    const filesBox = document.getElementById("inspector-files");
    filesBox.innerHTML = data.files.length
      ? data.files
          .map(
            (f) =>
              `<div style="margin-bottom:6px;"><button class="chip-btn" type="button" data-dl-file="${esc(f.id)}" data-dl-name="${esc(f.original_name)}">Скачать: ${esc(f.original_name)} (${Math.max(1, Math.round(f.size_bytes / 1024))} КБ)</button></div>`,
          )
          .join("")
      : '<span class="muted">Файлов нет.</span>';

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

  // --- Monitor ---
  async function loadAlerts() {
    if (!activeSiteId) return;
    const res = await authFetch(`/api/v1/sites/${activeSiteId}/alerts`);
    const data = await res.json();
    const list = document.getElementById("alerts-list");
    if (!data.alerts?.length) {
      list.innerHTML =
        '<span class="muted">Инцидентов и регрессий не зафиксировано.</span>';
      return;
    }
    list.innerHTML = data.alerts
      .map(
        (a) => `
      <div class="checklist-row" style="align-items:flex-start;">
        <div>
          <span class="badge sev-${esc(a.severity)}" style="margin-right:6px;">${esc(a.severity)}</span>
          <strong>${esc(a.title)}</strong>
          <div class="muted" style="margin-top:4px;">${esc(a.details)}</div>
        </div>
        <span class="mono muted">${esc(a.created_at.slice(0, 16).replace("T", " "))}</span>
      </div>`,
      )
      .join("");
  }

  document
    .getElementById("btn-run-monitor")
    .addEventListener("click", async () => {
      if (!activeSiteId) return alert("Сначала добавьте сайт.");
      const btn = document.getElementById("btn-run-monitor");
      btn.disabled = true;
      btn.textContent = "Проверка...";
      try {
        await authFetch(`/api/v1/sites/${activeSiteId}/check`, {
          method: "POST",
        });
        await loadSites();
        await loadAlerts();
      } finally {
        btn.disabled = false;
        btn.textContent = "Запустить проверку сейчас";
      }
    });

  document
    .getElementById("notify-settings-form")
    .addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!activeSiteId) return alert("Сначала добавьте сайт.");
      const btn = document.getElementById("btn-save-notify");
      const res = await authFetch(`/api/v1/sites/${activeSiteId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          notifyTelegramChatId: document
            .getElementById("notify-tg-chat")
            .value.trim(),
          notifyWebhookUrl: document
            .getElementById("notify-webhook")
            .value.trim(),
        }),
      });
      if (res.ok) {
        flashBtn(btn, "Сохранено ✓");
        await loadSites();
      } else {
        const d = await res.json();
        alert(d.message || "Ошибка сохранения каналов");
      }
    });

  document
    .getElementById("btn-test-notify")
    .addEventListener("click", async () => {
      if (!activeSiteId) return alert("Сначала добавьте сайт.");
      const st = document.getElementById("notify-status");
      st.textContent = "Отправка теста...";
      const res = await authFetch(
        `/api/v1/sites/${activeSiteId}/alerts/test-notify`,
        { method: "POST" },
      );
      const data = await res.json();
      const o = data.outcome || {};
      st.textContent = `Telegram: ${o.telegramSent ? "отправлено" : "не настроен/ошибка"} · Webhook: ${o.webhookSent ? "отправлено" : "не настроен/ошибка"}${o.errors?.length ? ` (${o.errors.join("; ")})` : ""}`;
    });

  document
    .getElementById("btn-open-wl-report")
    .addEventListener("click", async () => {
      const site = sitesCache.find((s) => s.id === activeSiteId);
      if (!site || !site.last_scan_id)
        return alert(
          "Сначала выполните проверку сайта во вкладке «Мониторинг 24/7».",
        );
      const q = new URLSearchParams({
        agencyName: document.getElementById("wl-agency-name").value.trim(),
        agencyContacts: document
          .getElementById("wl-agency-contacts")
          .value.trim(),
        clientCompany: site.company_name || site.domain,
        hideBrand: "1",
      });
      window.open(
        `/api/v1/scans/${encodeURIComponent(site.last_scan_id)}/report?${q.toString()}`,
        "_blank",
      );
    });

  loadSites();
})();
