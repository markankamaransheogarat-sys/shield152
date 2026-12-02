import type { SiteRecord } from "../db/repositories.js";
import type { ComplianceReport } from "../scanner/scorer.js";
import { escapeHtml, sha256 } from "../security/crypto.js";

export type DocumentKind =
  "consent" | "marketing" | "privacy" | "cookies" | "rkn_draft";

export interface GeneratedDocument {
  kind: DocumentKind;
  title: string;
  versionHash: string;
  updatedAt: string;
  html: string;
  markdown: string;
}

export interface SiteDocInput {
  site: SiteRecord;
  latestReport?: ComplianceReport | null;
}

function resolveOperatorFields(site: SiteRecord) {
  const company = site.company_name.trim() || `Владелец сайта ${site.domain}`;
  const inn = site.inn.trim() || "не указан (заполните ИНН в настройках)";
  const ogrn = site.ogrn.trim() || "не указан";
  const email = site.contact_email.trim() || `privacy@${site.domain}`;
  const address =
    site.legal_address.trim() || "Российская Федерация (укажите юр. адрес)";
  const rkn = site.rkn_reg_number.trim() || "подаётся через pd.rkn.gov.ru";
  const today = new Date().toISOString().slice(0, 10);
  return {
    company,
    inn,
    ogrn,
    email,
    address,
    rkn,
    today,
    domain: site.domain,
    url: site.url,
  };
}

/**
 * Generates legally structured 152-FZ documents tailored to the site's requisites and scan telemetry.
 */
export function generateSiteDocuments(
  input: SiteDocInput,
): Record<DocumentKind, GeneratedDocument> {
  const { site, latestReport } = input;
  const op = resolveOperatorFields(site);
  const collectedFields = Array.from(
    new Set(
      (latestReport?.summary.piiForms ?? 0) > 0
        ? [
            "Фамилия, имя, отчество",
            "Контактный телефон",
            "Адрес электронной почты (email)",
            "Технические данные (IP, cookie)",
          ]
        : [
            "Имя",
            "Контактный телефон",
            "Адрес электронной почты (email)",
            "Технические данные (IP, cookie)",
          ],
    ),
  );

  // 1. Standalone Personal Data Consent (Required as a separate document since 01.09.2025)
  const consentMd = [
    `# Согласие на обработку персональных данных`,
    ``,
    `*(Оформляется в качестве самостоятельного документа в соответствии со ст. 9 Федерального закона от 27.07.2006 № 152-ФЗ в редакции, действующей с 01.09.2025)*`,
    ``,
    `**Оператор персональных данных:** ${op.company}`,
    `**ИНН:** ${op.inn} | **ОГРН:** ${op.ogrn}`,
    `**Адрес:** ${op.address}`,
    `**Email для обращений и отзыва согласия:** ${op.email}`,
    `**Ресурс (сайт):** ${op.url}`,
    ``,
    `Пользователь сайта **${op.domain}**, проставляя отметку (чекбокс) напротив ссылки на настоящее Согласие и нажимая кнопку отправки формы, свободно, своей волей и в своём интересе даёт конкретное, предметное, информированное, сознательное и однозначное согласие Оператору на обработку следующих персональных данных:`,
    ...collectedFields.map((f) => `- ${f};`),
    ``,
    `### Цели обработки персональных данных:`,
    `1. Обработка входящей заявки, обратная связь и консультирование Пользователя по услугам/товарам Оператора.`,
    `2. Подготовка, заключение и исполнение договоров (при наличии соответствующего запроса Пользователя).`,
    `3. Исполнение обязанностей, предусмотренных законодательством Российской Федерации.`,
    ``,
    `### Перечень действий с персональными данными:`,
    `Сбор, запись, систематизация, накопление, хранение (исключительно в базах данных на территории Российской Федерации в соответствии с ч. 5 ст. 18 152-ФЗ), уточнение (обновление, изменение), извлечение, использование, передача (предоставление, доступ) в рамках исполнения заявки, обезличивание, блокирование, удаление, уничтожение с использованием средств автоматизации и без таковых.`,
    ``,
    `### Срок действия и порядок отзыва:`,
    `Настоящее согласие действует до достижения целей обработки либо до момента его отзыва Пользователем. Отзыв осуществляется путём направления письменного заявления на электронный адрес **${op.email}** с темой «Отзыв согласия на обработку ПДн».`,
    ``,
    `*Настоящее согласие не является частью публичной оферты или пользовательского соглашения и предоставляется отдельно от согласия на получение рекламных рассылок.*`,
  ].join("\n");

  // 2. Standalone Marketing Consent
  const marketingMd = [
    `# Согласие на получение рекламных и информационных рассылок`,
    ``,
    `*(Оформляется отдельно от согласия на обработку персональных данных — ст. 18 Федерального закона № 38-ФЗ «О рекламе» и ст. 9 № 152-ФЗ)*`,
    ``,
    `**Рекламораспространитель / Оператор:** ${op.company} (ИНН: ${op.inn})`,
    `**Сайт:** ${op.url}`,
    ``,
    `Проставляя отдельную отметку в чекбоксе «Согласен на получение рекламных и информационных рассылок», Пользователь даёт согласие на получение информационных, сервисных и рекламных сообщений (акции, спецпредложения, новости) по следующим каналам связи:`,
    `- электронная почта (email);`,
    `- телефонная связь и SMS-уведомления;`,
    `- разрешённые в РФ корпоративные каналы коммуникации.`,
    ``,
    `Пользователь вправе в любой момент отказаться от рассылки, перейдя по ссылке «Отписаться» в письме либо направив запрос на **${op.email}**.`,
  ].join("\n");

  // 3. Privacy Policy (Art. 18.1 152-FZ)
  const privacyMd = [
    `# Политика в отношении обработки персональных данных`,
    ``,
    `**Оператор:** ${op.company} (ИНН: ${op.inn}, ОГРН: ${op.ogrn})`,
    `**Адрес:** ${op.address}`,
    `**Регистрационный номер в реестре РКН:** ${op.rkn}`,
    `**Контакты ответственного за организацию обработки ПДн:** ${op.email}`,
    `**Дата актуализации:** ${op.today}`,
    ``,
    `## 1. Общие положения`,
    `Настоящая Политика разработана во исполнение требований п. 2 ч. 1 ст. 18.1 Федерального закона от 27.07.2006 № 152-ФЗ «О персональных данных» и действует в отношении всех персональных данных, обрабатываемых Оператором на сайте **${op.url}**.`,
    ``,
    `## 2. Локализация и хранение данных`,
    `Первичный сбор, запись, систематизация, накопление, хранение, уточнение и извлечение персональных данных граждан Российской Федерации осуществляются с использованием баз данных, физически расположенных на территории Российской Федерации (ч. 5 ст. 18 152-ФЗ).`,
    ``,
    `## 3. Категории субъектов и обрабатываемых данных`,
    `Оператор обрабатывает данные посетителей сайта и контрагентов: ${collectedFields.join(", ")}. Биометрические и специальные категории ПДн через формы сайта не собираются.`,
    ``,
    `## 4. Фиксация согласий и защита данных`,
    `Факт предоставления согласия Пользователя фиксируется техническим журналом согласий с сохранением отметки времени, URL страницы, хэш-версии текста согласия и идентификатора сессии. Передача конфиденциальных клиентских документов осуществляется через защищённые российские каналы связи (в соответствии с требованиями 41-ФЗ).`,
    ``,
    `## 5. Права субъекта ПДн`,
    `Субъект ПДн вправе запросить сведения об обработке своих данных, потребовать их уточнения, блокирования или уничтожения, направив обращение на **${op.email}**. Срок ответа — до 10 рабочих дней.`,
  ].join("\n");

  // 4. Cookie Policy
  const cookiesMd = [
    `# Политика использования файлов Cookie`,
    ``,
    `**Сайт:** ${op.url} | **Оператор:** ${op.company} (ИНН: ${op.inn})`,
    ``,
    `Файлы cookie и технические идентификаторы (IP-адрес, сведения о браузере и устройстве) могут относиться к персональным данным. Сайт **${op.domain}** разделяет cookie на:`,
    `1. **Технические (необходимые):** обеспечивают работу форм, безопасности и сохранение вашего выбора в баннере согласий.`,
    `2. **Аналитические:** загружаются **только после активного согласия** Пользователя в cookie-баннере.`,
    ``,
    `Пользователь может изменить или отозвать согласие на использование аналитических cookie в любое время через виджет настроек cookie или настройки браузера.`,
  ].join("\n");

  // 5. RKN Notification Draft (pd.rkn.gov.ru)
  const foreignCount = latestReport?.summary.foreignDependencies ?? 0;
  const rknDraftMd = [
    `# Черновик уведомления в Роскомнадзор (pd.rkn.gov.ru)`,
    ``,
    `Используйте эти предзаполненные блоки при подаче или корректировке уведомления об обработке ПДн:`,
    ``,
    `- **Наименование оператора:** ${op.company}`,
    `- **ИНН / ОГРН:** ${op.inn} / ${op.ogrn}`,
    `- **Адрес местонахождения:** ${op.address}`,
    `- **Регионы обработки:** Российская Федерация`,
    `- **Цель обработки (основная):** Подготовка, заключение и исполнение гражданско-правового договора; продвижение товаров, работ, услуг на рынке`,
    `- **Категории ПДн:** Фамилия, имя, отчество; номер телефона; адрес электронной почты`,
    `- **Категории субъектов:** Контрагенты; клиенты; посетители сайта`,
    `- **Правовое основание:** Согласие субъекта ПДн (ст. 6 ч. 1 п. 1 152-ФЗ); исполнение договора (ст. 6 ч. 1 п. 5 152-ФЗ)`,
    `- **Сведения о местонахождении БД:** Российская Федерация (ЦОД в РФ, указать адрес облачного провайдера: Selectel / Yandex Cloud / Timeweb Cloud)`,
    `- **Наличие трансграничной передачи ПДн:** ${foreignCount > 0 ? `ВНИМАНИЕ: сканер обнаружил ${foreignCount} зарубежных скриптов/зависимостей на сайте. Рекомендуется отключить их до подачи уведомления, иначе требуется отдельное уведомление о трансграничной передаче (ст. 12 152-ФЗ).` : "Не осуществляется (при условии отсутствия зарубежных трекеров)."}`,
    `- **Ответственный за обработку ПДн:** указать ФИО руководителя или назначенного сотрудника, email: ${op.email}`,
  ].join("\n");

  const wrap = (
    kind: DocumentKind,
    title: string,
    markdown: string,
  ): GeneratedDocument => {
    const versionHash = sha256(markdown).slice(0, 16);
    const htmlBody = markdownToSafeHtml(markdown);
    return {
      kind,
      title,
      versionHash,
      updatedAt: op.today,
      markdown,
      html: `<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(title)} — ${escapeHtml(op.domain)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; max-width: 820px; margin: 40px auto; padding: 0 20px; color: #0f172a; line-height: 1.65; background: #f8fafc; }
    .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 32px; box-shadow: 0 4px 24px rgba(15,23,42,.05); }
    h1 { font-size: 1.6rem; margin-top: 0; color: #064e3b; }
    h2, h3 { margin-top: 1.5rem; color: #0f172a; }
    .meta { font-size: 12px; color: #64748b; border-top: 1px solid #e2e8f0; margin-top: 24px; padding-top: 12px; }
    ul, ol { padding-left: 20px; }
  </style>
</head>
<body>
  <div class="card">
    ${htmlBody}
    <div class="meta">Сформировано платформой Щит-152 • Версия документа: <code>${versionHash}</code> • Дата: ${op.today}</div>
  </div>
</body>
</html>`,
    };
  };

  return {
    consent: wrap(
      "consent",
      "Согласие на обработку персональных данных",
      consentMd,
    ),
    marketing: wrap(
      "marketing",
      "Согласие на получение рекламных рассылок",
      marketingMd,
    ),
    privacy: wrap(
      "privacy",
      "Политика обработки персональных данных",
      privacyMd,
    ),
    cookies: wrap("cookies", "Политика использования файлов Cookie", cookiesMd),
    rkn_draft: wrap(
      "rkn_draft",
      "Черновик уведомления в Роскомнадзор",
      rknDraftMd,
    ),
  };
}

/**
 * Converts controlled internal markdown templates into XSS-safe HTML.
 */
function markdownToSafeHtml(md: string): string {
  const lines = md.split("\n");
  const out: string[] = [];
  let inUl = false;
  let inOl = false;

  const closeLists = () => {
    if (inUl) {
      out.push("</ul>");
      inUl = false;
    }
    if (inOl) {
      out.push("</ol>");
      inOl = false;
    }
  };

  const inline = (text: string) =>
    escapeHtml(text)
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(/\*(.+?)\*/g, "<em>$1</em>");

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      closeLists();
      continue;
    }
    if (line.startsWith("# ")) {
      closeLists();
      out.push(`<h1>${inline(line.slice(2))}</h1>`);
    } else if (line.startsWith("## ")) {
      closeLists();
      out.push(`<h2>${inline(line.slice(3))}</h2>`);
    } else if (line.startsWith("### ")) {
      closeLists();
      out.push(`<h3>${inline(line.slice(4))}</h3>`);
    } else if (line.startsWith("- ")) {
      if (inOl) {
        out.push("</ol>");
        inOl = false;
      }
      if (!inUl) {
        out.push("<ul>");
        inUl = true;
      }
      out.push(`<li>${inline(line.slice(2))}</li>`);
    } else if (/^\d+\.\s+/.test(line)) {
      if (inUl) {
        out.push("</ul>");
        inUl = false;
      }
      if (!inOl) {
        out.push("<ol>");
        inOl = true;
      }
      out.push(`<li>${inline(line.replace(/^\d+\.\s+/, ""))}</li>`);
    } else {
      closeLists();
      out.push(`<p>${inline(line)}</p>`);
    }
  }
  closeLists();
  return out.join("\n");
}
