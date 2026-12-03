import { sha256 } from "../security/crypto.js";
import type { DomAnalysisResult } from "./dom-analyzer.js";
import type { ForeignSignature } from "./foreign-signatures.js";
import type { PolicyAuditResult } from "./policy-auditor.js";

export type FindingSeverity = "critical" | "high" | "medium" | "info";

export interface ComplianceFinding {
  code: string;
  severity: FindingSeverity;
  lawRef: string;
  title: string;
  description: string;
  evidence: string;
  fineMinRub: number;
  fineMaxRub: number;
  fixHint: string;
  autoFixableByShield: boolean;
}

export interface ScanTelemetry {
  url: string;
  hostname: string;
  resolvedIps: string[];
  mxHosts: string[];
  serverHeader: string;
  foreignHostHint: string | null;
  engine: "playwright" | "http-fallback";
  pagesScanned: string[];
  cookiesBeforeConsent: Array<{ name: string; domain: string }>;
  foreignRequests: Array<{ hostname: string; signature: ForeignSignature }>;
  dom: DomAnalysisResult;
  policyAudit: PolicyAuditResult | null;
  hasEsiaDomainReminder: boolean;
}

export interface PassedCheck {
  code: string;
  lawRef: string;
  title: string;
  detail: string;
}

export interface ComplianceReport {
  url: string;
  hostname: string;
  scannedAt: string;
  engine: "playwright" | "http-fallback";
  score: number;
  riskLevel: "low" | "medium" | "high" | "critical";
  fineMinRub: number;
  fineMaxRub: number;
  fingerprintHash: string;
  summary: {
    pagesScanned: string[];
    totalForms: number;
    piiForms: number;
    unprotectedForms: number;
    foreignDependencies: number;
    foreignMessengers: number;
    foreignOauthCount: number;
    cookiesBeforeConsent: number;
    hasShieldWidget: boolean;
    detectedInns: string[];
    detectedOgrns: string[];
    mxHosts: string[];
    policyWordCount: number | null;
  };
  findings: ComplianceFinding[];
  passedChecks: PassedCheck[];
}

/**
 * Evaluates collected multi-page telemetry & policy text audit against
 * 152-FZ, 41-FZ, and 149-FZ rules and computes risk score + КоАП РФ fine exposure.
 */
export function buildComplianceReport(
  telemetry: ScanTelemetry,
): ComplianceReport {
  const findings: ComplianceFinding[] = [];
  const { dom, policyAudit } = telemetry;

  // 1. Forms without consent checkboxes or with prechecked / bundled consent (152-FZ Art. 9 from 01.09.2025)
  const piiForms = dom.forms.filter((f) => f.collectsPii);
  const noCheckboxForms = piiForms.filter((f) => !f.hasCheckbox);
  const precheckedForms = piiForms.filter((f) => f.hasPrecheckedCheckbox);
  const bundledForms = piiForms.filter((f) => f.hasBundledConsent);
  const missingSeparateDocForms = piiForms.filter(
    (f) =>
      f.hasCheckbox &&
      !f.hasSeparateConsentDocLink &&
      !dom.hasSeparateConsentPageLink,
  );

  if (noCheckboxForms.length > 0 && !dom.hasShieldWidget) {
    findings.push({
      code: "FORM_NO_CONSENT",
      severity: "critical",
      lawRef: "ст. 9 152-ФЗ, ч. 2 ст. 13.11 КоАП РФ",
      title: `Формы сбора данных без согласия (${noCheckboxForms.length} шт.)`,
      description:
        "На страницах обнаружены формы сбора ПДн (телефон, email, имя) без обязательного чекбокса согласия на обработку персональных данных.",
      evidence: noCheckboxForms
        .slice(0, 5)
        .map(
          (f) =>
            `Форма #${f.index + 1}: поля [${f.piiFields.slice(0, 4).join(", ")}]`,
        )
        .join("; "),
      fineMinRub: 300_000,
      fineMaxRub: 700_000,
      fixHint:
        "Установите скрипт Shield152 — он автоматически добавит раздельные чекбоксы и запишет лог в РФ.",
      autoFixableByShield: true,
    });
  }

  if (precheckedForms.length > 0 && !dom.hasShieldWidget) {
    findings.push({
      code: "FORM_PRECHECKED_BOX",
      severity: "critical",
      lawRef: "ст. 9 152-ФЗ, ч. 2 ст. 13.11 КоАП РФ",
      title: "Предустановленная галочка согласия (checked)",
      description:
        "Галочка согласия уже проставлена по умолчанию. РКН трактует это как отсутствие осознанного волеизъявления субъекта ПДн.",
      evidence: precheckedForms.map((f) => `Форма #${f.index + 1}`).join(", "),
      fineMinRub: 300_000,
      fineMaxRub: 700_000,
      fixHint:
        "Снимите атрибут checked по умолчанию или включите Form Guard в Shield152.",
      autoFixableByShield: true,
    });
  }

  if (bundledForms.length > 0 && !dom.hasShieldWidget) {
    findings.push({
      code: "FORM_BUNDLED_CONSENT_2025",
      severity: "critical",
      lawRef: "ч. 1 ст. 9 152-ФЗ (ред. 233-ФЗ / 156-ФЗ с 01.09.2025)",
      title: "Смешанное согласие в одном чекбоксе (запрещено с 01.09.2025)",
      description:
        "Согласие на обработку ПДн объединено в один чекбокс с публичной офертой/договором или рекламной рассылкой. По правилам с 01.09.2025 согласие должно быть отдельным документом и отдельным действием.",
      evidence: bundledForms.map((f) => `Форма #${f.index + 1}`).join(", "),
      fineMinRub: 300_000,
      fineMaxRub: 700_000,
      fixHint:
        "Разделите чекбоксы: 1) Оферта, 2) Отдельное согласие ПДн, 3) Отдельное согласие на рекламу.",
      autoFixableByShield: true,
    });
  }

  if (missingSeparateDocForms.length > 0 && !dom.hasShieldWidget) {
    findings.push({
      code: "MISSING_SEPARATE_CONSENT_DOC",
      severity: "high",
      lawRef: "ст. 9 152-ФЗ (с 01.09.2025)",
      title: "Нет ссылки на отдельный документ «Согласие на обработку ПДн»",
      description:
        "В формах есть ссылка только на общую Политику конфиденциальности, но отсутствует ссылка на самостоятельный текст Согласия на обработку ПДн.",
      evidence: `Форм без ссылки на отдельный документ: ${missingSeparateDocForms.length}`,
      fineMinRub: 150_000,
      fineMaxRub: 300_000,
      fixHint:
        "Сгенерируйте отдельный документ Согласия в модуле документов Shield152.",
      autoFixableByShield: true,
    });
  }

  // 2. Privacy policy presence & content audit (Art. 18.1 152-FZ)
  if (!dom.hasPrivacyPolicyLink) {
    findings.push({
      code: "MISSING_PRIVACY_POLICY",
      severity: "high",
      lawRef: "ч. 2 ст. 18.1 152-ФЗ, ч. 3 ст. 13.11 КоАП РФ",
      title: "Отсутствует ссылка на Политику обработки ПДн",
      description:
        "Оператор обязан обеспечить неограниченный доступ к политике обработки персональных данных на страницах сбора данных.",
      evidence: "Ссылка на политику конфиденциальности в DOM не обнаружена",
      fineMinRub: 30_000,
      fineMaxRub: 60_000,
      fixHint:
        "Опубликуйте Политику через мастер документов Shield152 и добавьте ссылку в футер.",
      autoFixableByShield: true,
    });
  } else if (policyAudit?.isBinaryPdf) {
    findings.push({
      code: "POLICY_PDF_DOCUMENT",
      severity: "info",
      lawRef: "ст. 18.1 152-ФЗ",
      title: "Политика ПДн размещена в формате PDF",
      description:
        "Документ опубликован как PDF-файл: для мгновенной индексации и удобного просмотра на смартфонах рекомендуется дублировать текст HTML-страницей.",
      evidence: policyAudit.policyUrl,
      fineMinRub: 0,
      fineMaxRub: 0,
      fixHint:
        "Убедитесь, что внутри PDF указаны ИНН, email отзыва согласия и пункт о локализации баз данных в РФ.",
      autoFixableByShield: false,
    });
  } else if (policyAudit) {
    if (policyAudit.hasTemplatePlaceholders) {
      findings.push({
        code: "POLICY_TEMPLATE_PLACEHOLDER",
        severity: "high",
        lawRef: "ст. 18.1 152-ФЗ",
        title: "В тексте Политики ПДн остались шаблонные заглушки",
        description:
          "Страница Политики содержит незаполненные фрагменты из чужого шаблона («Ромашка», example.com, [укажите...]).",
        evidence: `Найдено: ${policyAudit.placeholderMatches.join(", ")} (${policyAudit.policyUrl})`,
        fineMinRub: 30_000,
        fineMaxRub: 60_000,
        fixHint:
          "Перегенерируйте Политику в кабинете Щит-152 с реальными реквизитами.",
        autoFixableByShield: false,
      });
    }
    if (!policyAudit.hasOperatorInn) {
      findings.push({
        code: "POLICY_MISSING_REQUISITES",
        severity: "medium",
        lawRef: "ст. 18.1 152-ФЗ",
        title: "В тексте Политики ПДн не указан ИНН оператора",
        description:
          "На странице Политики отсутствуют ИНН/реквизиты организации, идентифицирующие оператора персональных данных.",
        evidence: `Проверена страница: ${policyAudit.policyUrl} (${policyAudit.wordCount} слов)`,
        fineMinRub: 15_000,
        fineMaxRub: 30_000,
        fixHint:
          "Добавьте наименование ООО/ИП, ИНН и ОГРН в преамбулу Политики ПДн.",
        autoFixableByShield: false,
      });
    } else if (!policyAudit.innMatchesSite) {
      findings.push({
        code: "POLICY_INN_MISMATCH",
        severity: "high",
        lawRef: "ст. 18.1 152-ФЗ",
        title: "ИНН в Политике ПДн не совпадает с ИНН в футере сайта",
        description:
          "На сайте и на странице Политики указаны разные ИНН (частая ошибка при копировании чужого шаблона).",
        evidence: `Сайт: ${dom.detectedInns.join(", ")} | Политика: ${policyAudit.policyInns.join(", ")}`,
        fineMinRub: 30_000,
        fineMaxRub: 60_000,
        fixHint: "Сверьте реквизиты оператора на сайте и в Политике ПДн.",
        autoFixableByShield: false,
      });
    }
    if (!policyAudit.hasWithdrawalEmailOrProcedure) {
      findings.push({
        code: "POLICY_NO_WITHDRAWAL_CHANNEL",
        severity: "medium",
        lawRef: "ст. 18.1, ст. 21 152-ФЗ",
        title: "В Политике ПДн не описан порядок и email для отзыва согласия",
        description:
          "В тексте Политики не обнаружен явный порядок отзыва согласия с контактным email оператора.",
        evidence: policyAudit.policyUrl,
        fineMinRub: 15_000,
        fineMaxRub: 30_000,
        fixHint:
          "Добавьте раздел «Порядок отзыва согласия» и актуальный email для обращений.",
        autoFixableByShield: false,
      });
    }
    if (!policyAudit.hasLocalizationClause) {
      findings.push({
        code: "POLICY_MISSING_LOCALIZATION_CLAUSE",
        severity: "medium",
        lawRef: "ч. 5 ст. 18, ст. 18.1 152-ФЗ",
        title: "В Политике ПДн нет пункта о локализации баз данных в РФ",
        description:
          "Рекомендуется явно зафиксировать, что сбор и хранение ПДн граждан РФ осуществляются с использованием баз данных на территории Российской Федерации.",
        evidence: policyAudit.policyUrl,
        fineMinRub: 0,
        fineMaxRub: 30_000,
        fixHint:
          "Включите формулировку о базах данных на территории РФ (имеется в шаблоне Щит-152).",
        autoFixableByShield: false,
      });
    }
    if (
      (telemetry.foreignRequests.length > 0 || telemetry.foreignHostHint) &&
      policyAudit.claimsNoCrossBorder
    ) {
      findings.push({
        code: "POLICY_CROSSBORDER_INCONSISTENCY",
        severity: "high",
        lawRef: "ст. 12, ст. 18.1 152-ФЗ",
        title:
          "Противоречие в Политике: заявлено «без трансграничной передачи», но сайт шлёт запросы за рубеж",
        description:
          "В Политике указано, что трансграничная передача не ведётся, однако техническая проверка выявила зарубежные сервисы.",
        evidence: `Зарубежные домены: ${
          telemetry.foreignRequests
            .map((r) => r.hostname)
            .slice(0, 4)
            .join(", ") || telemetry.foreignHostHint
        }`,
        fineMinRub: 50_000,
        fineMaxRub: 150_000,
        fixHint:
          "Отключите зарубежные скрипты/шрифты либо подайте уведомление о трансграничной передаче в РКН.",
        autoFixableByShield: false,
      });
    }
  }

  const allInns = Array.from(
    new Set([...dom.detectedInns, ...(policyAudit?.policyInns ?? [])]),
  );
  if (allInns.length === 0) {
    findings.push({
      code: "MISSING_OPERATOR_REQUISITES",
      severity: "medium",
      lawRef: "ст. 18.1 152-ФЗ, Закон о защите прав потребителей",
      title: "На страницах сайта не найдены реквизиты оператора (ИНН / ОГРН)",
      description:
        "Не указан ИНН/ОГРН юридического лица или ИП — это усложняет идентификацию оператора ПДн при проверке и в реестре РКН.",
      evidence: `Проверено страниц: ${telemetry.pagesScanned.length}`,
      fineMinRub: 10_000,
      fineMaxRub: 30_000,
      fixHint:
        "Укажите полное наименование, ИНН, ОГРН и email для обращений по ПДн в подвале и Политике.",
      autoFixableByShield: false,
    });
  }

  // 3. Foreign scripts / trackers / hosting (152-FZ localization & cross-border)
  if (telemetry.foreignRequests.length > 0) {
    const grouped = new Map<
      string,
      { sig: ForeignSignature; hosts: Set<string> }
    >();
    for (const req of telemetry.foreignRequests) {
      const entry = grouped.get(req.signature.id) ?? {
        sig: req.signature,
        hosts: new Set<string>(),
      };
      entry.hosts.add(req.hostname);
      grouped.set(req.signature.id, entry);
    }

    for (const { sig, hosts } of grouped.values()) {
      if (sig.category === "oauth") continue;
      const isCritical = sig.severity === "critical";
      findings.push({
        code: `FOREIGN_${sig.id.toUpperCase()}`,
        severity: sig.severity,
        lawRef: sig.lawRef,
        title: `Зарубежный сервис: ${sig.vendor} (${sig.country})`,
        description:
          "Сайт автоматически инициирует сетевые запросы на иностранные серверы, передавая IP-адреса, User-Agent, cookie или данные форм без предварительного согласия/локализации.",
        evidence: `Домены: ${Array.from(hosts).join(", ")}`,
        fineMinRub: isCritical ? 150_000 : 50_000,
        fineMaxRub: isCritical ? 500_000 : 150_000,
        fixHint: `Замените или блокируйте до согласия: ${sig.ruAlternative}`,
        autoFixableByShield:
          sig.category === "analytics" || sig.category === "video",
      });
    }
  }

  if (telemetry.foreignHostHint) {
    findings.push({
      code: "FOREIGN_CDN_OR_HOSTING_HEADER",
      severity: "high",
      lawRef: "ч. 5 ст. 18 152-ФЗ",
      title: `Признаки зарубежного хостинга или CDN: ${telemetry.foreignHostHint}`,
      description:
        "HTTP-заголовки указывают на проксирование/размещение через зарубежную инфраструктуру. Первичный сбор ПДн граждан РФ должен происходить на серверах в РФ.",
      evidence: `Server/CDN header: ${telemetry.serverHeader}`,
      fineMinRub: 150_000,
      fineMaxRub: 1_000_000,
      fixHint:
        "Перенесите сайт и БД в российский ЦОД (Yandex Cloud, Selectel, Timeweb Cloud) и используйте российский CDN.",
      autoFixableByShield: false,
    });
  }

  const foreignMx = telemetry.mxHosts.filter((mx) =>
    /(google\.com|googlemail\.com|outlook\.com|protection\.outlook|zoho|proton)/i.test(
      mx,
    ),
  );
  if (foreignMx.length > 0) {
    findings.push({
      code: "FOREIGN_CORPORATE_EMAIL_MX",
      severity: "medium",
      lawRef: "ч. 5 ст. 18, ст. 12 152-ФЗ",
      title: "Корпоративная почта домена на зарубежных серверах (MX)",
      description:
        "Если заявки с сайта с ПДн клиентов пересылаются на корпоративную почту на зарубежном сервере, это может трактоваться как трансграничная передача.",
      evidence: `MX: ${foreignMx.join(", ")}`,
      fineMinRub: 50_000,
      fineMaxRub: 150_000,
      fixHint:
        "Переведите почту для заявок и ПДн на Яндекс 360, VK WorkSpace или российский почтовый сервер.",
      autoFixableByShield: false,
    });
  }

  // 4. Cookies before consent / passive banner without opt-out
  const analyticsOrNonEssentialCookies = telemetry.cookiesBeforeConsent.filter(
    (c) =>
      !/^(PHPSESSID|JSESSIONID|csrftoken|XSRF-TOKEN|laravel_session|__ddg\d+_|__cf_bm|cf_clearance|__Host-|shield152_)/i.test(
        c.name,
      ),
  );
  if (
    !dom.hasShieldWidget &&
    (analyticsOrNonEssentialCookies.length > 0 ||
      telemetry.foreignRequests.length > 0)
  ) {
    if (!dom.hasCookieBannerMarkup) {
      findings.push({
        code: "MISSING_COOKIE_BANNER",
        severity: "high",
        lawRef: "ст. 9, ст. 18.1 152-ФЗ, ч. 1 ст. 13.11 КоАП РФ",
        title: "Отсутствует Cookie-баннер и блокировка трекеров до согласия",
        description:
          "РКН относит cookie и идентификаторы пользователей к ПДн. Отсутствует уведомление и механизм отказа от аналитических cookie до их установки.",
        evidence:
          analyticsOrNonEssentialCookies.length > 0
            ? `Установлены cookie до согласия: ${analyticsOrNonEssentialCookies
                .map((c) => c.name)
                .slice(0, 5)
                .join(", ")}`
            : "Обнаружены трекеры при отсутствии cookie-баннера",
        fineMinRub: 100_000,
        fineMaxRub: 300_000,
        fixHint:
          "Включите Smart Cookie Banner в Shield152 — скрипты аналитики будут блокироваться до клика «Принять».",
        autoFixableByShield: true,
      });
    } else if (
      !dom.hasCookieRejectOption ||
      analyticsOrNonEssentialCookies.length > 0
    ) {
      findings.push({
        code: "FORMAL_COOKIE_BANNER",
        severity: "medium",
        lawRef: "ст. 9, ст. 18.1 152-ФЗ",
        title:
          "Cookie-баннер носит формальный характер (нет отказа / блокировки)",
        description:
          "Баннер присутствует, но не даёт кнопки отказа («Только необходимые») и/или трекеры и cookie загружаются сразу до выбора пользователя.",
        evidence:
          analyticsOrNonEssentialCookies.length > 0
            ? `Cookie до согласия: ${analyticsOrNonEssentialCookies
                .map((c) => c.name)
                .slice(0, 5)
                .join(", ")}`
            : "В баннере не обнаружена кнопка отказа / настройки cookie",
        fineMinRub: 30_000,
        fineMaxRub: 150_000,
        fixHint:
          "Замените пассивную плашку на Smart Cookie Banner Shield152 с кнопкой «Только необходимые» и блокировкой скриптов.",
        autoFixableByShield: true,
      });
    }
  }

  // 5. Foreign OAuth logins (149-FZ / KoAP 13.55)
  const oauthRequests = telemetry.foreignRequests.filter(
    (r) => r.signature.category === "oauth",
  );
  if (dom.foreignOauthButtons.length > 0 || oauthRequests.length > 0) {
    findings.push({
      code: "FOREIGN_OAUTH_LOGIN",
      severity: "critical",
      lawRef: "149-ФЗ, ст. 13.55 КоАП РФ",
      title:
        "Обнаружена авторизация через иностранные сервисы (Google / Apple / Facebook)",
      description:
        "На российских сайтах запрещена сквозная авторизация новых пользователей через зарубежные OAuth-провайдеры. Разрешены: номер телефона РФ, ЕСИА (Госуслуги), VK ID, Яндекс ID или локальный логин/пароль.",
      evidence: [
        ...dom.foreignOauthButtons.map((b) => `${b.provider} (${b.evidence})`),
        ...oauthRequests.map((r) => r.hostname),
      ].join("; "),
      fineMinRub: 500_000,
      fineMaxRub: 700_000,
      fixHint:
        "Отключите кнопки входа Google/Apple и замените на Яндекс ID, VK ID, ЕСИА или вход по email/SMS.",
      autoFixableByShield: false,
    });
  }

  // 6. 41-FZ Foreign Messengers
  if (dom.foreignMessengerLinks.length > 0) {
    const directLinks = dom.foreignMessengerLinks.filter(
      (m) => m.isDirectSupportOrBot,
    );
    const channelLinks = dom.foreignMessengerLinks.filter(
      (m) => !m.isDirectSupportOrBot,
    );

    if (directLinks.length > 0) {
      const uniqueMessengers = Array.from(
        new Set(directLinks.map((m) => m.messenger)),
      );
      const uniqueLinks = Array.from(
        new Set(directLinks.map((m) => `${m.messenger}: ${m.href}`)),
      );
      findings.push({
        code: "FOREIGN_MESSENGERS_41FZ",
        severity: "high",
        lawRef: "41-ФЗ, ст. 13.11.2 КоАП РФ",
        title: `Каналы поддержки/приёма заявок через иностранные мессенджеры (${uniqueMessengers.join(", ")})`,
        description:
          "Передача клиентам платёжных документов, персональных данных и конфиденциальных консультаций через иностранные мессенджеры и боты ограничена/запрещена 41-ФЗ для ряда субъектов и несёт риск штрафов.",
        evidence: uniqueLinks.slice(0, 4).join("; "),
        fineMinRub: 100_000,
        fineMaxRub: 700_000,
        fixHint:
          "Переведите приём сканов, договоров и персональных консультаций в защищённый портал Shield152 (41-ФЗ).",
        autoFixableByShield: false,
      });
    } else if (channelLinks.length > 0) {
      const uniqueChannelLinks = Array.from(
        new Set(channelLinks.map((m) => `${m.messenger}: ${m.href}`)),
      );
      findings.push({
        code: "TELEGRAM_PUBLIC_CHANNEL_41FZ",
        severity: "info",
        lawRef: "41-ФЗ (публичные каналы не запрещены)",
        title: "Обнаружены ссылки на публичный Telegram-канал / профиль",
        description:
          "Публикация ссылок на новостные каналы и блоги в Telegram законом № 41-ФЗ не запрещена. Риск возникает только при использовании мессенджера для приёма ПДн, сканов документов, платёжных сведений и персональной поддержки.",
        evidence: uniqueChannelLinks.slice(0, 4).join("; "),
        fineMinRub: 0,
        fineMaxRub: 0,
        fixHint:
          "Если это информационный канал — правки не требуются. Для обмена документами с клиентами используйте портал 41-ФЗ.",
        autoFixableByShield: false,
      });
    }
  }

  // 7. Reminder for .ru/.rf/.su domain owners (569-FZ / ESIA identification) + RKN registry check
  if (telemetry.hasEsiaDomainReminder) {
    findings.push({
      code: "CHECK_RKN_AND_ESIA_DOMAIN",
      severity: "info",
      lawRef: "ч. 1 ст. 22 152-ФЗ + 569-ФЗ (ЕСИА для доменов .RU/.РФ)",
      title: "Проверьте регистрацию в реестре РКН и привязку домена к ЕСИА",
      description:
        "При сборе ПДн компания должна быть в реестре операторов ПДн (pd.rkn.gov.ru), а администратор домена .RU/.РФ/.SU обязан быть подтверждён через Госуслуги (ЕСИА) у регистратора.",
      evidence: `Домен ${telemetry.hostname}`,
      fineMinRub: 0,
      fineMaxRub: 0,
      fixHint:
        "Сформируйте черновик уведомления РКН в кабинете Shield152 и проверьте ЕСИА у регистратора домена.",
      autoFixableByShield: false,
    });
  }

  // Compute Score
  const penalties: Record<FindingSeverity, number> = {
    critical: 24,
    high: 14,
    medium: 7,
    info: 0,
  };
  let deduction = 0;
  for (const f of findings) {
    deduction += penalties[f.severity];
  }
  const score = Math.max(5, Math.min(100, 100 - deduction));
  const fineMinRub = findings.reduce((acc, f) => acc + f.fineMinRub, 0);
  const fineMaxRub = findings.reduce((acc, f) => acc + f.fineMaxRub, 0);

  const riskLevel: ComplianceReport["riskLevel"] =
    score >= 85
      ? "low"
      : score >= 60
        ? "medium"
        : score >= 35
          ? "high"
          : "critical";

  const unprotectedForms = piiForms.filter(
    (f) =>
      !dom.hasShieldWidget &&
      (!f.hasCheckbox || f.hasPrecheckedCheckbox || f.hasBundledConsent),
  ).length;

  const fingerprintHash = sha256(
    JSON.stringify({
      codes: findings.map((f) => f.code).sort(),
      formsCount: dom.forms.length,
      piiFormsCount: piiForms.length,
      foreignHosts: telemetry.foreignRequests.map((r) => r.hostname).sort(),
      messengers: dom.foreignMessengerLinks.map((m) => m.href).sort(),
    }),
  );

  // Build positive Passed Checks
  const passedChecks: PassedCheck[] = [];

  if (
    dom.hasShieldWidget ||
    (piiForms.length > 0 &&
      noCheckboxForms.length === 0 &&
      precheckedForms.length === 0 &&
      bundledForms.length === 0)
  ) {
    passedChecks.push({
      code: "FORMS_CONSENT_OK",
      lawRef: "ст. 9 152-ФЗ (ред. 01.09.2025)",
      title: "Формы сбора ПДн содержат корректные раздельные чекбоксы",
      detail: dom.hasShieldWidget
        ? "Активен модуль защиты форм Щит-152"
        : `Проверено форм сбора ПДн: ${piiForms.length} (на ${telemetry.pagesScanned.length} стр.)`,
    });
  } else if (piiForms.length === 0) {
    passedChecks.push({
      code: "NO_UNPROTECTED_FORMS",
      lawRef: "ст. 9 152-ФЗ",
      title:
        "Незащищённые формы ввода ПДн на проверенных страницах не обнаружены",
      detail: `Проверено страниц: ${telemetry.pagesScanned.length}, форм: ${dom.forms.length}`,
    });
  }

  if (dom.hasPrivacyPolicyLink) {
    passedChecks.push({
      code: "PRIVACY_POLICY_OK",
      lawRef: "ч. 2 ст. 18.1 152-ФЗ",
      title: "Ссылка на Политику обработки персональных данных присутствует",
      detail: dom.privacyPolicyUrl || "Обнаружена в структуре страницы",
    });
  }

  if (
    policyAudit &&
    !policyAudit.hasTemplatePlaceholders &&
    policyAudit.hasOperatorInn &&
    policyAudit.innMatchesSite &&
    policyAudit.hasWithdrawalEmailOrProcedure &&
    policyAudit.hasLocalizationClause
  ) {
    passedChecks.push({
      code: "POLICY_CONTENT_OK",
      lawRef: "ст. 18.1, ч. 5 ст. 18 152-ФЗ",
      title:
        "Текст Политики ПДн содержит ИНН, порядок отзыва и локализацию в РФ",
      detail: `Аудит ${policyAudit.policyUrl} (${policyAudit.wordCount} слов)`,
    });
  }

  if (allInns.length > 0) {
    passedChecks.push({
      code: "OPERATOR_REQUISITES_OK",
      lawRef: "ст. 18.1 152-ФЗ",
      title: "Реквизиты оператора ПДн обнаружены на сайте",
      detail: `ИНН: ${allInns.join(", ")}`,
    });
  }

  if (dom.foreignOauthButtons.length === 0 && oauthRequests.length === 0) {
    passedChecks.push({
      code: "OAUTH_149FZ_OK",
      lawRef: "149-ФЗ, ст. 13.55 КоАП РФ",
      title:
        "Запрещённая авторизация через Google / Apple / Facebook не выявлена",
      detail: "Иностранные OAuth-провайдеры отсутствуют",
    });
  }

  if (!dom.foreignMessengerLinks.some((m) => m.isDirectSupportOrBot)) {
    passedChecks.push({
      code: "MESSENGERS_41FZ_OK",
      lawRef: "41-ФЗ, ст. 13.11.2 КоАП РФ",
      title:
        "Каналы поддержки/приёма документов через запрещённые мессенджеры не найдены",
      detail: "Боты поддержки и ссылки WhatsApp/Viber отсутствуют",
    });
  }

  if (
    telemetry.foreignRequests.length === 0 &&
    !telemetry.foreignHostHint &&
    foreignMx.length === 0
  ) {
    passedChecks.push({
      code: "LOCALIZATION_OK",
      lawRef: "ч. 5 ст. 18 152-ФЗ",
      title: "Зарубежные трекеры, шрифты, CDN и MX-серверы не обнаружены",
      detail:
        telemetry.mxHosts.length > 0
          ? `MX: ${telemetry.mxHosts.join(", ")}`
          : "Сетевых утечек за пределы РФ не выявлено",
    });
  }

  if (
    dom.hasShieldWidget ||
    (dom.hasCookieBannerMarkup &&
      dom.hasCookieRejectOption &&
      analyticsOrNonEssentialCookies.length === 0)
  ) {
    passedChecks.push({
      code: "COOKIE_CONSENT_OK",
      lawRef: "ст. 9, ст. 18.1 152-ФЗ",
      title:
        "Уведомление о cookie и блокировка до согласия настроены корректно",
      detail: dom.hasShieldWidget
        ? "Управляется баннером Щит-152"
        : "Обнаружен баннер с отказом от необязательных cookie",
    });
  }

  return {
    url: telemetry.url,
    hostname: telemetry.hostname,
    scannedAt: new Date().toISOString(),
    engine: telemetry.engine,
    score,
    riskLevel,
    fineMinRub,
    fineMaxRub,
    fingerprintHash,
    summary: {
      pagesScanned: telemetry.pagesScanned,
      totalForms: dom.forms.length,
      piiForms: piiForms.length,
      unprotectedForms,
      foreignDependencies: telemetry.foreignRequests.length,
      foreignMessengers: dom.foreignMessengerLinks.length,
      foreignOauthCount: dom.foreignOauthButtons.length + oauthRequests.length,
      cookiesBeforeConsent: analyticsOrNonEssentialCookies.length,
      hasShieldWidget: dom.hasShieldWidget,
      detectedInns: allInns,
      detectedOgrns: Array.from(new Set(dom.detectedOgrns)),
      mxHosts: telemetry.mxHosts,
      policyWordCount: policyAudit ? policyAudit.wordCount : null,
    },
    findings,
    passedChecks,
  };
}
