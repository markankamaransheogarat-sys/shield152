import * as cheerio from "cheerio";

export interface FormCheckResult {
  index: number;
  action: string;
  collectsPii: boolean;
  piiFields: string[];
  hasCheckbox: boolean;
  hasPrecheckedCheckbox: boolean;
  hasBundledConsent: boolean;
  hasSeparateConsentDocLink: boolean;
  hasSeparateMarketingCheckbox: boolean;
}

export interface DomAnalysisResult {
  title: string;
  hasShieldWidget: boolean;
  forms: FormCheckResult[];
  hasPrivacyPolicyLink: boolean;
  privacyPolicyUrl: string | null;
  hasSeparateConsentPageLink: boolean;
  hasCookieBannerMarkup: boolean;
  hasCookieRejectOption: boolean;
  hasGoogleRecaptchaUrl: boolean;
  detectedInns: string[];
  detectedOgrns: string[];
  foreignMessengerLinks: Array<{
    messenger: string;
    href: string;
    isDirectSupportOrBot: boolean;
  }>;
  foreignOauthButtons: Array<{ provider: string; evidence: string }>;
  staticResourceHostnames: string[];
}

const PII_INPUT_HINTS =
  /(phone|tel|телефон|mail|email|почт|name|имя|фио|fam|passport|паспорт|inn|инн|snils|снилс|address|адрес|comment|komment|сообщ|zovut)/i;
const SEARCH_INPUT_HINTS =
  /(^|\b)(q|s|search|query|poisk|keys_search|keyword|searchword|найт|поиск|введите слово)(\b|$)/i;

const BUNDLED_OFFER_TERMS =
  /(оферт|договор|пользовательск|правил|условиями\s+сервиса)/i;
const PDN_TERMS = /(персональн|пдн|152-фз|обработк[аеиу]\s+данных)/i;
const MARKETING_TERMS = /(рассыл|реклам|маркетинг|акци|новост|предложени)/i;
const CONSENT_DOC_TERMS =
  /(согласи(?:е|я|ю|ем|и)\s+на\s+обработк|отдельн[а-яё]*\s+согласи|\/consent[-_a-z0-9]*)/i;
const PRIVACY_LINK_TERMS =
  /(политик[аиу]\s+(?:конфиденциальности|обработки)|политика\s+пдн|конфиденциальност|обработк[аеи]\s+персональных|\/privacy|\/politika|\/policy)/i;

/**
 * Analyzes rendered or static HTML for 152-FZ and 41-FZ compliance signals.
 */
export function analyzeHtmlDom(
  html: string,
  baseUrl: string,
): DomAnalysisResult {
  const $ = cheerio.load(html);
  const title = $("title").first().text().trim();

  // Check if Shield152 script is already mounted
  const hasShieldWidget =
    $('script[src*="shield.js"]').length > 0 ||
    $("[data-shield152-root]").length > 0 ||
    html.includes("data-shield152-active");

  // Collect static external resource hostnames (scripts, stylesheets, iframes)
  const hostSet = new Set<string>();
  $("script[src], link[href], iframe[src], img[src]").each((_, el) => {
    const raw = $(el).attr("src") || $(el).attr("href");
    if (
      !raw ||
      raw.startsWith("data:") ||
      raw.startsWith("blob:") ||
      raw.startsWith("#")
    )
      return;
    try {
      const resolved = new URL(raw, baseUrl);
      if (resolved.protocol === "http:" || resolved.protocol === "https:") {
        hostSet.add(resolved.hostname.toLowerCase());
      }
    } catch {
      // ignore malformed URLs
    }
  });

  // Analyze links for privacy policy, standalone consent docs, and 41-FZ messengers
  let hasPrivacyPolicyLink = false;
  let privacyPolicyUrl: string | null = null;
  let hasSeparateConsentPageLink = false;
  const foreignMessengerLinks: DomAnalysisResult["foreignMessengerLinks"] = [];
  const foreignOauthButtons: Array<{ provider: string; evidence: string }> = [];

  $("a[href]").each((_, el) => {
    const href = ($(el).attr("href") ?? "").trim();
    const text = $(el).text().trim();
    const combined = `${text} ${href}`;

    if (
      !hasPrivacyPolicyLink &&
      href &&
      !href.startsWith("#") &&
      !href.startsWith("javascript:") &&
      PRIVACY_LINK_TERMS.test(combined)
    ) {
      hasPrivacyPolicyLink = true;
      try {
        privacyPolicyUrl = new URL(href, baseUrl).toString();
      } catch {
        privacyPolicyUrl = href;
      }
    }

    if (CONSENT_DOC_TERMS.test(combined) && !/политик/i.test(text)) {
      hasSeparateConsentPageLink = true;
    }

    if (/wa\.me\/|api\.whatsapp\.com|whatsapp:\/\//i.test(href)) {
      foreignMessengerLinks.push({
        messenger: "WhatsApp",
        href,
        isDirectSupportOrBot: true,
      });
    } else if (/t\.me\/|telegram\.me\/|tg:\/\//i.test(href)) {
      const aria = $(el).attr("aria-label") ?? "";
      const isBotOrDirect =
        /bot\b|[?&](start|text)=|tg:\/\/resolve/i.test(href) ||
        /(написать|поддерж|консульт|заявк|менеджер|документ|паспорт|анализ|чат|связ)/i.test(
          `${text} ${aria}`,
        );
      foreignMessengerLinks.push({
        messenger: "Telegram",
        href,
        isDirectSupportOrBot: isBotOrDirect,
      });
    } else if (/viber\.com|viber:\/\//i.test(href)) {
      foreignMessengerLinks.push({
        messenger: "Viber",
        href,
        isDirectSupportOrBot: true,
      });
    } else if (/discord\.gg|discord\.com\/invite/i.test(href)) {
      foreignMessengerLinks.push({
        messenger: "Discord",
        href,
        isDirectSupportOrBot: true,
      });
    }

    if (
      /accounts\.google\.com|oauth2\/auth/i.test(href) ||
      /войти\s+через\s+google|sign\s+in\s+with\s+google/i.test(text)
    ) {
      foreignOauthButtons.push({
        provider: "Google Sign-In",
        evidence: text || href,
      });
    } else if (
      /appleid\.apple\.com/i.test(href) ||
      /войти\s+через\s+apple|sign\s+in\s+with\s+apple/i.test(text)
    ) {
      foreignOauthButtons.push({
        provider: "Apple ID",
        evidence: text || href,
      });
    } else if (
      /facebook\.com\/.*oauth/i.test(href) ||
      /войти\s+через\s+facebook/i.test(text)
    ) {
      foreignOauthButtons.push({
        provider: "Facebook Login",
        evidence: text || href,
      });
    }
  });

  $("button, [role='button']").each((_, el) => {
    const text = $(el).text().trim();
    if (/войти\s+через\s+google|sign\s+in\s+with\s+google/i.test(text)) {
      foreignOauthButtons.push({ provider: "Google Sign-In", evidence: text });
    } else if (/войти\s+через\s+apple|sign\s+in\s+with\s+apple/i.test(text)) {
      foreignOauthButtons.push({ provider: "Apple ID", evidence: text });
    }
  });

  // Analyze forms
  const forms: FormCheckResult[] = [];
  $("form").each((index, formEl) => {
    const $form = $(formEl);
    const action = ($form.attr("action") ?? "").trim();
    const isSearchForm =
      ($form.attr("role") ?? "").toLowerCase() === "search" ||
      /(\/search|\/poisk|\?s=|search-form)/i.test(
        `${action} ${$form.attr("class") ?? ""} ${$form.attr("id") ?? ""}`,
      );
    const piiFields: string[] = [];

    $form.find("input, textarea, select").each((_, inputEl) => {
      const type = ($(inputEl).attr("type") ?? "text").toLowerCase();
      if (
        type === "hidden" ||
        type === "submit" ||
        type === "button" ||
        type === "checkbox" ||
        type === "radio" ||
        type === "search" ||
        type === "url"
      ) {
        return;
      }
      const rawName = $(inputEl).attr("name") ?? "";
      const rawId = $(inputEl).attr("id") ?? "";
      const rawPlaceholder = $(inputEl).attr("placeholder") ?? "";
      const descriptor = [
        rawName,
        rawId,
        rawPlaceholder,
        $(inputEl).attr("aria-label") ?? "",
        type,
      ].join(" ");

      const isExplicitPii =
        PII_INPUT_HINTS.test(descriptor) || type === "tel" || type === "email";
      const isSearchInput =
        SEARCH_INPUT_HINTS.test(rawName) ||
        SEARCH_INPUT_HINTS.test(rawPlaceholder) ||
        /^https?:\/\//i.test(rawPlaceholder.trim()) ||
        (isSearchForm && !isExplicitPii);

      if (isSearchInput && !isExplicitPii) {
        return;
      }

      if (isExplicitPii || type === "text") {
        piiFields.push((rawName || rawPlaceholder || type).trim());
      }
    });

    const collectsPii = piiFields.length > 0;
    const checkboxes = $form.find('input[type="checkbox"]');
    const hasCheckbox = checkboxes.length > 0;
    let hasPrecheckedCheckbox = false;
    let hasBundledConsent = false;
    let hasSeparateConsentDocLink = false;
    let hasSeparateMarketingCheckbox = false;

    checkboxes.each((_, cb) => {
      const $cb = $(cb);
      if ($cb.attr("checked") !== undefined) {
        hasPrecheckedCheckbox = true;
      }
      const id = $cb.attr("id");
      const labelText = [
        $cb.closest("label").text(),
        id ? $form.find(`label[for="${id}"]`).text() : "",
        $cb.parent().text(),
      ]
        .join(" ")
        .trim();

      const mentionsPdn = PDN_TERMS.test(labelText);
      const mentionsOffer = BUNDLED_OFFER_TERMS.test(labelText);
      const mentionsMarketing = MARKETING_TERMS.test(labelText);

      // Bundled consent detection (violates 01.09.2025 separate consent requirement)
      if (mentionsPdn && (mentionsOffer || mentionsMarketing)) {
        hasBundledConsent = true;
      }
      if (mentionsMarketing && !mentionsPdn) {
        hasSeparateMarketingCheckbox = true;
      }
    });

    // Check links inside form for standalone Consent doc
    $form.find("a[href]").each((_, a) => {
      const linkText = `${$(a).text()} ${$(a).attr("href") ?? ""}`;
      if (CONSENT_DOC_TERMS.test(linkText)) {
        hasSeparateConsentDocLink = true;
      }
    });

    if ($form.attr("data-shield152-protected") === "true") {
      hasSeparateConsentDocLink = true;
    }

    forms.push({
      index,
      action,
      collectsPii,
      piiFields,
      hasCheckbox,
      hasPrecheckedCheckbox,
      hasBundledConsent,
      hasSeparateConsentDocLink,
      hasSeparateMarketingCheckbox,
    });
  });

  const bodyText = $("body").text();
  const hasCookieBannerMarkup =
    /(используе[тм]\s+(?:файлы\s+)?cookie|файлы\s+cookie|файл\w*\s+cookie|куки|cookies)/i.test(
      bodyText,
    ) &&
    /(принять|соглас|настро|отказаться|отклон|хорошо|ok|понятно)/i.test(
      bodyText,
    );
  const hasCookieRejectOption =
    hasCookieBannerMarkup &&
    /(отказаться|отклонить|только\s+необходимые|настро)/i.test(bodyText);
  const hasGoogleRecaptchaUrl =
    /google\.com\/recaptcha|recaptcha\.net\/recaptcha/i.test(html);

  // Extract INN (10 or 12 digits near "ИНН") and OGRN (13 or 15 digits near "ОГРН")
  const detectedInns = Array.from(
    new Set(
      Array.from(bodyText.matchAll(/ИНН[:\s№]*(\d{10}|\d{12})\b/gi)).map(
        (m) => m[1]!,
      ),
    ),
  );
  const detectedOgrns = Array.from(
    new Set(
      Array.from(
        bodyText.matchAll(/ОГРН(?:ИП)?[:\s№]*(\d{13}|\d{15})\b/gi),
      ).map((m) => m[1]!),
    ),
  );

  return {
    title,
    hasShieldWidget,
    forms,
    hasPrivacyPolicyLink,
    privacyPolicyUrl,
    hasSeparateConsentPageLink,
    hasCookieBannerMarkup,
    hasCookieRejectOption,
    hasGoogleRecaptchaUrl,
    detectedInns,
    detectedOgrns,
    foreignMessengerLinks,
    foreignOauthButtons,
    staticResourceHostnames: Array.from(hostSet),
  };
}
