export interface ForeignSignature {
  id: string;
  pattern: RegExp;
  vendor: string;
  category:
    | "analytics"
    | "fonts"
    | "captcha"
    | "cdn"
    | "widget"
    | "form"
    | "video"
    | "oauth";
  country: string;
  lawRef: string;
  severity: "critical" | "high" | "medium";
  ruAlternative: string;
}

export const FOREIGN_SCRIPT_SIGNATURES: ForeignSignature[] = [
  {
    id: "foreign_oauth",
    pattern:
      /(^|\.)(accounts\.google\.com|appleid\.cdn-apple\.com|appleid\.apple\.com)$/i,
    vendor: "Иностранная OAuth-авторизация (Google / Apple ID)",
    category: "oauth",
    country: "США",
    lawRef: "149-ФЗ, ст. 13.55 КоАП РФ (штраф 500–700 тыс. ₽)",
    severity: "critical",
    ruAlternative:
      "VK ID / Яндекс ID / ЕСИА (Госуслуги) / локальный вход по email/телефону",
  },
  {
    id: "google_analytics",
    pattern:
      /(^|\.)(google-analytics\.com|googletagmanager\.com|analytics\.google\.com)$/i,
    vendor: "Google Analytics / GTM",
    category: "analytics",
    country: "США",
    lawRef: "ч. 5 ст. 18, ст. 12 152-ФЗ",
    severity: "critical",
    ruAlternative:
      "Яндекс.Метрика / AppMetrica / Shield152 CDN-блокировщик до согласия",
  },
  {
    id: "meta_pixel",
    pattern: /(^|\.)(connect\.facebook\.net|facebook\.com|fbcdn\.net)$/i,
    vendor: "Meta Pixel / Facebook SDK",
    category: "analytics",
    country: "США (запрещена в РФ)",
    lawRef: "ч. 5 ст. 18, ст. 12 152-ФЗ",
    severity: "critical",
    ruAlternative: "VK Реклама (Top.Mail.Ru) / Яндекс.Метрика",
  },
  {
    id: "google_fonts",
    pattern: /(^|\.)(fonts\.googleapis\.com|fonts\.gstatic\.com)$/i,
    vendor: "Google Fonts",
    category: "fonts",
    country: "США",
    lawRef: "ч. 5 ст. 18 152-ФЗ (передача IP на серверы США)",
    severity: "high",
    ruAlternative:
      "Локальный хостинг шрифтов / зеркало Shield152 на российском CDN",
  },
  {
    id: "google_recaptcha",
    pattern: /(^|\.)(recaptcha\.net|gstatic\.com)$/i,
    vendor: "Google reCAPTCHA",
    category: "captcha",
    country: "США",
    lawRef: "ст. 12, ч. 5 ст. 18 152-ФЗ",
    severity: "high",
    ruAlternative: "Yandex SmartCaptcha",
  },
  {
    id: "cloudflare_cdn",
    pattern:
      /(^|\.)(cdnjs\.cloudflare\.com|cloudflare\.com|challenges\.cloudflare\.com)$/i,
    vendor: "Cloudflare CDN / Turnstile",
    category: "cdn",
    country: "США",
    lawRef: "ч. 5 ст. 18 152-ФЗ",
    severity: "medium",
    ruAlternative: "Selectel CDN / Yandex Cloud CDN / EdgeЦентр",
  },
  {
    id: "foreign_forms",
    pattern:
      /(^|\.)(typeform\.com|calendly\.com|tally\.so|jotform\.com|docs\.google\.com)$/i,
    vendor: "Зарубежный конструктор форм / записи",
    category: "form",
    country: "США / ЕС",
    lawRef: "ч. 5 ст. 18 152-ФЗ (первичный сбор ПДн за рубежом)",
    severity: "critical",
    ruAlternative: "Яндекс Формы / локальная форма под защитой Shield152",
  },
  {
    id: "foreign_analytics_ux",
    pattern:
      /(^|\.)(hotjar\.com|amplitude\.com|mixpanel\.com|intercom\.io|intercomcdn\.com|clarity\.ms)$/i,
    vendor:
      "Зарубежная продуктовая аналитика / чат (Hotjar/Amplitude/Intercom/Clarity)",
    category: "widget",
    country: "США / ЕС",
    lawRef: "ст. 12, ч. 5 ст. 18 152-ФЗ",
    severity: "high",
    ruAlternative: "Вебвизор Яндекс.Метрики / российский чат-виджет",
  },
  {
    id: "youtube_embed",
    pattern: /(^|\.)(youtube\.com|youtube-nocookie\.com|ytimg\.com)$/i,
    vendor: "YouTube Embed",
    category: "video",
    country: "США",
    lawRef: "ст. 12 152-ФЗ (сбор cookie и IP)",
    severity: "medium",
    ruAlternative: "VK Видео / Rutube / загрузка по клику через Cookie-баннер",
  },
];

export interface MessengerSignature {
  id: string;
  pattern: RegExp;
  name: string;
}

export const FOREIGN_MESSENGER_PATTERNS: MessengerSignature[] = [
  {
    id: "whatsapp",
    pattern: /(wa\.me\/|api\.whatsapp\.com|whatsapp:\/\/)/i,
    name: "WhatsApp",
  },
  {
    id: "telegram",
    pattern: /(t\.me\/|telegram\.me\/|tg:\/\/)/i,
    name: "Telegram",
  },
  { id: "viber", pattern: /(viber\.com|viber:\/\/)/i, name: "Viber" },
  {
    id: "discord",
    pattern: /(discord\.gg|discord\.com\/invite)/i,
    name: "Discord",
  },
];

export const FOREIGN_HOSTING_HEADER_HINTS: Array<{
  pattern: RegExp;
  provider: string;
}> = [
  { pattern: /cloudflare/i, provider: "Cloudflare (США)" },
  { pattern: /amazons3|awselb|cloudfront/i, provider: "Amazon AWS (США)" },
  { pattern: /google|gws|ghs/i, provider: "Google Cloud (США)" },
  { pattern: /fastly/i, provider: "Fastly CDN (США)" },
  { pattern: /vercel|netlify/i, provider: "Vercel / Netlify (США)" },
];

export function matchForeignHostname(
  hostname: string,
): ForeignSignature | undefined {
  const lower = hostname.toLowerCase();
  if (
    lower === "mc.yandex.ru" ||
    lower.endsWith(".yandex.ru") ||
    lower.endsWith(".yandex.net")
  ) {
    return undefined;
  }
  return FOREIGN_SCRIPT_SIGNATURES.find((sig) => sig.pattern.test(lower));
}
