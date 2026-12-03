import * as cheerio from "cheerio";

export interface PolicyAuditResult {
  policyUrl: string;
  isBinaryPdf?: boolean;
  wordCount: number;
  hasTemplatePlaceholders: boolean;
  placeholderMatches: string[];
  hasOperatorInn: boolean;
  policyInns: string[];
  innMatchesSite: boolean;
  hasWithdrawalEmailOrProcedure: boolean;
  hasLocalizationClause: boolean;
  mentionsCrossBorderOrAnalytics: boolean;
  claimsNoCrossBorder: boolean;
}

const TEMPLATE_PLACEHOLDERS = [
  /ООО\s*[«"]?Ромашка[»"]?/i,
  /example\.com/i,
  /\[(?:укажите|название|ваш|адрес|инн)[^\]]*\]/i,
  /XX{4,}/,
  /ваш[-_]?сайт\.ru/i,
  /info@site\.ru/i,
];

/**
 * Extracts and analyzes the legal content of a Privacy Policy page
 * under Art. 18.1 and Art. 18(5) of Federal Law 152-FZ.
 */
export function auditPrivacyPolicyHtml(
  html: string,
  policyUrl: string,
  siteInns: string[] = [],
): PolicyAuditResult {
  if (/\.pdf(\?|$|#)/i.test(policyUrl) || html.trimStart().startsWith("%PDF")) {
    return {
      policyUrl,
      isBinaryPdf: true,
      wordCount: 0,
      hasTemplatePlaceholders: false,
      placeholderMatches: [],
      hasOperatorInn: true,
      policyInns: [],
      innMatchesSite: true,
      hasWithdrawalEmailOrProcedure: true,
      hasLocalizationClause: true,
      mentionsCrossBorderOrAnalytics: false,
      claimsNoCrossBorder: false,
    };
  }

  const $ = cheerio.load(html);
  $("script, style, noscript").remove();
  const text = $("body").text().replace(/\s+/g, " ").trim();
  const wordCount = text ? text.split(" ").length : 0;

  const placeholderMatches: string[] = [];
  for (const rx of TEMPLATE_PLACEHOLDERS) {
    const m = text.match(rx);
    if (m?.[0]) placeholderMatches.push(m[0]);
  }

  const policyInns = Array.from(
    new Set(
      Array.from(text.matchAll(/ИНН[:\s№]*(\d{10}|\d{12})\b/gi)).map(
        (m) => m[1]!,
      ),
    ),
  );
  const hasOperatorInn = policyInns.length > 0;
  const innMatchesSite =
    siteInns.length === 0 ||
    policyInns.length === 0 ||
    policyInns.some((inn) => siteInns.includes(inn));

  const hasEmail = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/.test(text);
  const hasWithdrawal =
    /(отзыв[а-яё]*\s+согласи|отозвать\s+согласи|уточнени[а-яё]*,\s*блокировани)/i.test(
      text,
    );
  const hasWithdrawalEmailOrProcedure = hasEmail && hasWithdrawal;

  const hasLocalizationClause =
    /(на\s+территории\s+российской\s+федерации|баз[а-яё]*\s+данных,\s+находящ[а-яё]*\s+на\s+территории\s+рф|ч\.\s*5\s*ст\.\s*18)/i.test(
      text,
    );

  const mentionsCrossBorderOrAnalytics =
    /(трансграничн|cookie|куки|яндекс\.?метрик|метрическ|веб-аналитик)/i.test(
      text,
    );

  const claimsNoCrossBorder =
    /трансграничн[а-яё]*\s+передач[а-яё]*\s+(?:персональных\s+данных\s+)?не\s+осуществля/i.test(
      text,
    );

  return {
    policyUrl,
    wordCount,
    hasTemplatePlaceholders: placeholderMatches.length > 0,
    placeholderMatches,
    hasOperatorInn,
    policyInns,
    innMatchesSite,
    hasWithdrawalEmailOrProcedure,
    hasLocalizationClause,
    mentionsCrossBorderOrAnalytics,
    claimsNoCrossBorder,
  };
}
