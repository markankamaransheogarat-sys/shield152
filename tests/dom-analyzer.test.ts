import assert from "node:assert/strict";
import test from "node:test";
import { analyzeHtmlDom } from "../src/scanner/dom-analyzer.js";

test("analyzeHtmlDom detects bundled consent, prechecked checkbox, foreign OAuth, and 41-FZ links", () => {
  const html = `<!doctype html>
  <html>
    <head>
      <link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter" />
      <script src="https://www.googletagmanager.com/gtag/js"></script>
    </head>
    <body>
      <form action="/lead">
        <input type="text" name="name" />
        <input type="tel" name="phone" />
        <label><input type="checkbox" checked /> Согласен с офертой, обработкой персональных данных и рассылкой</label>
        <button type="submit">Отправить</button>
      </form>
      <a href="https://accounts.google.com/o/oauth2/auth">Войти через Google</a>
      <a href="https://wa.me/79991234567">WhatsApp</a>
      <footer>ООО Тест ИНН 7701234567 ОГРН 1177746000000</footer>
    </body>
  </html>`;

  const result = analyzeHtmlDom(html, "https://clinic.ru/");
  assert.equal(result.forms.length, 1);
  assert.equal(result.forms[0]?.collectsPii, true);
  assert.equal(result.forms[0]?.hasPrecheckedCheckbox, true);
  assert.equal(result.forms[0]?.hasBundledConsent, true);
  assert.equal(result.foreignOauthButtons.length, 1);
  assert.equal(result.foreignMessengerLinks[0]?.messenger, "WhatsApp");
  assert.deepEqual(result.detectedInns, ["7701234567"]);
  assert.deepEqual(result.detectedOgrns, ["1177746000000"]);
  assert.ok(result.staticResourceHostnames.includes("fonts.googleapis.com"));
  assert.ok(
    result.staticResourceHostnames.includes("www.googletagmanager.com"),
  );
});

test("analyzeHtmlDom recognizes Shield152 active protection and separate consents", () => {
  const html = `<!doctype html>
  <html data-shield152-active="true">
    <head><script src="https://cdn.example.ru/cdn/shield.js?site_id=123"></script></head>
    <body>
      <form data-shield152-protected="true">
        <input type="email" name="email" />
        <label><input type="checkbox" /> Отдельное <a href="/docs/123/consent">согласие на обработку ПДн</a></label>
        <label><input type="checkbox" /> Согласие на рассылку</label>
      </form>
      <div>Мы используем файлы cookie <button>Принять все</button></div>
      <a href="/docs/123/privacy">Политика обработки ПДн</a>
      <footer>ИНН 7701234567</footer>
    </body>
  </html>`;

  const result = analyzeHtmlDom(html, "https://safe.ru/");
  assert.equal(result.hasShieldWidget, true);
  assert.equal(result.hasPrivacyPolicyLink, true);
  assert.equal(result.hasSeparateConsentPageLink, true);
  assert.equal(result.hasCookieBannerMarkup, true);
  assert.equal(result.forms[0]?.hasBundledConsent, false);
  assert.equal(result.forms[0]?.hasSeparateMarketingCheckbox, true);
});

test("analyzeHtmlDom handles Clearfy-style passive cookie banner and instrumental case consent link", () => {
  const html = `<!doctype html><html><body>
    <form><input type="tel" name="phone" /><label><input type="checkbox" /> Ознакомлен с <a href="/consent-personal/">согласием</a></label></form>
    <div>Этот сайт использует cookie для хранения данных. <button>OK</button></div>
    <script src="https://www.google.com/recaptcha/api.js"></script>
    <a href="/privacy-policy/">Политика конфиденциальности</a>
    <footer><a href="/consent-personal/">согласием на обработку персональных данных</a></footer>
  </body></html>`;

  const result = analyzeHtmlDom(html, "https://clinic.example.ru/");
  assert.equal(result.hasSeparateConsentPageLink, true);
  assert.equal(result.hasCookieBannerMarkup, true);
  assert.equal(result.hasCookieRejectOption, false);
  assert.equal(result.hasGoogleRecaptchaUrl, true);
});

test("analyzeHtmlDom separates public Telegram channels from direct support bots", () => {
  const html = `<!doctype html><html><body>
    <a href="https://t.me/thesubtext_ru">Наш канал</a>
    <a href="https://t.me/support_clinic_bot?start=1">Бот</a>
    <a href="https://t.me/manager_acc">Написать в поддержку</a>
  </body></html>`;

  const result = analyzeHtmlDom(html, "https://example.ru/");
  assert.equal(result.foreignMessengerLinks.length, 3);
  assert.equal(result.foreignMessengerLinks[0]?.isDirectSupportOrBot, false);
  assert.equal(result.foreignMessengerLinks[1]?.isDirectSupportOrBot, true);
  assert.equal(result.foreignMessengerLinks[2]?.isDirectSupportOrBot, true);
});
