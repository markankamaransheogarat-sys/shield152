import type { SiteRecord, WidgetConfig } from "../db/repositories.js";
import { DEFAULT_WIDGET_CONFIG } from "../db/repositories.js";
import { generateSiteDocuments } from "../docs/generator.js";

/**
 * Generates the embeddable, Shadow-DOM-isolated `shield.js` script for a site.
 * Handles Cookie consent + script unblocking, separate 152-FZ checkboxes (01.09.2025),
 * and tamper-evident consent logging back to the Russian backend.
 */
export function buildShieldScript(
  site: SiteRecord,
  publicBaseUrl: string,
): string {
  const cfg: WidgetConfig = {
    ...DEFAULT_WIDGET_CONFIG,
    ...(JSON.parse(site.widget_config_json) as Partial<WidgetConfig>),
  };
  const docs = generateSiteDocuments({ site });

  const payload = {
    siteId: site.id,
    apiBase: publicBaseUrl,
    config: cfg,
    docs: {
      consentUrl: `${publicBaseUrl}/docs/${site.id}/consent`,
      marketingUrl: `${publicBaseUrl}/docs/${site.id}/marketing`,
      privacyUrl: `${publicBaseUrl}/docs/${site.id}/privacy`,
      cookiesUrl: `${publicBaseUrl}/docs/${site.id}/cookies`,
      consentHash: docs.consent.versionHash,
      marketingHash: docs.marketing.versionHash,
      cookiesHash: docs.cookies.versionHash,
    },
  };

  return `/* Shield152 Runtime Widget v1.0 | 152-FZ & 41-FZ Autopilot */
(function () {
  "use strict";
  if (window.__SHIELD152_LOADED__) return;
  window.__SHIELD152_LOADED__ = true;

  var CTX = ${JSON.stringify(payload)};
  var STORAGE_KEY = "shield152_cookie_" + CTX.siteId;

  function postConsent(consentType, docHash, subjectHint) {
    try {
      var body = JSON.stringify({
        siteId: CTX.siteId,
        consentType: consentType,
        documentVersionHash: docHash,
        subjectHint: subjectHint || "",
        pageUrl: window.location.href
      });
      if (navigator.sendBeacon) {
        var blob = new Blob([body], { type: "application/json" });
        navigator.sendBeacon(CTX.apiBase + "/api/v1/consents", blob);
      } else {
        fetch(CTX.apiBase + "/api/v1/consents", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: body,
          keepalive: true
        }).catch(function () {});
      }
    } catch (e) {}
  }

  function unlockDeferredScripts() {
    var nodes = document.querySelectorAll('script[type="text/plain"][data-shield-category]');
    for (var i = 0; i < nodes.length; i++) {
      var oldEl = nodes[i];
      if (oldEl.getAttribute("data-shield-unlocked") === "1") continue;
      oldEl.setAttribute("data-shield-unlocked", "1");
      var s = document.createElement("script");
      if (oldEl.src) s.src = oldEl.src;
      if (oldEl.textContent) s.textContent = oldEl.textContent;
      s.async = true;
      oldEl.parentNode.insertBefore(s, oldEl.nextSibling);
    }
  }

  function initCookieBanner() {
    if (!CTX.config.enableCookieBanner) return;
    var saved = null;
    try { saved = localStorage.getItem(STORAGE_KEY); } catch (e) {}
    if (saved === "all") {
      unlockDeferredScripts();
      return;
    }
    if (saved === "essential") return;

    var host = document.createElement("div");
    host.setAttribute("data-shield152-root", "cookie-banner");
    var shadow = host.attachShadow({ mode: "open" });

    var posCss = CTX.config.bannerPosition === "top" ? "top: 16px;" : "bottom: 16px;";
    var primary = CTX.config.primaryColor || "#10b981";

    shadow.innerHTML =
      '<style>' +
      '.box{position:fixed;left:50%;transform:translateX(-50%);' + posCss + 'z-index:2147483640;width:min(760px,calc(100vw - 24px));background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:14px;padding:16px 20px;box-shadow:0 16px 40px rgba(0,0,0,.35);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;line-height:1.45;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:14px;}' +
      '.text a{color:' + primary + ';text-decoration:underline;}' +
      '.actions{display:flex;gap:8px;flex-wrap:wrap;}' +
      'button{cursor:pointer;border-radius:8px;padding:8px 14px;font-size:13px;font-weight:600;border:none;}' +
      '.btn-accept{background:' + primary + ';color:#052e16;}' +
      '.btn-ess{background:#1e293b;color:#e2e8f0;border:1px solid #475569;}' +
      '</style>' +
      '<div class="box">' +
      '  <div class="text">Мы используем обязательные файлы cookie и (с вашего согласия) аналитические cookie. ' +
      '    <a href="' + CTX.docs.cookiesUrl + '" target="_blank" rel="noopener">Политика Cookie</a> · ' +
      '    <a href="' + CTX.docs.privacyUrl + '" target="_blank" rel="noopener">Политика ПДн</a>' +
      '  </div>' +
      '  <div class="actions">' +
      '    <button type="button" class="btn-ess" id="s152-ess">Только необходимые</button>' +
      '    <button type="button" class="btn-accept" id="s152-acc">Принять все</button>' +
      '  </div>' +
      '</div>';

    document.body.appendChild(host);

    shadow.getElementById("s152-acc").addEventListener("click", function () {
      try { localStorage.setItem(STORAGE_KEY, "all"); } catch (e) {}
      postConsent("cookies", CTX.docs.cookiesHash, "cookie:all");
      unlockDeferredScripts();
      host.remove();
    });

    shadow.getElementById("s152-ess").addEventListener("click", function () {
      try { localStorage.setItem(STORAGE_KEY, "essential"); } catch (e) {}
      postConsent("cookies", CTX.docs.cookiesHash, "cookie:essential");
      host.remove();
    });
  }

  function extractSubjectHint(form) {
    var inputs = form.querySelectorAll("input");
    for (var i = 0; i < inputs.length; i++) {
      var el = inputs[i];
      var t = (el.type || "").toLowerCase();
      var n = (el.name || "").toLowerCase();
      if ((t === "email" || n.indexOf("mail") !== -1) && el.value) {
        var parts = el.value.split("@");
        if (parts[0] && parts[1]) return parts[0].slice(0, 2) + "***@" + parts[1];
      }
      if ((t === "tel" || n.indexOf("phone") !== -1 || n.indexOf("tel") !== -1) && el.value) {
        return "***" + el.value.slice(-4);
      }
    }
    return "form-submission";
  }

  function protectForm(form) {
    if (!CTX.config.enableFormGuard) return;
    if (form.getAttribute("data-shield152-protected") === "true") return;
    form.setAttribute("data-shield152-protected", "true");

    // Remove any pre-checked consent checkboxes (forbidden by 152-FZ)
    var existingCbs = form.querySelectorAll('input[type="checkbox"]');
    for (var i = 0; i < existingCbs.length; i++) {
      existingCbs[i].checked = false;
      existingCbs[i].removeAttribute("checked");
    }

    var primary = CTX.config.primaryColor || "#10b981";
    var wrapper = document.createElement("div");
    wrapper.setAttribute("data-shield152-root", "form-guard");
    wrapper.style.cssText = "margin:12px 0;padding:10px 12px;border:1px solid rgba(16,185,129,0.35);border-radius:10px;background:rgba(16,185,129,0.06);font-size:12.5px;line-height:1.45;text-align:left;";

    var pdnLabel = document.createElement("label");
    pdnLabel.style.cssText = "display:flex;align-items:flex-start;gap:8px;cursor:pointer;margin-bottom:6px;";
    var pdnCb = document.createElement("input");
    pdnCb.type = "checkbox";
    pdnCb.required = true;
    pdnCb.name = "shield152_pdn_consent";
    pdnCb.style.cssText = "margin-top:3px;accent-color:" + primary + ";";
    var pdnSpan = document.createElement("span");
    pdnSpan.innerHTML =
      'Даю отдельное <a href="' + CTX.docs.consentUrl + '" target="_blank" rel="noopener" style="color:' + primary + ';text-decoration:underline;">согласие на обработку персональных данных</a> (152-ФЗ) и ознакомлен(а) с <a href="' + CTX.docs.privacyUrl + '" target="_blank" rel="noopener" style="color:' + primary + ';text-decoration:underline;">Политикой</a>.';
    pdnLabel.appendChild(pdnCb);
    pdnLabel.appendChild(pdnSpan);
    wrapper.appendChild(pdnLabel);

    var mktCb = null;
    if (CTX.config.enableMarketingCheckbox) {
      var mktLabel = document.createElement("label");
      mktLabel.style.cssText = "display:flex;align-items:flex-start;gap:8px;cursor:pointer;";
      mktCb = document.createElement("input");
      mktCb.type = "checkbox";
      mktCb.name = "shield152_marketing_consent";
      mktCb.style.cssText = "margin-top:3px;accent-color:" + primary + ";";
      var mktSpan = document.createElement("span");
      mktSpan.innerHTML =
        'Даю отдельное <a href="' + CTX.docs.marketingUrl + '" target="_blank" rel="noopener" style="color:' + primary + ';text-decoration:underline;">согласие на получение рекламных рассылок</a> (необязательно).';
      mktLabel.appendChild(mktCb);
      mktLabel.appendChild(mktSpan);
      wrapper.appendChild(mktLabel);
    }

    var submitBtn = form.querySelector('button[type="submit"], input[type="submit"]');
    if (submitBtn && submitBtn.parentNode === form) {
      form.insertBefore(wrapper, submitBtn);
    } else {
      form.appendChild(wrapper);
    }

    form.addEventListener("submit", function (ev) {
      if (!pdnCb.checked) {
        ev.preventDefault();
        alert("Для отправки формы необходимо дать отдельное согласие на обработку персональных данных.");
        return;
      }
      var hint = extractSubjectHint(form);
      postConsent("pdn", CTX.docs.consentHash, hint);
      if (mktCb && mktCb.checked) {
        postConsent("marketing", CTX.docs.marketingHash, hint);
      }
    });
  }

  function scanForms() {
    if (!CTX.config.autoDetectForms) return;
    var forms = document.querySelectorAll(CTX.config.formSelector || "form");
    for (var i = 0; i < forms.length; i++) {
      protectForm(forms[i]);
    }
  }

  function boot() {
    document.documentElement.setAttribute("data-shield152-active", "true");
    initCookieBanner();
    scanForms();

    if (window.MutationObserver && document.body) {
      var obs = new MutationObserver(function () {
        scanForms();
      });
      obs.observe(document.body, { childList: true, subtree: true });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
`;
}
