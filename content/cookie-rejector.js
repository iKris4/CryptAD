/**
 * CrystAD — Rechazo Automático Real de Banners de Cookies (ISOLATED world, document_idle)
 * 1. Detecta CMPs conocidos (OneTrust, Cookiebot, Didomi, Quantcast, Funding Choices, Sourcepoint, CookieYes, Complianz).
 * 2. Respaldo heurístico multilingüe seguro dentro de diálogos de consentimiento.
 * 3. Restaura scroll bloqueado y emite fallback CSS solo si no existe botón de rechazo.
 */

(() => {
  const MAX_RUN_MS = 8000;
  const FALLBACK_DELAY_MS = 2600;

  const CMP_REJECT_SELECTORS = [
    "#onetrust-reject-all-handler",
    ".onetrust-close-btn-handler",
    "#CybotCookiebotDialogBodyButtonDecline",
    "#CybotCookiebotDialogBodyLevelButtonDecline",
    ".qc-cmp2-summary-buttons button[mode='secondary']",
    ".qc-cmp2-summary-buttons .css-47sehv",
    "#didomi-notice-disagree-button",
    "button.didomi-components-button--color",
    ".fc-cta-do-not-consent",
    ".fc-button.fc-cta-manage-options",
    "button[title='Reject All']",
    "button[aria-label='Reject All']",
    "[data-cky-tag='reject-button']",
    ".cmplz-deny",
    "#cn-refuse-cookie",
    ".osano-cm-deny",
    ".osano-cm-denyAll",
    ".klaro .cm-btn-decline"
  ];

  const CMP_CONTAINER_SELECTORS = [
    "#onetrust-consent-sdk",
    "#onetrust-banner-sdk",
    "#CybotCookiebotDialog",
    ".qc-cmp2-container",
    "#didomi-host",
    ".fc-consent-root",
    "[id^='sp_message_container_']",
    ".cky-consent-container",
    ".cmplz-cookiebanner",
    "#cookie-notice",
    ".osano-cm-window",
    "[role='dialog']",
    "[aria-modal='true']",
    "[id*='cookie' i]",
    "[class*='cookie' i]",
    "[id*='consent' i]",
    "[class*='consent' i]",
    "[id*='gdpr' i]"
  ];

  const REJECT_TEXT_PATTERNS = [
    /^rechazar(?:\s+todo|\s+todas)?$/i,
    /^denegar(?:\s+todo)?$/i,
    /^solo\s+(?:las\s+)?(?:necesarias|esenciales)$/i,
    /^continuar\s+sin\s+aceptar$/i,
    /^no\s+aceptar$/i,
    /^reject(?:\s+all)?$/i,
    /^decline(?:\s+all)?$/i,
    /^deny(?:\s+all)?$/i,
    /^(?:only\s+)?(?:necessary|essential)(?:\s+cookies)?(?:\s+only)?$/i,
    /^continue\s+without\s+accepting$/i,
    /^refuser(?:\s+tout)?$|^tout\s+refuser$/i,
    /^alle\s+ablehnen$|^nur\s+notwendige$/i,
    /^recusar(?:\s+tudo)?$|^apenas\s+necess[aá]rias$/i
  ];

  const ACCEPT_GUARD_RX = /\b(aceptar|accept|agree|allow|consent|ok|entendido|continuar y aceptar)\b/i;

  let active = false;
  let handled = false;
  let observer = null;
  let stopTimer = null;
  let fallbackTimer = null;
  let scanScheduled = false;

  function getRepairEntry(hostname, siteRepairs) {
    if (!hostname || !siteRepairs || typeof siteRepairs !== "object") return null;
    const normalized = hostname.replace(/^www\./, "").toLowerCase();
    const parts = normalized.split(".").filter(Boolean);
    for (let i = 0; i <= parts.length - 2; i++) {
      const candidate = parts.slice(i).join(".");
      if (siteRepairs[candidate] && typeof siteRepairs[candidate] === "object") {
        return siteRepairs[candidate];
      }
    }
    return null;
  }

  function isDomainWhitelisted(hostname, whitelist) {
    if (!hostname || !Array.isArray(whitelist)) return false;
    const now = Date.now();
    const normalized = hostname.replace(/^www\./, "").toLowerCase();
    return whitelist.some((entry) => {
      if (entry && typeof entry === "object" && entry.expiresAt && entry.expiresAt <= now) {
        return false;
      }
      const raw = typeof entry === "string" ? entry : entry?.domain;
      const domain = String(raw || "").replace(/^www\./, "").toLowerCase();
      return domain && (normalized === domain || normalized.endsWith(`.${domain}`));
    });
  }

  function isVisibleElement(el) {
    if (!el || !el.isConnected) return false;
    const style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 12 && rect.height > 12;
  }

  function restoreScrollLock() {
    for (const root of [document.documentElement, document.body]) {
      if (!root) continue;
      const st = window.getComputedStyle(root);
      if (st.overflow === "hidden" || st.overflowY === "hidden") {
        root.style.setProperty("overflow", "auto", "important");
        root.style.setProperty("overflow-y", "auto", "important");
      }
      for (const cls of ["no-scroll", "noscroll", "modal-open", "didomi-popup-open", "fc-dialog-open"]) {
        root.classList.remove(cls);
      }
    }
  }

  function finishWithSuccess() {
    if (handled) return;
    handled = true;
    stopWatching();
    setTimeout(restoreScrollLock, 120);
    chrome.runtime.sendMessage({
      type: "RECORD_SHIELD_EVENT",
      category: "cookies",
      domain: location.hostname
    });
  }

  function tryKnownCmpSelectors() {
    for (const selector of CMP_REJECT_SELECTORS) {
      const btn = document.querySelector(selector);
      if (btn && isVisibleElement(btn)) {
        btn.click();
        finishWithSuccess();
        return true;
      }
    }
    return false;
  }

  function isRejectButton(btn) {
    if (!isVisibleElement(btn) || btn.disabled) return false;
    const raw = (btn.textContent || btn.getAttribute("aria-label") || btn.value || "")
      .replace(/\s+/g, " ")
      .trim();
    if (!raw || raw.length > 48) return false;
    if (ACCEPT_GUARD_RX.test(raw)) return false;
    return REJECT_TEXT_PATTERNS.some((rx) => rx.test(raw));
  }

  function tryHeuristicReject() {
    for (const containerSel of CMP_CONTAINER_SELECTORS) {
      const containers = document.querySelectorAll(containerSel);
      for (const container of containers) {
        if (!isVisibleElement(container)) continue;
        const candidates = container.querySelectorAll("button, a[role='button'], [role='button'], input[type='button']");
        for (const btn of candidates) {
          if (isRejectButton(btn)) {
            btn.click();
            finishWithSuccess();
            return true;
          }
        }
      }
    }
    return false;
  }

  function hasVisibleCmpBanner() {
    for (const sel of CMP_CONTAINER_SELECTORS.slice(0, 11)) {
      const el = document.querySelector(sel);
      if (el && isVisibleElement(el)) return true;
    }
    return false;
  }

  function runRejectPass() {
    scanScheduled = false;
    if (!active || handled) return;
    if (tryKnownCmpSelectors()) return;
    tryHeuristicReject();
  }

  function schedulePass() {
    if (scanScheduled || handled || !active) return;
    scanScheduled = true;
    setTimeout(runRejectPass, 140);
  }

  function stopWatching() {
    if (observer) {
      observer.disconnect();
      observer = null;
    }
    if (stopTimer) {
      clearTimeout(stopTimer);
      stopTimer = null;
    }
    if (fallbackTimer) {
      clearTimeout(fallbackTimer);
      fallbackTimer = null;
    }
  }

  function startWatching() {
    if (handled || !active || !document.body) return;
    runRejectPass();
    if (handled) return;

    observer = new MutationObserver(() => {
      schedulePass();
    });
    observer.observe(document.body, { childList: true, subtree: true });

    fallbackTimer = setTimeout(() => {
      if (!handled && active && hasVisibleCmpBanner()) {
        window.dispatchEvent(new CustomEvent("crystad-cookie-fallback"));
        restoreScrollLock();
      }
    }, FALLBACK_DELAY_MS);

    stopTimer = setTimeout(stopWatching, MAX_RUN_MS);
  }

  chrome.storage.local.get(
    ["enabled", "cookieAutoRejectEnabled", "whitelist", "siteRepairs"],
    (data) => {
      const paused = isDomainWhitelisted(location.hostname, data.whitelist);
      const repair = getRepairEntry(location.hostname, data.siteRepairs);
      active =
        data.enabled !== false &&
        data.cookieAutoRejectEnabled !== false &&
        !paused &&
        !(repair && (repair.cosmeticOff || repair.cookiesOff));

      if (active) {
        startWatching();
      }
    }
  );
})();
