/**
 * CrystAD — Efficient Cosmetic Filter & Throttled Dynamic Cleaner (document_start)
 * 1. Inyecta hojas CSS ligeras en document_start sin bloquear el render.
 * 2. MutationObserver con debounce (180 ms) + requestIdleCallback para anuncios dinámicos.
 * 3. Respeta Smart Safe-Pause (cosmeticOff) y fallback de cookies bajo demanda.
 */

(() => {
  const STYLE_ID = "crystad-cosmetic";
  const SITE_STYLE_ID = "crystad-cosmetic-site";
  const ANTI_ADBLOCK_STYLE_ID = "crystad-anti-adblock";
  const COOKIE_FALLBACK_STYLE_ID = "crystad-cookie-fallback";

  let currentShouldHide = false;
  let currentAnnoyances = false;
  let currentCookieFallback = false;
  let cookieFallbackForced = false;
  let currentTabId = null;
  let siteCssCache = null;
  let siteCssRequested = false;

  const DYNAMIC_AD_SELECTOR = [
    "ins.adsbygoogle",
    "[data-ad-slot]",
    "[data-google-query-id]",
    '[id^="div-gpt-ad"]',
    '[id^="google_ads_iframe"]',
    'iframe[src*="doubleclick.net"]',
    'iframe[src*="googlesyndication.com"]',
    'iframe[src*="amazon-adsystem.com"]'
  ].join(",");

  const PROTECTED_WRAPPER_TAGS = new Set(["BODY", "HTML", "MAIN", "ARTICLE", "SECTION", "HEADER", "FOOTER", "NAV"]);

  const COSMETIC_CSS = `
    ins.adsbygoogle,
    .adsbygoogle,
    [id^="google_ads_iframe"],
    [id^="div-gpt-ad"],
    [data-ad-slot],
    [data-google-query-id],
    .ad-banner,
    .ad-container,
    .ad-wrapper,
    .ad-placeholder,
    .advertisement,
    .sponsored-content,
    .OUTBRAIN,
    [data-widget-id*="outbrain"],
    #taboola-below-article-thumbnails,
    .trc_related_container,
    .taboola-container,
    .mgbox,
    [id^="mgid"],
    .revcontent,
    .popunder,
    div.code-block[class*="code-block-"],
    .ai-viewport-1,
    .ai-viewport-2,
    .ai-viewport-3,
    .advads-widget,
    [id^="advads-"],
    [id^="ad_unit"],
    [id^="ad-slot"],
    [data-ad-unit],
    [data-ad-client],
    iframe[src*="instant-gaming.com/api/banner"],
    a[href*="ggpick.com/subscriptions/"] {
      display: none !important;
      visibility: hidden !important;
      height: 0 !important;
      min-height: 0 !important;
      overflow: hidden !important;
    }
  `;

  const ANTI_ADBLOCK_CSS = `
    .fc-ab-root,
    .adblock-modal,
    #adblock-notice {
      display: none !important;
      visibility: hidden !important;
      opacity: 0 !important;
      pointer-events: none !important;
    }

    html:has(.fc-ab-root, .adblock-modal),
    body:has(.fc-ab-root, .adblock-modal) {
      overflow: auto !important;
      overflow-y: auto !important;
    }
  `;

  const COOKIE_FALLBACK_CSS = `
    #onetrust-consent-sdk,
    #onetrust-banner-sdk,
    .onetrust-pc-dark-filter,
    .qc-cmp2-container,
    #CybotCookiebotDialog,
    #CybotCookiebotDialogBodyUnderlay,
    .cc-window,
    .fc-consent-root,
    .fc-dialog-overlay,
    #didomi-host,
    .didomi-popup-backdrop,
    [id^="sp_message_container_"],
    .sp_veil,
    .osano-cm-window,
    .cky-consent-container {
      display: none !important;
      visibility: hidden !important;
      opacity: 0 !important;
      pointer-events: none !important;
    }

    html:has(#onetrust-consent-sdk, .qc-cmp2-container, #CybotCookiebotDialog, .fc-consent-root, #didomi-host, [id^="sp_message_container_"]),
    body:has(#onetrust-consent-sdk, .qc-cmp2-container, #CybotCookiebotDialog, .fc-consent-root, #didomi-host, [id^="sp_message_container_"]) {
      overflow: auto !important;
      overflow-y: auto !important;
    }
  `;

  const SITE_COSMETIC_CSS = {
    "pivigames.blog": `
      #custom-promo-popup,
      .pivi-popup-content {
        display: none !important;
        visibility: hidden !important;
      }
    `,
    "twitch.tv": `
      [data-a-target="ad-banner"],
      [data-test-selector="ad-banner-default-text"],
      .top-nav-ad,
      .directory-header-ad,
      .display-ad,
      .display-ad-banner,
      .stream-display-ad__container,
      .stream-display-ad__wrapper,
      .stream-display-ad__container-visible,
      .channel-leaderboard-ad,
      .video-player__ad-overlay,
      .pbyp-player-instance,
      [data-a-target="video-ad-label"],
      [data-a-target="video-ad-countdown"],
      [data-test-selector="sad-overlay"],
      [data-a-target="directory-ad-card"],
      .directory-ad-card,
      iframe[src*="amazon-adsystem"],
      iframe[src*="aax-"],
      iframe[title*="Advertisement" i],
      iframe[title*="Anuncio" i],
      div:has(> iframe[src*="amazon-adsystem"]),
      div:has(> [data-a-target="ad-banner"]),
      [class*="Layout-sc-"]:has(> iframe[src*="amazon-adsystem"]),
      [class*="Layout-sc-"]:has(> [data-a-target="ad-banner"]),
      .tw-tower > div:has([data-a-target="ad-badge"]),
      .tw-tower > div:has([aria-label="Anuncio"]),
      .tw-tower > div:has([aria-label="Advertisement"]) {
        display: none !important;
        visibility: hidden !important;
        height: 0 !important;
        min-height: 0 !important;
        overflow: hidden !important;
      }
    `,
    "youtube.com": `
      ytd-ad-slot-renderer,
      ytd-in-feed-ad-layout-renderer,
      ytd-banner-promo-renderer,
      ytd-promoted-sparkles-web-renderer,
      ytd-promoted-video-renderer,
      ytd-display-ad-renderer,
      ytd-companion-slot-renderer,
      ytd-action-companion-ad-renderer,
      #masthead-ad,
      #player-ads,
      .ytp-ad-overlay-container,
      .ytp-ad-message-container,
      ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"],
      ytd-merch-shelf-renderer,
      tp-yt-paper-dialog:has(ytd-enforcement-message-view-model) {
        display: none !important;
        visibility: hidden !important;
        height: 0 !important;
        min-height: 0 !important;
        overflow: hidden !important;
      }
    `
  };

  function getCosmeticCssForHost(hostname) {
    const normalized = String(hostname || "").replace(/^www\./, "").toLowerCase();
    if (!normalized) return COSMETIC_CSS;

    let css = COSMETIC_CSS;
    for (const [domain, siteCss] of Object.entries(SITE_COSMETIC_CSS)) {
      if (normalized === domain || normalized.endsWith(`.${domain}`)) {
        css += siteCss;
      }
    }
    return css;
  }

  function isDomainWhitelisted(hostname, whitelist, tabId) {
    if (!hostname || !Array.isArray(whitelist) || whitelist.length === 0) {
      return false;
    }
    const now = Date.now();
    const normalized = hostname.replace(/^www\./, "").toLowerCase();
    return whitelist.some((entry) => {
      if (entry && typeof entry === "object") {
        if (entry.expiresAt && entry.expiresAt <= now) {
          return false;
        }
        if (entry.mode === "tab") {
          if (typeof entry.tabId !== "number" || tabId === null || entry.tabId !== tabId) {
            return false;
          }
        }
      }
      const raw = typeof entry === "string" ? entry : entry?.domain;
      const domain = String(raw || "").replace(/^www\./, "").toLowerCase();
      return domain && (normalized === domain || normalized.endsWith(`.${domain}`));
    });
  }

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

  function applyStyleTag(id, css, active) {
    const existing = document.getElementById(id);
    if (!active || !css) {
      if (existing) existing.remove();
      return;
    }
    if (existing) {
      if (existing.textContent !== css) existing.textContent = css;
      return;
    }
    const root = document.documentElement || document.head;
    if (!root) return;
    const style = document.createElement("style");
    style.id = id;
    style.textContent = css;
    root.appendChild(style);
  }

  function applySiteStyle(css) {
    applyStyleTag(SITE_STYLE_ID, css, currentShouldHide);
  }

  // =========================================================================
  // DynamicCosmeticCleaner: MutationObserver debounced + requestIdleCallback
  // =========================================================================
  const pendingRoots = new Set();
  let dynamicObserver = null;
  let debounceTimer = null;

  function collapseEmptyWrapper(el) {
    const parent = el?.parentElement;
    if (!parent || PROTECTED_WRAPPER_TAGS.has(parent.tagName)) return;
    if (parent.childElementCount > 2) return;
    if ((parent.textContent || "").trim().length > 0) return;
    const hasVisibleSibling = Array.from(parent.children).some((child) => {
      if (child === el) return false;
      const st = window.getComputedStyle(child);
      return st.display !== "none" && st.visibility !== "hidden";
    });
    if (!hasVisibleSibling) {
      parent.style.setProperty("display", "none", "important");
    }
  }

  function hideDynamicNode(el) {
    if (!el || el.nodeType !== 1) return;
    if (el.dataset && el.dataset.crystadHidden === "1") return;
    el.dataset.crystadHidden = "1";
    el.style.setProperty("display", "none", "important");
    el.style.setProperty("visibility", "hidden", "important");
    el.style.setProperty("height", "0", "important");
    el.style.setProperty("min-height", "0", "important");
    collapseEmptyWrapper(el);
  }

  function flushDynamicQueue() {
    debounceTimer = null;
    if (!currentShouldHide || pendingRoots.size === 0) {
      pendingRoots.clear();
      return;
    }
    const batch = Array.from(pendingRoots).slice(0, 120);
    pendingRoots.clear();

    const runBatch = () => {
      if (!currentShouldHide) return;
      for (const node of batch) {
        if (!node || !node.isConnected) continue;
        if (typeof node.matches === "function" && node.matches(DYNAMIC_AD_SELECTOR)) {
          hideDynamicNode(node);
        }
        if (typeof node.querySelectorAll === "function") {
          const nested = node.querySelectorAll(DYNAMIC_AD_SELECTOR);
          for (let i = 0; i < nested.length && i < 40; i++) {
            hideDynamicNode(nested[i]);
          }
        }
      }
    };

    if (typeof window.requestIdleCallback === "function") {
      window.requestIdleCallback(runBatch, { timeout: 250 });
    } else {
      setTimeout(runBatch, 50);
    }
  }

  function scheduleDynamicFlush() {
    if (debounceTimer !== null) return;
    debounceTimer = setTimeout(flushDynamicQueue, 180);
  }

  function startDynamicCleaner() {
    if (dynamicObserver || !currentShouldHide) return;
    const attach = () => {
      if (dynamicObserver || !currentShouldHide || !document.body) return;
      dynamicObserver = new MutationObserver((mutations) => {
        if (!currentShouldHide) return;
        for (const m of mutations) {
          for (const added of m.addedNodes) {
            if (added && added.nodeType === 1 && pendingRoots.size < 120) {
              pendingRoots.add(added);
            }
          }
        }
        if (pendingRoots.size > 0) {
          scheduleDynamicFlush();
        }
      });
      dynamicObserver.observe(document.body, { childList: true, subtree: true });
    };

    if (document.body) {
      attach();
    } else {
      document.addEventListener("DOMContentLoaded", attach, { once: true });
    }
  }

  function stopDynamicCleaner() {
    if (dynamicObserver) {
      dynamicObserver.disconnect();
      dynamicObserver = null;
    }
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    pendingRoots.clear();
  }

  function requestSiteCosmetic(forceRefresh = false) {
    if (!forceRefresh && siteCssCache !== null) {
      applySiteStyle(siteCssCache);
      return;
    }
    if ((!forceRefresh && siteCssRequested) || !location.hostname) return;
    siteCssRequested = true;
    chrome.runtime.sendMessage(
      { type: "GET_SITE_COSMETIC", hostname: location.hostname },
      (res) => {
        if (chrome.runtime.lastError) return;
        siteCssCache = res && res.ok && typeof res.css === "string" ? res.css : "";
        if (currentShouldHide) {
          applySiteStyle(siteCssCache);
        }
      }
    );
  }

  function applyCosmeticState(data, forceRefresh = false) {
    const repair = getRepairEntry(location.hostname, data.siteRepairs);
    const notPaused = data.enabled !== false && !isDomainWhitelisted(location.hostname, data.whitelist, currentTabId);
    const cosmeticPausedByRepair = Boolean(repair && repair.cosmeticOff);

    const shouldHide = notPaused && !cosmeticPausedByRepair && data.cosmeticEnabled !== false;
    const shouldHideAnnoyances = notPaused && !cosmeticPausedByRepair && data.annoyancesEnabled !== false;
    const shouldApplyCookieFallback =
      notPaused &&
      !cosmeticPausedByRepair &&
      !(repair && repair.cookiesOff) &&
      data.annoyancesEnabled !== false &&
      (data.cookieAutoRejectEnabled === false || cookieFallbackForced);

    currentShouldHide = shouldHide;
    currentAnnoyances = shouldHideAnnoyances;
    currentCookieFallback = shouldApplyCookieFallback;

    applyStyleTag(STYLE_ID, getCosmeticCssForHost(location.hostname), currentShouldHide);
    if (currentShouldHide) {
      requestSiteCosmetic(forceRefresh);
      startDynamicCleaner();
    } else {
      applyStyleTag(SITE_STYLE_ID, "", false);
      stopDynamicCleaner();
    }

    applyStyleTag(ANTI_ADBLOCK_STYLE_ID, ANTI_ADBLOCK_CSS, currentAnnoyances);
    applyStyleTag(COOKIE_FALLBACK_STYLE_ID, COOKIE_FALLBACK_CSS, currentCookieFallback);
  }

  function syncFromStorage(forceRefresh = false) {
    chrome.storage.local.get(
      ["enabled", "cosmeticEnabled", "annoyancesEnabled", "cookieAutoRejectEnabled", "whitelist", "siteRepairs"],
      (data) => {
        applyCosmeticState(data, forceRefresh);
      }
    );
  }

  syncFromStorage(false);

  window.addEventListener("crystad-cookie-fallback", () => {
    cookieFallbackForced = true;
    syncFromStorage(false);
  });

  chrome.runtime.sendMessage({ type: "GET_TAB_ID" }, (res) => {
    if (chrome.runtime.lastError) return;
    if (res && res.ok && typeof res.tabId === "number") {
      currentTabId = res.tabId;
      syncFromStorage(false);
    }
  });

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") return;
    const siteChanged = Boolean(changes.customCosmeticRules || changes.liveCosmeticSites);
    if (
      !changes.enabled &&
      !changes.cosmeticEnabled &&
      !changes.annoyancesEnabled &&
      !changes.cookieAutoRejectEnabled &&
      !changes.whitelist &&
      !changes.siteRepairs &&
      !siteChanged
    ) {
      return;
    }
    if (siteChanged) {
      siteCssCache = null;
      siteCssRequested = false;
    }

    syncFromStorage(siteChanged);
  });
})();
