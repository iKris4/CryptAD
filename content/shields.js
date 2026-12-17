/**
 * CrystAD — Escudos Activos en Página (ISOLATED world)
 * 1. Puente de configuración y alertas visuales para Anti-ClickFix (Shadow DOM).
 * 2. Detector heurístico bajo demanda (solo en hover) de botones de descarga falsos y capas invisibles.
 */

(() => {
  let shieldsConfig = {
    enabled: true,
    clipboardGuard: true,
    fakeButtonGuard: true,
    phishingGuard: true,
    streamingShield: true,
    popunderGuard: true,
    defuser: true,
    fingerprintGuard: true
  };
  let currentTabId = null;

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

  const TRUSTED_DOWNLOAD_HOSTS = new Set([
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "sourceforge.net",
    "mediafire.com",
    "mega.nz",
    "dropbox.com",
    "google.com",
    "googleusercontent.com",
    "cloudfront.net",
    "amazonaws.com",
    "microsoft.com",
    "apple.com",
    "mozilla.org",
    "archive.org"
  ]);

  const FAKE_CTA_REGEX =
    /\b(descargar|download|bajar ahora|descarga directa|direct download|start download|play now|ver ahora|continuar descarga|free download)\b/i;

  const SUSPICIOUS_PATH_REGEX =
    /(\/click|\/redirect|\/redir|\/out\/|\/go\/|aff_id=|subid=|clickid=|popunder|install_?manager)/i;

  function isDomainWhitelisted(hostname, whitelist, tabId) {
    if (!hostname || !Array.isArray(whitelist) || whitelist.length === 0) return false;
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

  function getRootDomain(hostname) {
    const parts = String(hostname || "")
      .toLowerCase()
      .replace(/^www\./, "")
      .split(".")
      .filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    return parts.slice(-2).join(".");
  }

  function syncConfigFromStorage() {
    chrome.storage.local.get(
      [
        "enabled",
        "clipboardGuardEnabled",
        "fakeButtonGuardEnabled",
        "phishingGuardEnabled",
        "streamingShieldEnabled",
        "defuserEnabled",
        "fingerprintGuardEnabled",
        "fingerprintMode",
        "emergingThreatGuardEnabled",
        "whitelist",
        "siteRepairs"
      ],
      (data) => {
        const paused = isDomainWhitelisted(location.hostname, data.whitelist, currentTabId);
        const repair = getRepairEntry(location.hostname, data.siteRepairs);
        const scriptletsPaused = Boolean(repair && repair.scriptletsOff);
        const active = data.enabled !== false && !paused;

        // En Modo Reparación, los escudos de seguridad (phishing, clickfix, botones falsos) permanecen activos.
        const securityActive = data.enabled !== false && (!paused || Boolean(repair));
        const fingerprintMode = data.fingerprintMode === "strict" ? "strict" : "standard";

        shieldsConfig = {
          enabled: active,
          clipboardGuard: securityActive && data.clipboardGuardEnabled !== false,
          fakeButtonGuard: securityActive && data.fakeButtonGuardEnabled !== false,
          phishingGuard: securityActive && data.phishingGuardEnabled !== false,
          streamingShield: active && !scriptletsPaused && data.streamingShieldEnabled !== false,
          popunderGuard: active && !scriptletsPaused,
          defuser: active && !scriptletsPaused && data.defuserEnabled !== false,
          fingerprintGuard: active && !scriptletsPaused && data.fingerprintGuardEnabled !== false,
          fingerprintMode,
          emergingThreatGuard: securityActive && data.emergingThreatGuardEnabled !== false
        };

        window.dispatchEvent(
          new CustomEvent("crystad-config", {
            detail: {
              enabled: active,
              clipboardGuard: shieldsConfig.clipboardGuard,
              streamingShield: shieldsConfig.streamingShield,
              popunderGuard: shieldsConfig.popunderGuard,
              defuser: shieldsConfig.defuser,
              fingerprintGuard: shieldsConfig.fingerprintGuard,
              fingerprintMode: shieldsConfig.fingerprintMode,
              emergingThreatGuard: shieldsConfig.emergingThreatGuard
            }
          })
        );

        if (!shieldsConfig.fakeButtonGuard) {
          hideHoverWarning();
        }
        if (!shieldsConfig.phishingGuard) {
          removePhishingBanner();
        } else {
          maybeRunPhishingCheck();
        }
      }
    );
  }

  chrome.runtime.sendMessage({ type: "GET_TAB_ID" }, (res) => {
    if (chrome.runtime.lastError) return;
    if (res && res.ok && typeof res.tabId === "number") {
      currentTabId = res.tabId;
      syncConfigFromStorage();
    }
  });

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") return;
    if (
      changes.enabled ||
      changes.clipboardGuardEnabled ||
      changes.fakeButtonGuardEnabled ||
      changes.phishingGuardEnabled ||
      changes.streamingShieldEnabled ||
      changes.defuserEnabled ||
      changes.fingerprintGuardEnabled ||
      changes.fingerprintMode ||
      changes.emergingThreatGuardEnabled ||
      changes.whitelist ||
      changes.siteRepairs
    ) {
      syncConfigFromStorage();
    }
  });

  // =========================================================================
  // 1. ALERTA VISUAL ANTI-CLICKFIX (SHADOW DOM AISLADO)
  // =========================================================================
  let toastHost = null;
  let toastTimer = null;

  function showClickFixToast(preview, fullText) {
    if (!document.documentElement) return;
    if (toastHost) toastHost.remove();
    if (toastTimer) clearTimeout(toastTimer);

    toastHost = document.createElement("div");
    toastHost.id = "crystad-toast-host";
    toastHost.style.cssText =
      "position:fixed;top:16px;right:16px;z-index:2147483647;max-width:360px;font-family:Inter,system-ui,sans-serif;";

    const shadow = toastHost.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .box {
          background: #0f172a;
          color: #f1f5f9;
          border: 1px solid rgba(239, 68, 68, 0.55);
          border-radius: 12px;
          padding: 14px 15px;
          box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
          font-size: 12.5px;
          line-height: 1.45;
        }
        .head {
          display: flex;
          align-items: center;
          gap: 8px;
          font-weight: 700;
          color: #fca5a5;
          margin-bottom: 6px;
        }
        .dot {
          width: 8px;
          height: 8px;
          border-radius: 50%;
          background: #ef4444;
          box-shadow: 0 0 8px #ef4444;
          flex-shrink: 0;
        }
        .desc {
          color: #cbd5e1;
          margin-bottom: 8px;
        }
        .code {
          background: rgba(0, 0, 0, 0.45);
          border: 1px solid rgba(255, 255, 255, 0.08);
          border-radius: 7px;
          padding: 7px 9px;
          font-family: ui-monospace, Consolas, monospace;
          font-size: 11px;
          color: #fda4af;
          word-break: break-all;
          margin-bottom: 10px;
        }
        .actions {
          display: flex;
          justify-content: flex-end;
          gap: 8px;
        }
        button {
          border-radius: 7px;
          padding: 5px 10px;
          font-size: 11.5px;
          font-weight: 600;
          cursor: pointer;
        }
        .btn-allow {
          background: transparent;
          border: 1px solid rgba(255, 255, 255, 0.16);
          color: #94a3b8;
        }
        .btn-allow:hover {
          color: #f1f5f9;
          border-color: rgba(255, 255, 255, 0.3);
        }
        .btn-close {
          background: #ef4444;
          border: none;
          color: #ffffff;
        }
      </style>
      <div class="box" role="alert">
        <div class="head"><span class="dot"></span>CrystAD bloqueó un intento de ClickFix</div>
        <div class="desc">Esta página intentó copiar silenciosamente un comando ejecutable a tu portapapeles:</div>
        <div class="code" id="preview"></div>
        <div class="actions">
          <button class="btn-allow" id="allow">Copiar de todos modos</button>
          <button class="btn-close" id="close">Mantener bloqueado</button>
        </div>
      </div>
    `;

    shadow.getElementById("preview").textContent = preview;
    shadow.getElementById("close").addEventListener("click", () => {
      toastHost?.remove();
      toastHost = null;
    });
    shadow.getElementById("allow").addEventListener("click", () => {
      window.dispatchEvent(
        new CustomEvent("crystad-clipboard-allow-once", {
          detail: { text: fullText }
        })
      );
      toastHost?.remove();
      toastHost = null;
    });

    document.documentElement.appendChild(toastHost);
    toastTimer = setTimeout(() => {
      toastHost?.remove();
      toastHost = null;
    }, 12000);
  }

  window.addEventListener("crystad-clipboard-blocked", (e) => {
    const preview = e.detail?.preview || "";
    const fullText = e.detail?.fullText || "";
    showClickFixToast(preview, fullText);
    chrome.runtime.sendMessage({
      type: "RECORD_SHIELD_EVENT",
      category: "clickfix",
      domain: location.hostname
    });
  });

  window.addEventListener("crystad-streaming-blocked", (e) => {
    chrome.runtime.sendMessage({
      type: "RECORD_SHIELD_EVENT",
      category: "streaming",
      domain: e.detail?.site || location.hostname
    });
  });

  window.addEventListener("crystad-popunder-blocked", (e) => {
    chrome.runtime.sendMessage({
      type: "RECORD_SHIELD_EVENT",
      category: "popunder",
      domain: e.detail?.host || location.hostname
    });
  });

  window.addEventListener("crystad-fingerprint-blocked", () => {
    chrome.runtime.sendMessage({
      type: "RECORD_SHIELD_EVENT",
      category: "fingerprint",
      domain: location.hostname
    });
  });

  window.addEventListener("crystad-miner-detected", (e) => {
    chrome.runtime.sendMessage({
      type: "RECORD_SHIELD_EVENT",
      category: "miner",
      domain: location.hostname,
      detail: e.detail?.kind || ""
    });
  });

  // =========================================================================
  // 2. DETECTOR VISUAL DE BOTONES FALSOS Y CAPAS INVISIBLES (SOLO EN HOVER)
  // =========================================================================
  const analysisCache = new WeakMap();
  let tooltipHost = null;
  let tooltipTextEl = null;
  let highlightedEl = null;
  let prevOutline = "";
  let prevOutlineOffset = "";

  function ensureTooltip() {
    if (tooltipHost && document.documentElement.contains(tooltipHost)) return;
    tooltipHost = document.createElement("div");
    tooltipHost.id = "crystad-hover-tip";
    tooltipHost.style.cssText =
      "position:fixed;top:0;left:0;z-index:2147483646;pointer-events:none;display:none;";
    const shadow = tooltipHost.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .tip {
          background: rgba(15, 23, 42, 0.96);
          color: #fecaca;
          border: 1px solid rgba(239, 68, 68, 0.65);
          border-radius: 8px;
          padding: 6px 10px;
          font-family: Inter, system-ui, sans-serif;
          font-size: 12px;
          font-weight: 600;
          box-shadow: 0 8px 24px rgba(0, 0, 0, 0.45);
          max-width: 320px;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
      </style>
      <div class="tip" id="msg"></div>
    `;
    tooltipTextEl = shadow.getElementById("msg");
    document.documentElement.appendChild(tooltipHost);
  }

  function showHoverWarning(el, message, clientX, clientY) {
    ensureTooltip();
    if (highlightedEl !== el) {
      clearHighlight();
      highlightedEl = el;
      prevOutline = el.style.outline;
      prevOutlineOffset = el.style.outlineOffset;
      el.style.outline = "2px dashed #ef4444";
      el.style.outlineOffset = "2px";
    }
    tooltipTextEl.textContent = message;
    tooltipHost.style.display = "block";
    const x = Math.min(window.innerWidth - 330, Math.max(10, clientX + 14));
    const y = Math.min(window.innerHeight - 44, Math.max(10, clientY - 36));
    tooltipHost.style.transform = `translate(${x}px, ${y}px)`;
  }

  function clearHighlight() {
    if (highlightedEl) {
      highlightedEl.style.outline = prevOutline;
      highlightedEl.style.outlineOffset = prevOutlineOffset;
      highlightedEl = null;
    }
  }

  function hideHoverWarning() {
    clearHighlight();
    if (tooltipHost) {
      tooltipHost.style.display = "none";
    }
  }

  function analyzeElement(target) {
    if (!target || !(target instanceof Element)) return null;

    // 2A. Verificar capa invisible superpuesta (clickjacking / anuncio transparente)
    const style = window.getComputedStyle(target);
    const zIndex = parseInt(style.zIndex, 10);
    if (
      (style.position === "fixed" || style.position === "absolute") &&
      !Number.isNaN(zIndex) &&
      zIndex >= 100
    ) {
      const rect = target.getBoundingClientRect();
      const isLarge = rect.width >= 200 && rect.height >= 150;
      const isClickable =
        target.tagName === "A" ||
        typeof target.onclick === "function" ||
        target.hasAttribute("onclick") ||
        style.cursor === "pointer";
      const opacity = parseFloat(style.opacity);
      const isTransparent =
        opacity < 0.15 ||
        (style.backgroundColor === "rgba(0, 0, 0, 0)" &&
          target.childElementCount === 0 &&
          target.textContent.trim().length === 0);

      if (isLarge && isClickable && isTransparent) {
        return {
          el: target,
          reason: "⚠ CrystAD: Capa invisible detectada (posible anuncio oculto)"
        };
      }
    }

    // 2B. Verificar botones/enlaces de descarga falsos
    const clickable = target.closest('a[href], button, [role="button"], [onclick]');
    if (!clickable) return null;

    if (analysisCache.has(clickable)) {
      return analysisCache.get(clickable);
    }

    let result = null;
    const label = (
      clickable.textContent ||
      clickable.getAttribute("aria-label") ||
      clickable.getAttribute("title") ||
      ""
    )
      .replace(/\s+/g, " ")
      .trim();

    if (label.length > 0 && label.length <= 60 && FAKE_CTA_REGEX.test(label)) {
      const pageRoot = getRootDomain(location.hostname);
      const href = clickable.getAttribute("href") || "";
      const onclickAttr = clickable.getAttribute("onclick") || "";

      if (href && /^https?:\/\//i.test(href)) {
        try {
          const destUrl = new URL(href);
          const destRoot = getRootDomain(destUrl.hostname);
          const isExternal = destRoot && destRoot !== pageRoot;
          const isTrusted = TRUSTED_DOWNLOAD_HOSTS.has(destRoot);

          if ((isExternal && !isTrusted) || SUSPICIOUS_PATH_REGEX.test(href)) {
            result = {
              el: clickable,
              reason: `⚠ Posible botón falso → redirige a ${destUrl.hostname}`
            };
          }
        } catch {
          // URL inválida
        }
      } else if (/window\.open\s*\(/i.test(onclickAttr)) {
        result = {
          el: clickable,
          reason: "⚠ Posible botón trampa (abre ventana emergente externa)"
        };
      }
    }

    analysisCache.set(clickable, result);
    return result;
  }

  document.addEventListener(
    "pointerover",
    (e) => {
      if (!shieldsConfig.fakeButtonGuard) return;
      const finding = analyzeElement(e.target);
      if (finding) {
        showHoverWarning(finding.el, finding.reason, e.clientX, e.clientY);
      } else if (highlightedEl && !highlightedEl.contains(e.target)) {
        hideHoverWarning();
      }
    },
    { passive: true }
  );

  document.addEventListener(
    "pointerout",
    (e) => {
      if (highlightedEl && (e.target === highlightedEl || !highlightedEl.contains(e.relatedTarget))) {
        hideHoverWarning();
      }
    },
    { passive: true }
  );

  // =========================================================================
  // 3. DETECTOR OFFLINE DE SUPLANTACIÓN (ANTI-TYPOSQUATTING / PHISHING)
  // =========================================================================
  const PROTECTED_BRANDS = [
    { label: "PayPal", token: "paypal", targets: ["paypal"], officialDomains: ["paypal.com", "paypal.me"] },
    { label: "Mercado Pago", token: "mercadopago", targets: ["mercadopago"], officialDomains: ["mercadopago.com", "mercadopago.com.co", "mercadopago.com.mx", "mercadopago.com.ar", "mercadopago.com.br", "mercadopago.cl", "mercadopago.com.pe"] },
    { label: "Mercado Libre", token: "mercadolibre", targets: ["mercadolibre", "mercadolivre"], officialDomains: ["mercadolibre.com", "mercadolibre.com.co", "mercadolibre.com.mx", "mercadolibre.com.ar", "mercadolibre.cl", "mercadolibre.com.pe", "mercadolivre.com.br"] },
    { label: "Bancolombia", token: "bancolombia", targets: ["bancolombia"], officialDomains: ["bancolombia.com", "grupobancolombia.com"] },
    { label: "Nequi", token: "nequi", targets: ["nequi"], officialDomains: ["nequi.com.co", "nequi.com"] },
    { label: "Davivienda", token: "davivienda", targets: ["davivienda"], officialDomains: ["davivienda.com"] },
    { label: "BBVA", token: "bbva", targets: ["bbva"], officialDomains: ["bbva.com", "bbva.es", "bbva.com.co", "bbva.mx", "bbva.com.ar"] },
    { label: "Santander", token: "santander", targets: ["santander", "bancosantander"], officialDomains: ["santander.com", "bancosantander.es", "santander.com.mx", "santander.com.ar", "santander.cl"] },
    { label: "Binance", token: "binance", targets: ["binance"], officialDomains: ["binance.com", "binance.us"] },
    { label: "Coinbase", token: "coinbase", targets: ["coinbase"], officialDomains: ["coinbase.com"] },
    { label: "Amazon", token: "amazon", targets: ["amazon"], officialDomains: ["amazon.com", "amazon.es", "amazon.com.mx", "amazon.com.br", "amazon.co.uk", "amzn.to"] },
    { label: "Google", token: "google", targets: ["google"], officialDomains: ["google.com", "google.es", "google.com.co", "google.com.mx", "google.com.ar", "google.com.br", "google.cl", "google.com.pe", "accounts.google.com"] },
    { label: "Microsoft", token: "microsoft", targets: ["microsoft"], officialDomains: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"] },
    { label: "Apple", token: "apple", targets: ["apple", "icloud"], officialDomains: ["apple.com", "icloud.com"] },
    { label: "Netflix", token: "netflix", targets: ["netflix"], officialDomains: ["netflix.com"] },
    { label: "Spotify", token: "spotify", targets: ["spotify"], officialDomains: ["spotify.com"] },
    { label: "Facebook", token: "facebook", targets: ["facebook"], officialDomains: ["facebook.com", "fb.com", "messenger.com"] },
    { label: "Instagram", token: "instagram", targets: ["instagram"], officialDomains: ["instagram.com"] },
    { label: "WhatsApp", token: "whatsapp", targets: ["whatsapp"], officialDomains: ["whatsapp.com"] },
    { label: "Discord", token: "discord", targets: ["discord"], officialDomains: ["discord.com", "discord.gg", "discordapp.com"] },
    { label: "Steam", token: "steam", targets: ["steam", "steamcommunity", "steampowered"], officialDomains: ["steampowered.com", "steamcommunity.com", "steamstatic.com"] },
    { label: "Roblox", token: "roblox", targets: ["roblox"], officialDomains: ["roblox.com"] },
    { label: "Epic Games", token: "epicgames", targets: ["epicgames"], officialDomains: ["epicgames.com"] },
    { label: "Twitch", token: "twitch", targets: ["twitch"], officialDomains: ["twitch.tv"] },
    { label: "GitHub", token: "github", targets: ["github"], officialDomains: ["github.com", "githubusercontent.com", "github.io"] },
    { label: "DHL", token: "dhl", targets: ["dhl"], officialDomains: ["dhl.com", "dhl.es"] },
    { label: "FedEx", token: "fedex", targets: ["fedex"], officialDomains: ["fedex.com"] },
    { label: "Correos", token: "correos", targets: ["correos"], officialDomains: ["correos.es", "correos.com"] },
    { label: "Servientrega", token: "servientrega", targets: ["servientrega"], officialDomains: ["servientrega.com"] }
  ];

  const MULTI_PART_TLDS = new Set([
    "com.co", "com.mx", "com.ar", "com.br", "com.pe", "com.ec",
    "com.ve", "com.uy", "com.py", "com.bo", "com.es", "co.uk",
    "org.uk", "com.au"
  ]);

  const LURE_WORDS = [
    "login", "secure", "seguro", "verify", "verificar", "cuenta",
    "account", "update", "soporte", "support", "ayuda", "pago",
    "pagos", "acceso", "oficial", "auth", "clave", "confirmar"
  ];

  const SAFE_ECOSYSTEM_DOMAINS = new Set([
    "streamlabs.com", "streamelements.com", "steamdb.info", "steamgriddb.com",
    "top.gg", "bots.gg", "npmjs.com", "github.dev", "twitchtracker.com", "sullygnome.com"
  ]);

  const HIGH_RISK_TLDS = new Set([
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "ru", "pw", "cc", "work", "cfd"
  ]);

  let phishingBannerHost = null;
  let phishingChecked = false;
  let phishingFindingCache = null;

  // Decodificador Punycode RFC 3492 + detección local de homográficos IDN
  const CONFUSABLE_CHAR_MAP = {
    // Cirílico
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043E": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0458": "j",
    "\u04CF": "l", "\u0501": "d", "\u051B": "q", "\u051D": "w", "\u0433": "r",
    "\u043A": "k", "\u043D": "h", "\u043C": "m", "\u0442": "t", "\u0432": "b",
    // Griego
    "\u03B1": "a", "\u03B2": "b", "\u03B5": "e", "\u03B9": "i", "\u03BA": "k",
    "\u03BC": "m", "\u03BD": "v", "\u03BF": "o", "\u03C1": "p", "\u03C2": "c",
    "\u03C4": "t", "\u03C5": "u", "\u03C7": "x", "\u03B7": "n",
    // Latino extendido / acentos comunes en homográficos
    "\u00E0": "a", "\u00E1": "a", "\u00E2": "a", "\u00E3": "a", "\u00E4": "a", "\u00E5": "a", "\u0105": "a",
    "\u00E8": "e", "\u00E9": "e", "\u00EA": "e", "\u00EB": "e", "\u0117": "e", "\u0119": "e",
    "\u00EC": "i", "\u00ED": "i", "\u00EE": "i", "\u00EF": "i", "\u0131": "i",
    "\u00F2": "o", "\u00F3": "o", "\u00F4": "o", "\u00F5": "o", "\u00F6": "o", "\u00F8": "o",
    "\u00F9": "u", "\u00FA": "u", "\u00FB": "u", "\u00FC": "u",
    "\u00F1": "n", "\u00E7": "c", "\u015B": "s", "\u017A": "z", "\u017C": "z", "\u0142": "l"
  };

  function decodePunycodeLabel(label) {
    if (!label || !label.startsWith("xn--")) return label;
    const input = label.slice(4);
    const base = 36;
    const tMin = 1;
    const tMax = 26;
    const skew = 38;
    const damp = 700;
    const initialBias = 72;
    const initialN = 128;

    let n = initialN;
    let i = 0;
    let bias = initialBias;
    const output = [];

    const delimIdx = input.lastIndexOf("-");
    const basicEnd = delimIdx > 0 ? delimIdx : 0;
    for (let j = 0; j < basicEnd; j++) {
      output.push(input.charCodeAt(j));
    }

    let idx = delimIdx > 0 ? delimIdx + 1 : 0;
    const adapt = (delta, numPoints, firstTime) => {
      let d = firstTime ? Math.floor(delta / damp) : delta >> 1;
      d += Math.floor(d / numPoints);
      let k = 0;
      while (d > ((base - tMin) * tMax) >> 1) {
        d = Math.floor(d / (base - tMin));
        k += base;
      }
      return k + Math.floor(((base - tMin + 1) * d) / (d + skew));
    };

    while (idx < input.length) {
      const oldi = i;
      let w = 1;
      for (let k = base; ; k += base) {
        if (idx >= input.length) return label;
        const cp = input.charCodeAt(idx++);
        let digit = -1;
        if (cp >= 48 && cp <= 57) digit = cp - 22;
        else if (cp >= 65 && cp <= 90) digit = cp - 65;
        else if (cp >= 97 && cp <= 122) digit = cp - 97;
        else return label;

        i += digit * w;
        const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
        if (digit < t) break;
        w *= base - t;
      }
      const outLen = output.length + 1;
      bias = adapt(i - oldi, outLen, oldi === 0);
      n += Math.floor(i / outLen);
      i %= outLen;
      if (n > 0x10ffff) return label;
      output.splice(i, 0, n);
      i++;
    }

    try {
      return String.fromCodePoint(...output);
    } catch {
      return label;
    }
  }

  function decodeIdnHostname(hostname) {
    return String(hostname || "")
      .split(".")
      .map((part) => (part.startsWith("xn--") ? decodePunycodeLabel(part) : part))
      .join(".");
  }

  function hasSuspiciousNonLatinScript(decodedLabel) {
    let hasLatin = false;
    let hasCyrillicOrGreek = false;
    for (const ch of decodedLabel) {
      const code = ch.codePointAt(0) || 0;
      if ((code >= 0x41 && code <= 0x5A) || (code >= 0x61 && code <= 0x7A)) {
        hasLatin = true;
      } else if ((code >= 0x0400 && code <= 0x052F) || (code >= 0x0370 && code <= 0x03FF)) {
        hasCyrillicOrGreek = true;
      }
    }
    return hasCyrillicOrGreek && hasLatin;
  }

  function toConfusableSkeleton(str) {
    let out = "";
    for (const ch of String(str || "").toLowerCase()) {
      out += CONFUSABLE_CHAR_MAP[ch] || ch;
    }
    return out;
  }

  function normalizeLookalikes(str, oneAsI = false) {
    return String(str || "")
      .toLowerCase()
      .replace(/0/g, "o")
      .replace(/1/g, oneAsI ? "i" : "l")
      .replace(/3/g, "e")
      .replace(/4/g, "a")
      .replace(/5/g, "s")
      .replace(/7/g, "t")
      .replace(/rn/g, "m")
      .replace(/vv/g, "w");
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    const alen = a.length;
    const blen = b.length;
    if (alen === 0) return blen;
    if (blen === 0) return alen;

    const prev = new Array(blen + 1);
    const curr = new Array(blen + 1);
    for (let j = 0; j <= blen; j++) prev[j] = j;

    for (let i = 1; i <= alen; i++) {
      curr[0] = i;
      const ca = a.charCodeAt(i - 1);
      for (let j = 1; j <= blen; j++) {
        const cost = ca === b.charCodeAt(j - 1) ? 0 : 1;
        curr[j] = Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost);
      }
      for (let j = 0; j <= blen; j++) prev[j] = curr[j];
    }
    return prev[blen];
  }

  function isOfficialBrandHost(hostname) {
    for (const safeDom of SAFE_ECOSYSTEM_DOMAINS) {
      if (hostname === safeDom || hostname.endsWith(`.${safeDom}`)) {
        return true;
      }
    }
    for (const brand of PROTECTED_BRANDS) {
      for (const official of brand.officialDomains) {
        if (hostname === official || hostname.endsWith(`.${official}`)) {
          return true;
        }
      }
    }
    return false;
  }

  function detectPhishingImpersonation(rawHostname) {
    const hostname = String(rawHostname || "").replace(/^www\./, "").toLowerCase();
    if (!hostname || hostname === "localhost" || !hostname.includes(".")) return null;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":")) return null;
    if (isOfficialBrandHost(hostname)) return null;

    const parts = hostname.split(".").filter(Boolean);
    if (parts.length < 2) return null;

    let sldIndex = parts.length - 2;
    if (parts.length >= 3) {
      const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
      if (MULTI_PART_TLDS.has(lastTwo)) {
        sldIndex = parts.length - 3;
      }
    }

    const rawSld = parts[sldIndex] || "";
    const isPunycodeHost = parts.some((p) => p.startsWith("xn--"));
    const decodedHost = isPunycodeHost ? decodeIdnHostname(hostname) : hostname;
    const decodedParts = decodedHost.split(".").filter(Boolean);
    const decodedSld = decodedParts[sldIndex] || rawSld;
    const skeletonSld = toConfusableSkeleton(decodedSld);

    const tld = parts[parts.length - 1] || "";
    const subParts = decodedParts.slice(0, sldIndex);

    const sldNormL = normalizeLookalikes(skeletonSld, false).replace(/-/g, "");
    const sldNormI = normalizeLookalikes(skeletonSld, true).replace(/-/g, "");
    const hasLureInSld = LURE_WORDS.some((w) => sldNormL.includes(w) || sldNormI.includes(w));
    const isSuspiciousBase = hasLureInSld || HIGH_RISK_TLDS.has(tld) || rawSld.includes("-");

    if (isPunycodeHost && hasSuspiciousNonLatinScript(decodedSld)) {
      const matchedBrand =
        PROTECTED_BRANDS.find((b) =>
          b.targets.some((t) => sldNormL.includes(t) || sldNormI.includes(t) || levenshtein(sldNormL, t) <= 1)
        ) || { label: "marca protegida", officialDomains: [decodedHost] };
      return {
        brand: matchedBrand,
        isHomograph: true,
        decodedHost,
        reason: `Ataque homográfico (Punycode/IDN con mezcla de alfabetos: "${decodedHost}")`
      };
    }

    for (const brand of PROTECTED_BRANDS) {
      // 1. Suplantación en subdominio (ej: paypal.verify-login.xyz)
      if (brand.token.length >= 5 && subParts.length > 0) {
        for (const sub of subParts) {
          const subSkel = toConfusableSkeleton(sub);
          const subL = normalizeLookalikes(subSkel, false).replace(/-/g, "");
          const subI = normalizeLookalikes(subSkel, true).replace(/-/g, "");
          const hasLureInSub = LURE_WORDS.some((w) => subL.includes(w) || subI.includes(w));
          if ((subL.includes(brand.token) || subI.includes(brand.token)) && (isSuspiciousBase || hasLureInSub)) {
            return {
              brand,
              isHomograph: isPunycodeHost,
              decodedHost: isPunycodeHost ? decodedHost : null,
              reason: `Usa "${brand.label}" en el subdominio de un dominio ajeno`
            };
          }
        }
      }

      // 2. Marca + palabra anzuelo en el dominio principal (ej: bancolombia-seguro.com)
      if (brand.token.length >= 5 && hasLureInSld) {
        if (sldNormL.includes(brand.token) || sldNormI.includes(brand.token)) {
          return {
            brand,
            isHomograph: isPunycodeHost,
            decodedHost: isPunycodeHost ? decodedHost : null,
            reason: `Combina "${brand.label}" con términos típicos de phishing`
          };
        }
      }

      // 3. Typosquatting o homográfico Unicode/Punycode (ej: paypa1.com, xn--pple-43d.com)
      for (const target of brand.targets) {
        if (sldNormL === target || sldNormI === target) {
          return {
            brand,
            isHomograph: isPunycodeHost,
            decodedHost: isPunycodeHost ? decodedHost : null,
            reason: isPunycodeHost
              ? `Ataque homográfico Punycode ("${decodedHost}") que imita a ${brand.label}`
              : `Imita visualmente el dominio oficial de ${brand.label}`
          };
        }

        if (target.length >= 6 || (isPunycodeHost && target.length >= 4)) {
          const maxDist = isPunycodeHost ? 1 : target.length >= 8 ? 2 : 1;
          if (Math.abs(sldNormL.length - target.length) <= maxDist) {
            const dist = Math.min(
              levenshtein(sldNormL, target),
              levenshtein(sldNormI, target)
            );
            if (dist <= maxDist) {
              return {
                brand,
                isHomograph: isPunycodeHost,
                decodedHost: isPunycodeHost ? decodedHost : null,
                reason: isPunycodeHost
                  ? `Ataque homográfico Punycode ("${decodedHost}") casi idéntico a ${brand.label}`
                  : `Dominio casi idéntico al sitio oficial de ${brand.label}`
              };
            }
          }
        }
      }
    }

    return null;
  }

  function removePhishingBanner() {
    if (phishingBannerHost) {
      phishingBannerHost.remove();
      phishingBannerHost = null;
    }
  }

  function showPhishingBanner(finding) {
    if (!document.documentElement || phishingBannerHost) return;

    const host = location.hostname;
    const official = finding.brand.officialDomains[0];

    phishingBannerHost = document.createElement("div");
    phishingBannerHost.id = "crystad-phishing-banner";
    phishingBannerHost.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;background:rgba(6,8,15,0.96);backdrop-filter:blur(8px);display:flex;align-items:center;justify-content:center;padding:16px;font-family:Inter,system-ui,sans-serif;";

    const shadow = phishingBannerHost.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .banner {
          width: min(500px, 100%);
          background: #140f17;
          color: #f8fafc;
          border: 1.5px solid rgba(239, 68, 68, 0.72);
          border-radius: 16px;
          padding: 20px;
          box-shadow: 0 24px 60px rgba(0, 0, 0, 0.78);
          font-size: 13px;
          line-height: 1.5;
        }
        .head {
          display: flex;
          align-items: center;
          gap: 10px;
          font-weight: 700;
          font-size: 15px;
          color: #fca5a5;
          margin-bottom: 8px;
        }
        .dot {
          width: 10px;
          height: 10px;
          border-radius: 50%;
          background: #ef4444;
          box-shadow: 0 0 12px #ef4444;
          flex-shrink: 0;
        }
        .body {
          color: #cbd5e1;
          margin-bottom: 12px;
        }
        .meta {
          background: rgba(0, 0, 0, 0.45);
          border: 1px solid rgba(255, 255, 255, 0.08);
          border-radius: 10px;
          padding: 10px 12px;
          font-size: 12px;
          color: #e2e8f0;
          margin-bottom: 14px;
          display: flex;
          flex-direction: column;
          gap: 4px;
          word-break: break-all;
        }
        .meta b { color: #ffffff; }
        .official { color: #6ee7b7; font-weight: 600; }
        .decoded { color: #fde68a; font-weight: 600; }
        .actions {
          display: flex;
          justify-content: flex-end;
          gap: 8px;
          flex-wrap: wrap;
        }
        button {
          border-radius: 8px;
          padding: 8px 14px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
        }
        .btn-risk {
          background: transparent;
          border: 1px solid rgba(255, 255, 255, 0.18);
          color: #94a3b8;
        }
        .btn-risk:hover { color: #f8fafc; border-color: rgba(255, 255, 255, 0.35); }
        .btn-leave {
          background: #ef4444;
          border: none;
          color: #ffffff;
        }
        .btn-leave:hover { background: #dc2626; }
      </style>
      <div class="banner" role="alertdialog" aria-modal="true">
        <div class="head"><span class="dot"></span>Sitio peligroso bloqueado antes de cargar</div>
        <div class="body" id="reason"></div>
        <div class="meta">
          <div>Dirección actual: <b id="cur-host"></b></div>
          <div id="decoded-row" hidden>Dominio real decodificado (IDN): <span class="decoded" id="decoded-host"></span></div>
          <div>Sitio oficial de <span id="brand-name"></span>: <span class="official" id="official-host"></span></div>
        </div>
        <div class="actions">
          <button class="btn-risk" id="btn-continue" type="button">Continuar bajo mi riesgo</button>
          <button class="btn-leave" id="btn-leave" type="button">Salir de forma segura</button>
        </div>
      </div>
    `;

    shadow.getElementById("reason").textContent =
      `${finding.reason}. CrystAD detuvo la visualización para proteger tus credenciales.`;
    shadow.getElementById("cur-host").textContent = host;
    if (finding.decodedHost && finding.decodedHost !== host) {
      shadow.getElementById("decoded-row").hidden = false;
      shadow.getElementById("decoded-host").textContent = finding.decodedHost;
    }
    shadow.getElementById("brand-name").textContent = finding.brand.label;
    shadow.getElementById("official-host").textContent = official;

    shadow.getElementById("btn-leave").addEventListener("click", () => {
      if (history.length > 1) {
        history.back();
      } else {
        location.replace("about:blank");
      }
    });

    shadow.getElementById("btn-continue").addEventListener("click", () => {
      try {
        sessionStorage.setItem(`crystad_phishing_dismissed_${host}`, "1");
      } catch {
        // Ignorar si sessionStorage está restringido
      }
      removePhishingBanner();
    });

    document.documentElement.appendChild(phishingBannerHost);
  }

  function maybeRunPhishingCheck() {
    if (phishingChecked || !shieldsConfig.phishingGuard) return;

    const host = location.hostname;
    try {
      if (sessionStorage.getItem(`crystad_phishing_dismissed_${host}`) === "1") {
        phishingChecked = true;
        return;
      }
    } catch {
      // Ignorar si sessionStorage no está disponible
    }

    const finding = phishingFindingCache || detectPhishingImpersonation(host);
    phishingChecked = true;
    if (!finding) return;

    const renderBanner = () => {
      if (!shieldsConfig.phishingGuard) return;
      showPhishingBanner(finding);
      chrome.runtime.sendMessage({
        type: "RECORD_SHIELD_EVENT",
        category: "phishing",
        domain: host
      });
    };

    if (document.documentElement) {
      renderBanner();
    } else {
      document.addEventListener("DOMContentLoaded", renderBanner, { once: true });
    }
  }

  // Evaluación síncrona inmediata en document_start antes de cargar contenido
  (() => {
    const host = location.hostname;
    let dismissed = false;
    try {
      dismissed = sessionStorage.getItem(`crystad_phishing_dismissed_${host}`) === "1";
    } catch {
      dismissed = false;
    }
    if (!dismissed) {
      phishingFindingCache = detectPhishingImpersonation(host);
      if (phishingFindingCache) {
        maybeRunPhishingCheck();
      }
    }
  })();

  syncConfigFromStorage();

  // =========================================================================
  // 4. SELECTOR VISUAL DE ELEMENTOS (ELEMENT PICKER EN SHADOW DOM)
  // =========================================================================
  let pickerActive = false;
  let pickerLocked = false;
  let pickerHost = null;
  let pickerBox = null;
  let pickerBar = null;
  let pickerSelInput = null;
  let pickerTargetEl = null;

  function isObfuscatedClass(cls) {
    return /^(?:Layout-sc-|Sc[A-Z]|css-[a-z0-9]{5,}|[a-z]{1,2}[A-Z0-9]{5,})/.test(cls);
  }

  function escapeCssIdent(str) {
    if (typeof CSS !== "undefined" && typeof CSS.escape === "function") {
      return CSS.escape(str);
    }
    return String(str).replace(/([^a-zA-Z0-9_-])/g, "\\$1");
  }

  function buildCssSelector(el) {
    if (!el || el.nodeType !== 1) return "";
    if (el.id && !/^\d/.test(el.id)) {
      return `#${escapeCssIdent(el.id)}`;
    }
    for (const attr of ["data-a-target", "data-test-selector", "data-testid"]) {
      const val = el.getAttribute(attr);
      if (val && val.length <= 80 && !val.includes('"')) {
        return `[${attr}="${val}"]`;
      }
    }

    const parts = [];
    let cur = el;
    for (let depth = 0; depth < 4 && cur && cur.nodeType === 1 && cur !== document.documentElement; depth++) {
      let seg = cur.tagName.toLowerCase();
      if (cur.id && !/^\d/.test(cur.id)) {
        parts.unshift(`#${escapeCssIdent(cur.id)}`);
        break;
      }
      const stableClasses = Array.from(cur.classList || []).filter(
        (c) => c && c.length <= 40 && !isObfuscatedClass(c)
      );
      if (stableClasses.length > 0) {
        seg += `.${stableClasses.slice(0, 2).map(escapeCssIdent).join(".")}`;
      } else if (cur.parentElement) {
        const siblings = Array.from(cur.parentElement.children).filter(
          (child) => child.tagName === cur.tagName
        );
        if (siblings.length > 1) {
          seg += `:nth-of-type(${siblings.indexOf(cur) + 1})`;
        }
      }
      parts.unshift(seg);
      cur = cur.parentElement;
    }
    return parts.join(" > ");
  }

  function updatePickerOverlay(el) {
    if (!pickerBox || !el || el.nodeType !== 1) return;
    const rect = el.getBoundingClientRect();
    pickerBox.style.display = "block";
    pickerBox.style.top = `${Math.max(0, rect.top)}px`;
    pickerBox.style.left = `${Math.max(0, rect.left)}px`;
    pickerBox.style.width = `${Math.max(0, rect.width)}px`;
    pickerBox.style.height = `${Math.max(0, rect.height)}px`;
  }

  function stopElementPicker() {
    if (!pickerActive) return;
    pickerActive = false;
    pickerLocked = false;
    pickerTargetEl = null;
    document.removeEventListener("mousemove", onPickerMove, true);
    document.removeEventListener("click", onPickerClick, true);
    document.removeEventListener("keydown", onPickerKey, true);
    if (pickerHost) {
      pickerHost.remove();
      pickerHost = null;
    }
    pickerBox = null;
    pickerBar = null;
    pickerSelInput = null;
  }

  function selectPickerTarget(el) {
    if (!el || el.nodeType !== 1 || el === document.documentElement || el === document.body) return;
    pickerTargetEl = el;
    updatePickerOverlay(el);
    if (pickerSelInput) {
      pickerSelInput.value = buildCssSelector(el);
    }
  }

  function onPickerMove(e) {
    if (!pickerActive || pickerLocked) return;
    const target = document.elementFromPoint(e.clientX, e.clientY);
    if (!target || target === pickerHost || pickerHost?.contains(target)) return;
    if (target === document.documentElement || target === document.body) return;
    pickerTargetEl = target;
    updatePickerOverlay(target);
  }

  function onPickerClick(e) {
    if (!pickerActive) return;
    if (e.target === pickerHost || pickerHost?.contains(e.target)) return;
    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    if (!pickerTargetEl) {
      const target = document.elementFromPoint(e.clientX, e.clientY);
      if (target && target !== pickerHost) pickerTargetEl = target;
    }
    if (!pickerTargetEl) return;

    pickerLocked = true;
    selectPickerTarget(pickerTargetEl);
    if (pickerBar) {
      pickerBar.hidden = false;
    }
  }

  function onPickerKey(e) {
    if (e.key === "Escape") {
      e.preventDefault();
      stopElementPicker();
    }
  }

  let zapUndoHistory = [];
  let zapUndoToastHost = null;
  let zapUndoToastTimer = null;

  function undoLastElementHide(expectedSelector = null) {
    const idx = expectedSelector
      ? zapUndoHistory.findIndex((item) => item.selector === expectedSelector)
      : zapUndoHistory.length - 1;
    if (idx >= 0) {
      const entry = zapUndoHistory.splice(idx, 1)[0];
      if (entry.el && entry.el.isConnected) {
        if (entry.prevDisplay) {
          entry.el.style.setProperty("display", entry.prevDisplay, entry.prevPriority || "");
        } else {
          entry.el.style.removeProperty("display");
        }
      }
    }
    if (zapUndoToastHost) {
      zapUndoToastHost.remove();
      zapUndoToastHost = null;
    }
    if (zapUndoToastTimer) {
      clearTimeout(zapUndoToastTimer);
      zapUndoToastTimer = null;
    }
  }

  function showZapUndoToast(selector) {
    if (!document.documentElement) return;
    if (zapUndoToastHost) zapUndoToastHost.remove();
    if (zapUndoToastTimer) clearTimeout(zapUndoToastTimer);

    zapUndoToastHost = document.createElement("div");
    zapUndoToastHost.id = "crystad-zap-undo-host";
    zapUndoToastHost.style.cssText =
      "position:fixed;bottom:18px;right:18px;z-index:2147483647;font-family:Inter,system-ui,sans-serif;";

    const shadow = zapUndoToastHost.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .toast {
          display: flex;
          align-items: center;
          gap: 10px;
          background: #0f172a;
          color: #f8fafc;
          border: 1px solid rgba(6, 182, 212, 0.5);
          border-radius: 10px;
          padding: 9px 12px;
          box-shadow: 0 14px 36px rgba(0, 0, 0, 0.55);
          font-size: 12px;
        }
        button {
          border-radius: 6px;
          padding: 4px 9px;
          font-size: 11.5px;
          font-weight: 600;
          cursor: pointer;
          border: none;
          background: #06b6d4;
          color: #082f49;
        }
        button:hover { background: #22d3ee; }
      </style>
      <div class="toast" role="status">
        <span>Elemento ocultado en este sitio</span>
        <button type="button" id="btn-undo">Deshacer</button>
      </div>
    `;

    shadow.getElementById("btn-undo").addEventListener("click", () => {
      undoLastElementHide(selector);
      chrome.runtime.sendMessage({
        type: "REMOVE_CUSTOM_COSMETIC",
        domain: location.hostname,
        selector
      });
    });

    document.documentElement.appendChild(zapUndoToastHost);
    zapUndoToastTimer = setTimeout(() => {
      zapUndoToastHost?.remove();
      zapUndoToastHost = null;
      zapUndoToastTimer = null;
    }, 8000);
  }

  function startElementPicker() {
    if (!document.documentElement) return;
    stopElementPicker();
    pickerActive = true;
    pickerLocked = false;

    pickerHost = document.createElement("div");
    pickerHost.id = "crystad-picker-host";
    pickerHost.style.cssText =
      "position:fixed;inset:0;z-index:2147483647;pointer-events:none;font-family:Inter,system-ui,sans-serif;";

    const shadow = pickerHost.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .hl {
          position: fixed;
          display: none;
          border: 2px solid #06b6d4;
          background: rgba(6, 182, 212, 0.22);
          border-radius: 4px;
          box-sizing: border-box;
          pointer-events: none;
        }
        .bar {
          position: fixed;
          bottom: 18px;
          left: 50%;
          transform: translateX(-50%);
          background: #0f172a;
          color: #f8fafc;
          border: 1px solid rgba(6, 182, 212, 0.55);
          border-radius: 12px;
          padding: 12px 14px;
          box-shadow: 0 18px 42px rgba(0, 0, 0, 0.65);
          width: min(560px, calc(100vw - 24px));
          pointer-events: auto;
          display: flex;
          flex-direction: column;
          gap: 9px;
          font-size: 12.5px;
        }
        .bar[hidden] { display: none; }
        .title {
          font-weight: 700;
          color: #67e8f9;
          display: flex;
          justify-content: space-between;
          align-items: center;
        }
        .hint {
          color: #94a3b8;
          font-size: 11.5px;
          font-weight: 400;
        }
        input {
          width: 100%;
          box-sizing: border-box;
          background: #020617;
          color: #e2e8f0;
          border: 1px solid rgba(255, 255, 255, 0.14);
          border-radius: 8px;
          padding: 7px 10px;
          font-family: ui-monospace, Consolas, monospace;
          font-size: 11.5px;
        }
        .actions {
          display: flex;
          justify-content: flex-end;
          gap: 8px;
          flex-wrap: wrap;
        }
        button {
          border-radius: 8px;
          padding: 6px 12px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
        }
        .btn-sec {
          background: transparent;
          border: 1px solid rgba(255, 255, 255, 0.18);
          color: #cbd5e1;
        }
        .btn-sec:hover { border-color: rgba(255, 255, 255, 0.4); color: #fff; }
        .btn-pri {
          background: #06b6d4;
          border: none;
          color: #082f49;
        }
        .btn-pri:hover { background: #22d3ee; }
      </style>
      <div class="hl" id="hl"></div>
      <div class="bar" id="bar" hidden>
        <div class="title">
          <span>Selector Visual — CrystAD</span>
          <span class="hint">ESC para cancelar</span>
        </div>
        <input type="text" id="sel" aria-label="Selector CSS" />
        <div class="actions">
          <button type="button" class="btn-sec" id="btn-parent">Subir nivel</button>
          <button type="button" class="btn-sec" id="btn-cancel">Cancelar</button>
          <button type="button" class="btn-pri" id="btn-hide">Ocultar elemento</button>
        </div>
      </div>
    `;

    pickerBox = shadow.getElementById("hl");
    pickerBar = shadow.getElementById("bar");
    pickerSelInput = shadow.getElementById("sel");

    shadow.getElementById("btn-parent").addEventListener("click", () => {
      if (pickerTargetEl?.parentElement && pickerTargetEl.parentElement !== document.body) {
        selectPickerTarget(pickerTargetEl.parentElement);
      }
    });

    shadow.getElementById("btn-cancel").addEventListener("click", stopElementPicker);

    shadow.getElementById("btn-hide").addEventListener("click", () => {
      const selector = pickerSelInput?.value?.trim();
      if (!selector) return;
      if (pickerTargetEl) {
        zapUndoHistory.push({
          el: pickerTargetEl,
          prevDisplay: pickerTargetEl.style.getPropertyValue("display"),
          prevPriority: pickerTargetEl.style.getPropertyPriority("display"),
          selector
        });
        if (zapUndoHistory.length > 10) {
          zapUndoHistory.shift();
        }
        pickerTargetEl.style.setProperty("display", "none", "important");
      }
      chrome.runtime.sendMessage({
        type: "ADD_CUSTOM_COSMETIC",
        domain: location.hostname,
        selector
      });
      stopElementPicker();
      showZapUndoToast(selector);
    });

    document.documentElement.appendChild(pickerHost);
    document.addEventListener("mousemove", onPickerMove, true);
    document.addEventListener("click", onPickerClick, true);
    document.addEventListener("keydown", onPickerKey, true);
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg && msg.type === "START_ELEMENT_PICKER") {
      startElementPicker();
      sendResponse({ ok: true });
      return true;
    }
    if (msg && msg.type === "UNDO_ELEMENT_HIDE") {
      undoLastElementHide(msg.selector || null);
      sendResponse({ ok: true });
      return true;
    }
    return false;
  });
})();
