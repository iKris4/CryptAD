/**
 * CrystAD — Escudo Anti-Popunder y Proxy First-Party (MAIN world)
 * 1. Bloquea scripts inyectados dinámicamente con firma de proxy anti-adblock o cargadores de banners.
 * 2. Intercepta fetch/XHR hacia prefijos data-origin y hosts bloqueados con sobrecarga mínima.
 * 3. Bloquea popunders (window.open) dirigidos a redireccionadores conocidos o disparados sin clic intencional.
 */

(() => {
  let guardActive = true;
  let lastIntentionalClickAt = 0;
  let lastUserGestureAt = 0;
  let domLoaded = document.readyState !== "loading";

  const INTERACTIVE_SELECTOR =
    'a[href], button, input, select, textarea, summary, label, [role="button"]';

  const AD_LOADER_URL_PATTERNS = [
    /\/wp-json\/adbuho\//i,
    /instant-gaming\.com\/api\/banner\//i
  ];

  const blockedOriginPrefixes = new Set();

  const blockedPopHosts = new Set([
    "bullco.co",
    "popunderjs.com",
    "betteradsystem.com",
    "dtscout.com",
    "go2cloud.org",
    "trackvoluum.com",
    "adsco.re",
    "cpx.to"
  ]);

  function normalizeHost(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return "";
    try {
      return new URL(rawUrl, location.href).hostname.replace(/^www\./, "").toLowerCase();
    } catch {
      return "";
    }
  }

  function isBlockedPopHost(host) {
    if (!host) return false;
    for (const blocked of blockedPopHosts) {
      if (host === blocked || host.endsWith(`.${blocked}`)) {
        return true;
      }
    }
    return false;
  }

  function registerProxyScript(scriptEl) {
    if (!scriptEl || typeof scriptEl.getAttribute !== "function") return;

    const directUrl = scriptEl.getAttribute("data-direct");
    const host = normalizeHost(directUrl);
    if (host && host !== location.hostname.replace(/^www\./, "").toLowerCase()) {
      blockedPopHosts.add(host);
    }

    const rawOrigin = scriptEl.getAttribute("data-origin");
    if (rawOrigin) {
      try {
        const parsed = new URL(rawOrigin, location.href);
        if (parsed.pathname && parsed.pathname.length > 1) {
          const prefix = (parsed.origin + parsed.pathname).replace(/\/+$/, "");
          blockedOriginPrefixes.add(prefix);
        }
      } catch {
        // Ignorar data-origin mal formado
      }
    }
  }

  function scanProxyScripts() {
    try {
      const scripts = document.querySelectorAll("script[data-origin][data-direct]");
      for (const scriptEl of scripts) {
        registerProxyScript(scriptEl);
      }
    } catch {
      // Ignorar errores si el DOM aún no está disponible
    }
  }

  function ensureScanned() {
    if (!domLoaded) {
      scanProxyScripts();
    }
  }

  function isBlockedProxyUrl(rawUrl) {
    if (!rawUrl || (blockedOriginPrefixes.size === 0 && blockedPopHosts.size === 0)) {
      return false;
    }

    let parsed = null;
    try {
      parsed = new URL(rawUrl, location.href);
    } catch {
      return false;
    }

    if (blockedOriginPrefixes.size > 0) {
      const href = parsed.href;
      for (const prefix of blockedOriginPrefixes) {
        if (
          href === prefix ||
          href.startsWith(`${prefix}/`) ||
          href.startsWith(`${prefix}?`)
        ) {
          return true;
        }
      }
    }

    const host = parsed.hostname.replace(/^www\./, "").toLowerCase();
    return isBlockedPopHost(host);
  }

  function reportPopunderBlocked(host) {
    window.dispatchEvent(
      new CustomEvent("crystad-popunder-blocked", {
        detail: { host: host || location.hostname }
      })
    );
  }

  function isBlockedElementNode(node) {
    if (!node || node.nodeType !== 1) return false;

    const tag = node.tagName;
    if (tag === "SCRIPT") {
      if (node.hasAttribute("data-origin") && node.hasAttribute("data-direct")) {
        registerProxyScript(node);
        reportPopunderBlocked(normalizeHost(node.getAttribute("data-direct")));
        return true;
      }

      const src = node.src || node.getAttribute("src") || "";
      if (src && AD_LOADER_URL_PATTERNS.some((rx) => rx.test(src))) {
        reportPopunderBlocked(normalizeHost(src));
        return true;
      }
    }

    if (
      blockedOriginPrefixes.size > 0 &&
      (tag === "SCRIPT" || tag === "IFRAME" || tag === "IMG")
    ) {
      const src = node.src || node.getAttribute("src") || "";
      if (src && isBlockedProxyUrl(src)) {
        reportPopunderBlocked(normalizeHost(src));
        return true;
      }
    }

    return false;
  }

  function isIntentionalTarget(target) {
    if (!target) return false;
    const el = target.nodeType === 1 ? target : target.parentElement;
    if (!el || typeof el.closest !== "function") return false;
    return Boolean(el.closest(INTERACTIVE_SELECTOR));
  }

  window.addEventListener("crystad-config", (e) => {
    if (!e.detail) return;
    if (typeof e.detail.popunderGuard === "boolean") {
      guardActive = e.detail.popunderGuard;
    } else if (typeof e.detail.enabled === "boolean") {
      guardActive = e.detail.enabled;
    }
  });

  function onUserGesture(e) {
    if (!e.isTrusted) return;
    const now = Date.now();
    lastUserGestureAt = now;
    if (isIntentionalTarget(e.target)) {
      lastIntentionalClickAt = now;
    }
  }

  function onUserKeydown(e) {
    if (!e.isTrusted) return;
    if (e.key === "Enter" || e.key === " ") {
      lastUserGestureAt = Date.now();
    }
  }

  window.addEventListener("pointerdown", onUserGesture, true);
  window.addEventListener("click", onUserGesture, true);
  window.addEventListener("keydown", onUserKeydown, true);

  if (document.readyState === "loading") {
    document.addEventListener(
      "DOMContentLoaded",
      () => {
        domLoaded = true;
        scanProxyScripts();
      },
      { once: true }
    );
  } else {
    scanProxyScripts();
  }

  // 1. Interceptar Node.prototype.appendChild y insertBefore
  try {
    const origAppendChild = Node.prototype.appendChild;
    Node.prototype.appendChild = function (node) {
      if (guardActive && isBlockedElementNode(node)) {
        return node;
      }
      return origAppendChild.call(this, node);
    };
  } catch {
    // Ignorar si el prototipo no es configurable
  }

  try {
    const origInsertBefore = Node.prototype.insertBefore;
    Node.prototype.insertBefore = function (node, refNode) {
      if (guardActive && isBlockedElementNode(node)) {
        return node;
      }
      return origInsertBefore.call(this, node, refNode);
    };
  } catch {
    // Ignorar si el prototipo no es configurable
  }

  // 2. Interceptar window.fetch hacia prefijos data-origin y hosts bloqueados
  try {
    const origFetch = window.fetch;
    if (typeof origFetch === "function") {
      window.fetch = function (input, init) {
        if (guardActive) {
          ensureScanned();
          if (blockedOriginPrefixes.size > 0 || blockedPopHosts.size > 0) {
            const url = typeof input === "string" ? input : input?.url;
            if (url && isBlockedProxyUrl(url)) {
              return Promise.resolve(new Response("", { status: 204 }));
            }
          }
        }
        return origFetch.call(this, input, init);
      };
    }
  } catch {
    // Ignorar si window.fetch no es configurable
  }

  // 3. Interceptar XMLHttpRequest hacia prefijos data-origin y hosts bloqueados
  try {
    const origXhrOpen = XMLHttpRequest.prototype.open;
    const origXhrSend = XMLHttpRequest.prototype.send;

    XMLHttpRequest.prototype.open = function (method, url, ...rest) {
      this.__acBlocked = false;
      if (guardActive) {
        ensureScanned();
        if (
          (blockedOriginPrefixes.size > 0 || blockedPopHosts.size > 0) &&
          isBlockedProxyUrl(String(url || ""))
        ) {
          this.__acBlocked = true;
          return;
        }
      }
      return origXhrOpen.call(this, method, url, ...rest);
    };

    XMLHttpRequest.prototype.send = function (body) {
      if (guardActive && this.__acBlocked) {
        return;
      }
      return origXhrSend.call(this, body);
    };
  } catch {
    // Ignorar si XMLHttpRequest no es configurable
  }

  // 4. Interceptar window.open contra popunders
  try {
    const origOpen = window.open;
    if (typeof origOpen === "function") {
      Object.defineProperty(window, "open", {
        configurable: true,
        writable: true,
        value: function (url, target, features) {
          if (guardActive) {
            ensureScanned();

            const rawUrl = typeof url === "string" ? url.trim() : "";
            const isBlankOrEmpty = !rawUrl || rawUrl.toLowerCase() === "about:blank";
            let parsed = null;
            let host = "";

            if (!isBlankOrEmpty) {
              try {
                parsed = new URL(rawUrl, location.href);
                host = parsed.hostname.replace(/^www\./, "").toLowerCase();
              } catch {
                parsed = null;
              }
            }

            const now = Date.now();
            const hasUserActivation =
              Boolean(navigator.userActivation?.isActive) ||
              now - lastUserGestureAt <= 3500;
            const recentIntentionalClick = now - lastIntentionalClickAt <= 3500;
            const isCrossOrigin = Boolean(parsed && parsed.origin !== location.origin);
            const hasProxyScripts = blockedOriginPrefixes.size > 0;

            const shouldBlockByHost =
              (rawUrl && isBlockedProxyUrl(rawUrl)) || isBlockedPopHost(host);
            const shouldBlockBlank =
              isBlankOrEmpty && (!hasUserActivation || (hasProxyScripts && !recentIntentionalClick));
            const shouldBlockUnsolicited = isCrossOrigin && !hasUserActivation;

            if (shouldBlockByHost || shouldBlockBlank || shouldBlockUnsolicited) {
              reportPopunderBlocked(host || location.hostname);
              return {
                closed: true,
                focus() {},
                blur() {},
                close() {},
                location: { href: "" }
              };
            }
          }
          return origOpen.call(this, url, target, features);
        }
      });
    }
  } catch {
    // Ignorar si window.open no es configurable
  }
})();
