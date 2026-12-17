/**
 * CrystAD — Escudo Streaming para Twitch (MAIN world)
 * 1. Limpia banners display (Amazon/Twitch) y tarjetas patrocinadas en el directorio sin falsos positivos.
 * 2. Neutraliza marcadores de anuncios SSAI en playlists HLS (.m3u8) y envuelve Workers de reproducción.
 */

(() => {
  let shieldActive = true;
  let scanScheduled = false;
  let mutedByAd = false;
  let prevMutedState = false;

  const AD_BADGE_TEXTS = new Set(["anuncio", "ad", "sponsored", "patrocinado", "publicidad"]);
  const AD_IFRAME_RX = /(?:amazon-adsystem\.com|aax-[a-z-]+\.amazon-adsystem\.com|adserver\.twitch\.tv)/i;
  const AD_HREF_RX = /(?:amazon-adsystem\.com|aax\.amazon|amazon\.[a-z.]+\/.*(?:tag=|adsystem|dp\/.*ref=.*ad))/i;
  const HLS_HOST_RX = /(?:^|\.)(?:hls\.ttvnw\.net|usher\.ttvnw\.net)$/i;

  function reportBlocked(kind) {
    window.dispatchEvent(
      new CustomEvent("crystad-streaming-blocked", {
        detail: { site: "twitch.tv", kind }
      })
    );
  }

  window.addEventListener("crystad-config", (e) => {
    if (e.detail && typeof e.detail.streamingShield === "boolean") {
      shieldActive = e.detail.streamingShield;
      if (shieldActive) {
        scheduleDomScan();
      }
    }
  });

  // =========================================================================
  // 1. LIMPIADOR INTELIGENTE DE BANNERS Y TARJETAS PATROCINADAS EN TWITCH
  // =========================================================================
  function isProtectedRegion(el) {
    if (!el || el.nodeType !== 1) return true;
    const tag = el.tagName;
    if (tag === "BODY" || tag === "HTML" || tag === "MAIN" || tag === "HEADER" || tag === "NAV") {
      return true;
    }
    if (el.querySelector("video") || el.querySelector('[data-a-target="player-overlay-click-handler"]')) {
      return true;
    }
    if (el.getAttribute("role") === "main" || el.getAttribute("data-a-target") === "root-scrollable-wrapper") {
      return true;
    }
    return false;
  }

  function findAdContainer(startEl) {
    let cur = startEl;
    let best = null;
    for (let depth = 0; depth < 8 && cur && cur.parentElement; depth++) {
      if (isProtectedRegion(cur)) break;

      const parent = cur.parentElement;
      if (parent.classList && parent.classList.contains("tw-tower")) {
        return cur;
      }

      const rect = cur.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        if (rect.width > window.innerWidth * 0.85 && rect.height > 260) {
          break;
        }
        const isReasonableCard = rect.width <= 960 && rect.height <= 420;
        const isReasonableBanner = rect.height <= 220 && rect.width >= 200;
        if (isReasonableCard || isReasonableBanner) {
          best = cur;
        } else {
          break;
        }
      }
      cur = parent;
    }
    return best;
  }

  function hideAdNode(container, kind) {
    if (!container || container.getAttribute("data-ac-ad-hidden") === "1") return;
    if (isProtectedRegion(container)) return;
    container.setAttribute("data-ac-ad-hidden", "1");
    container.style.setProperty("display", "none", "important");
    container.style.setProperty("visibility", "hidden", "important");
    container.style.setProperty("height", "0", "important");
    container.style.setProperty("min-height", "0", "important");
    container.style.setProperty("overflow", "hidden", "important");
    reportBlocked(kind);
  }

  function scanTwitchAds() {
    scanScheduled = false;
    if (!shieldActive || !document.body) return;

    // 1A. Iframes de redes publicitarias (Amazon AdSystem, AAX, etc.)
    const iframes = document.querySelectorAll("iframe[src]");
    for (const frame of iframes) {
      if (frame.closest('[data-ac-ad-hidden="1"]')) continue;
      const src = frame.getAttribute("src") || "";
      const title = (frame.getAttribute("title") || "").toLowerCase();
      if (AD_IFRAME_RX.test(src) || title.includes("advertisement") || title.includes("anuncio")) {
        const container = findAdContainer(frame) || frame;
        hideAdNode(container, "display-iframe");
      }
    }

    // 1B. Tarjetas patrocinadas en directorio y banners con badge "Anuncio" / "Ad"
    const candidates = document.querySelectorAll(
      '[data-a-target="ad-badge"], [data-test-selector="ad-banner-default-text"], ' +
      '[aria-label="Anuncio"], [aria-label="Advertisement"], ' +
      '.tw-tower span, .tw-tower p, .tw-tower div[class*="CoreText"], ' +
      '[data-a-target="directory-first-item"] ~ div span, ' +
      'a[target="_blank"][rel*="noopener"]'
    );

    for (const el of candidates) {
      if (el.closest('[data-ac-ad-hidden="1"]')) continue;
      if (el.children.length > 2) continue;

      let matchedKind = null;
      if (el.tagName === "A") {
        const href = el.getAttribute("href") || "";
        if (AD_HREF_RX.test(href)) {
          matchedKind = "sponsored-link";
        }
      } else {
        const text = (el.textContent || "").trim().toLowerCase();
        if (text.length > 0 && text.length <= 16 && AD_BADGE_TEXTS.has(text)) {
          const rect = el.getBoundingClientRect();
          if (rect.width > 0 && rect.width <= 160 && rect.height > 0 && rect.height <= 40) {
            matchedKind = "sponsored-badge";
          }
        }
      }

      if (matchedKind) {
        const container = findAdContainer(el);
        if (container) {
          hideAdNode(container, matchedKind);
        }
      }
    }
  }

  function scheduleDomScan() {
    if (scanScheduled || !shieldActive) return;
    scanScheduled = true;
    setTimeout(scanTwitchAds, 200);
  }

  function startDomObserver() {
    if (!document.documentElement) return;
    const observer = new MutationObserver((mutations) => {
      if (!shieldActive) return;
      for (const m of mutations) {
        if (m.addedNodes && m.addedNodes.length > 0) {
          scheduleDomScan();
          break;
        }
      }
    });
    observer.observe(document.documentElement, { childList: true, subtree: true });
    scheduleDomScan();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startDomObserver, { once: true });
  } else {
    startDomObserver();
  }

  // =========================================================================
  // 2. NEUTRALIZADOR DE ANUNCIOS EN PLAYLISTS HLS (.m3u8) DE TWITCH
  // =========================================================================
  const embedTokenCache = new Map();

  function isHlsPlaylistUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    try {
      const u = new URL(rawUrl, location.href);
      return HLS_HOST_RX.test(u.hostname) && (u.pathname.includes(".m3u8") || u.pathname.includes("/api/channel/hls/"));
    } catch {
      return false;
    }
  }

  function hasStitchedAd(m3u8Text) {
    return (
      m3u8Text.includes("stitched-ad") ||
      m3u8Text.includes("twitch-stitched-ad") ||
      m3u8Text.includes("twitch-ad-quartile")
    );
  }

  function setPlayerAdMute(mute) {
    const video = document.querySelector("video");
    if (!video) return;
    if (mute && !mutedByAd) {
      prevMutedState = video.muted;
      mutedByAd = true;
      video.muted = true;
    } else if (!mute && mutedByAd) {
      mutedByAd = false;
      video.muted = prevMutedState;
    }
  }

  async function tryFetchEmbedPlaylist(channelName, origFetch) {
    if (!channelName) return null;
    const cached = embedTokenCache.get(channelName);
    if (cached && Date.now() - cached.ts < 60_000 && cached.url) {
      try {
        const res = await origFetch(cached.url);
        if (res.ok) return await res.text();
      } catch {
        // Seguir al fallback
      }
    }

    try {
      const gqlRes = await origFetch("https://gql.twitch.tv/gql", {
        method: "POST",
        headers: {
          "Client-Id": "kimne78kx3ncx6brgo4mv6wki5h1ko",
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          operationName: "PlaybackAccessToken_Template",
          query:
            'query PlaybackAccessToken_Template($login: String!, $isLive: Boolean!, $vodID: ID!, $isVod: Boolean!, $playerType: String!) { streamPlaybackAccessToken(channelName: $login, params: {platform: "web", playerBackend: "mediaplayer", playerType: $playerType}) @include(if: $isLive) { value signature } }',
          variables: {
            isLive: true,
            login: channelName,
            isVod: false,
            vodID: "",
            playerType: "embed"
          }
        })
      });
      if (!gqlRes.ok) return null;
      const json = await gqlRes.json();
      const token = json?.data?.streamPlaybackAccessToken;
      if (!token?.value || !token?.signature) return null;

      const usherUrl =
        `https://usher.ttvnw.net/api/channel/hls/${encodeURIComponent(channelName)}.m3u8` +
        `?allow_source=true&fast_bread=true&p=${Math.floor(Math.random() * 999999)}` +
        `&sig=${encodeURIComponent(token.signature)}&token=${encodeURIComponent(token.value)}`;

      const usherRes = await origFetch(usherUrl);
      if (!usherRes.ok) return null;
      const masterText = await usherRes.text();
      const streamLine = masterText.split("\n").find((l) => l.startsWith("https://"));
      if (streamLine) {
        embedTokenCache.set(channelName, { url: streamLine.trim(), ts: Date.now() });
        const mediaRes = await origFetch(streamLine.trim());
        if (mediaRes.ok) return await mediaRes.text();
      }
    } catch {
      // Fallback seguro: no romper reproducción
    }
    return null;
  }

  function extractChannelFromLocation() {
    const seg = location.pathname.split("/").filter(Boolean)[0] || "";
    if (!seg || ["directory", "videos", "downloads", "jobs", "turbo", "settings"].includes(seg)) {
      return "";
    }
    return seg.toLowerCase();
  }

  try {
    const origFetch = window.fetch;
    if (typeof origFetch === "function") {
      window.fetch = async function (input, init) {
        const url = typeof input === "string" ? input : input?.url || "";
        if (!shieldActive || !isHlsPlaylistUrl(url)) {
          return origFetch.call(this, input, init);
        }

        const response = await origFetch.call(this, input, init);
        if (!response.ok) return response;

        try {
          const text = await response.clone().text();
          if (!hasStitchedAd(text)) {
            setPlayerAdMute(false);
            return response;
          }

          reportBlocked("hls-stitched-ad");
          const channel = extractChannelFromLocation();
          const altText = await tryFetchEmbedPlaylist(channel, origFetch.bind(window));
          if (altText && !hasStitchedAd(altText)) {
            setPlayerAdMute(false);
            return new Response(altText, {
              status: response.status,
              statusText: response.statusText,
              headers: response.headers
            });
          }

          setPlayerAdMute(true);
          return response;
        } catch {
          return response;
        }
      };
    }
  } catch {
    // Ignorar si window.fetch no es configurable
  }
})();
