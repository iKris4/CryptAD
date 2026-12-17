/**
 * CrystAD — Escudo Streaming para YouTube (MAIN world)
 * 1. Poda adPlacements, playerAds y adSlots de respuestas player/next y ytInitialPlayerResponse.
 * 2. Auto-skip y silencio instantáneo de respaldo si un anuncio logra mostrarse en el reproductor.
 */

(() => {
  let shieldActive = true;
  let lastReportAt = 0;
  let mutedByAd = false;
  let prevMutedState = false;

  const AD_KEYS = ["adPlacements", "playerAds", "adSlots", "adBreakHeartbeatParams"];

  function reportBlocked(kind) {
    const now = Date.now();
    if (now - lastReportAt < 1500) return;
    lastReportAt = now;
    window.dispatchEvent(
      new CustomEvent("crystad-streaming-blocked", {
        detail: { site: "youtube.com", kind }
      })
    );
  }

  function pruneAdKeys(obj) {
    if (!obj || typeof obj !== "object") return false;
    let pruned = false;
    for (const key of AD_KEYS) {
      if (key in obj) {
        delete obj[key];
        pruned = true;
      }
    }
    if (obj.playerResponse && typeof obj.playerResponse === "object") {
      if (pruneAdKeys(obj.playerResponse)) pruned = true;
    }
    return pruned;
  }

  window.addEventListener("crystad-config", (e) => {
    if (e.detail && typeof e.detail.streamingShield === "boolean") {
      shieldActive = e.detail.streamingShield;
    }
  });

  // 1. Poda en Response.prototype.json para /youtubei/v1/player y /youtubei/v1/next
  try {
    const origJson = Response.prototype.json;
    Response.prototype.json = async function () {
      const data = await origJson.call(this);
      if (shieldActive && this.url && (this.url.includes("/youtubei/v1/player") || this.url.includes("/youtubei/v1/next"))) {
        try {
          if (pruneAdKeys(data)) {
            reportBlocked("yt-json-pruned");
          }
        } catch {
          // No interrumpir flujo normal
        }
      }
      return data;
    };
  } catch {
    // Ignorar si Response.prototype.json no es configurable
  }

  // 2. Interceptar asignación inicial de window.ytInitialPlayerResponse
  try {
    let initialPlayerVal = window.ytInitialPlayerResponse;
    if (initialPlayerVal) {
      pruneAdKeys(initialPlayerVal);
    }
    Object.defineProperty(window, "ytInitialPlayerResponse", {
      configurable: true,
      get() {
        return initialPlayerVal;
      },
      set(val) {
        if (shieldActive && val && typeof val === "object") {
          if (pruneAdKeys(val)) {
            reportBlocked("yt-initial-pruned");
          }
        }
        initialPlayerVal = val;
      }
    });
  } catch {
    // Ignorar si ya fue definido como no configurable
  }

  // 3. Auto-skip de respaldo cuando el reproductor entra en estado .ad-showing
  function checkAndSkipPlayerAd() {
    if (!shieldActive) return;
    const player = document.querySelector(".html5-video-player.ad-showing");
    if (!player) {
      if (mutedByAd) {
        const mainVideo = document.querySelector(".html5-video-player video");
        if (mainVideo) {
          mainVideo.muted = prevMutedState;
        }
        mutedByAd = false;
      }
      return;
    }

    const video = player.querySelector("video");
    if (video) {
      if (!mutedByAd) {
        prevMutedState = video.muted;
        mutedByAd = true;
        video.muted = true;
      }
      if (
        Number.isFinite(video.duration) &&
        video.duration > 0 &&
        video.duration < 600 &&
        video.currentTime < video.duration - 0.1
      ) {
        video.currentTime = video.duration;
      }
    }

    const skipBtn = player.querySelector(
      ".ytp-skip-ad-button, .ytp-ad-skip-button-modern, .ytp-ad-skip-button"
    );
    if (skipBtn && typeof skipBtn.click === "function") {
      skipBtn.click();
    }
    reportBlocked("yt-player-skip");
  }

  document.addEventListener("loadedmetadata", checkAndSkipPlayerAd, true);
  document.addEventListener("playing", checkAndSkipPlayerAd, true);
  document.addEventListener("timeupdate", checkAndSkipPlayerAd, true);
})();
