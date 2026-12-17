/**
 * CrystAD — Options Dashboard Controller
 */

(() => {
  const navItems = document.querySelectorAll(".nav-item");
  const views = document.querySelectorAll(".view");

  const sidebarDot = document.getElementById("sidebar-status-dot");
  const sidebarText = document.getElementById("sidebar-status-text");
  const btnGlobalToggle = document.getElementById("btn-global-toggle");

  // Overview elements
  const kpiTotal = document.getElementById("kpi-total");
  const kpiAds = document.getElementById("kpi-ads");
  const kpiMalware = document.getElementById("kpi-malware");
  const kpiTrackers = document.getElementById("kpi-trackers");
  const kpiDataSaved = document.getElementById("kpi-data-saved");
  const kpiTimeSaved = document.getElementById("kpi-time-saved");
  const distSummary = document.getElementById("dist-summary");
  const barAds = document.getElementById("bar-ads");
  const barMalware = document.getElementById("bar-malware");
  const barTrackers = document.getElementById("bar-trackers");
  const barUrlClean = document.getElementById("bar-urlclean");
  const barCustom = document.getElementById("bar-custom");
  const recentTbody = document.getElementById("recent-tbody");
  const recentEmpty = document.getElementById("recent-empty");
  const btnResetStats = document.getElementById("btn-reset-stats");

  // Filter switches & live updater
  const btnUpdateFilters = document.getElementById("btn-update-filters");
  const btnUpdateLabel = document.getElementById("btn-update-label");
  const filterSyncStatus = document.getElementById("filter-sync-status");
  const filterSyncFeedback = document.getElementById("filter-sync-feedback");
  const optToggleAds = document.getElementById("opt-toggle-ads");
  const optToggleMalware = document.getElementById("opt-toggle-malware");
  const optToggleTrackers = document.getElementById("opt-toggle-trackers");
  const optToggleUrlClean = document.getElementById("opt-toggle-urlclean");
  const optToggleClickFix = document.getElementById("opt-toggle-clickfix");
  const optToggleFakeBtn = document.getElementById("opt-toggle-fakebtn");
  const optToggleCosmetic = document.getElementById("opt-toggle-cosmetic");
  const optToggleStreaming = document.getElementById("opt-toggle-streaming");
  const optToggleAnnoyances = document.getElementById("opt-toggle-annoyances");
  const optToggleCookies = document.getElementById("opt-toggle-cookies");
  const optToggleDefuser = document.getElementById("opt-toggle-defuser");
  const optToggleFingerprint = document.getElementById("opt-toggle-fingerprint");
  const optFingerprintMode = document.getElementById("opt-fingerprint-mode");
  const optToggleThreats = document.getElementById("opt-toggle-threats");
  const optTogglePhishing = document.getElementById("opt-toggle-phishing");
  const optToggleWebRTC = document.getElementById("opt-toggle-webrtc");
  const webrtcStatusPill = document.getElementById("webrtc-status-pill");
  const webrtcFeedback = document.getElementById("webrtc-feedback");

  // Whitelist & Custom
  const whitelistForm = document.getElementById("whitelist-form");
  const whitelistInput = document.getElementById("whitelist-input");
  const whitelistMode = document.getElementById("whitelist-mode");
  const whitelistFeedback = document.getElementById("whitelist-feedback");
  const whitelistList = document.getElementById("whitelist-list");
  const whitelistEmpty = document.getElementById("whitelist-empty");
  const repairList = document.getElementById("repair-list");
  const repairEmpty = document.getElementById("repair-empty");

  const customForm = document.getElementById("custom-form");
  const customInput = document.getElementById("custom-input");
  const customFeedback = document.getElementById("custom-feedback");
  const customList = document.getElementById("custom-list");
  const customEmpty = document.getElementById("custom-empty");
  const customCosmeticList = document.getElementById("custom-cosmetic-list");
  const customCosmeticEmpty = document.getElementById("custom-cosmetic-empty");

  // Backup
  const btnExport = document.getElementById("btn-export");
  const inputImport = document.getElementById("input-import");
  const backupFeedback = document.getElementById("backup-feedback");

  let currentState = null;
  let latestWebRTCStatus = null;

  const CATEGORY_LABELS = {
    ads: "Publicidad",
    streaming: "Streaming (Twitch/YT)",
    popunder: "Popunder",
    malware: "Malware",
    clickfix: "ClickFix bloqueado",
    phishing: "Suplantación",
    trackers: "Rastreadores",
    urlClean: "URL limpiada",
    cookies: "Cookies rechazadas",
    fingerprint: "Fingerprinting",
    miner: "Criptominero / Amenaza",
    custom: "Personalizado"
  };

  function formatDataSaved(kb) {
    const val = Math.max(0, Number(kb) || 0);
    if (val >= 1024 * 1024) return `${(val / (1024 * 1024)).toFixed(2)} GB`;
    if (val >= 1024) return `${(val / 1024).toFixed(1)} MB`;
    return `${Math.round(val).toLocaleString("es-ES")} KB`;
  }

  function formatTimeSaved(sec) {
    const s = Math.max(0, Number(sec) || 0);
    if (s >= 3600) {
      const h = Math.floor(s / 3600);
      const m = Math.round((s % 3600) / 60);
      return `${h} h ${m} min`;
    }
    if (s >= 60) {
      const m = Math.floor(s / 60);
      const rem = Math.round(s % 60);
      return rem > 0 ? `${m} min ${rem} s` : `${m} min`;
    }
    return `${s.toFixed(1)} s`;
  }

  function sendMessage(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (res) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
          return;
        }
        resolve(res || { ok: false });
      });
    });
  }

  function formatRelativeTime(ts) {
    const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 60) return `Hace ${diffSec} s`;
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `Hace ${diffMin} min`;
    const diffHours = Math.floor(diffMin / 60);
    if (diffHours < 24) return `Hace ${diffHours} h`;
    const diffDays = Math.floor(diffHours / 24);
    return `Hace ${diffDays} d`;
  }

  function formatWhitelistBadge(entry) {
    if (entry.mode === "tab") return { text: "Solo pestaña actual", temp: true };
    if (entry.expiresAt) {
      const mins = Math.max(1, Math.ceil((entry.expiresAt - Date.now()) / 60000));
      return { text: `Expira en ${mins} min`, temp: true };
    }
    return { text: "Permanente", temp: false };
  }

  function showFeedback(el, message, isError = false) {
    el.textContent = message;
    el.classList.toggle("error", isError);
    if (message) {
      setTimeout(() => {
        if (el.textContent === message) {
          el.textContent = "";
          el.classList.remove("error");
        }
      }, 3500);
    }
  }

  function setSwitchState(el, checked, disabled = false) {
    el.setAttribute("aria-checked", checked ? "true" : "false");
    el.disabled = disabled;
  }

  function renderWhitelist(entries) {
    whitelistList.innerHTML = "";
    if (!entries || entries.length === 0) {
      whitelistEmpty.style.display = "block";
      return;
    }
    whitelistEmpty.style.display = "none";

    for (const entry of entries) {
      const li = document.createElement("li");
      li.className = "domain-item";

      const left = document.createElement("div");
      left.className = "domain-left";

      const span = document.createElement("span");
      span.className = "domain-name";
      span.textContent = entry.domain;

      const badgeInfo = formatWhitelistBadge(entry);
      const badge = document.createElement("span");
      badge.className = `domain-badge${badgeInfo.temp ? " temp" : ""}`;
      badge.textContent = badgeInfo.text;

      left.appendChild(span);
      left.appendChild(badge);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-remove";
      btn.textContent = "Eliminar";
      btn.addEventListener("click", async () => {
        const res = await sendMessage({ type: "RESUME_SITE", domain: entry.domain });
        if (res.ok) render(res.state);
      });

      li.appendChild(left);
      li.appendChild(btn);
      whitelistList.appendChild(li);
    }
  }

  function renderRepairList(siteRepairs) {
    repairList.innerHTML = "";
    const entries = siteRepairs && typeof siteRepairs === "object" ? Object.entries(siteRepairs) : [];
    if (entries.length === 0) {
      repairEmpty.style.display = "block";
      return;
    }
    repairEmpty.style.display = "none";

    for (const [domain, cfg] of entries) {
      const li = document.createElement("li");
      li.className = "domain-item";

      const left = document.createElement("div");
      left.className = "domain-left";

      const span = document.createElement("span");
      span.className = "domain-name";
      span.textContent = domain;

      const flags = [];
      if (cfg.cosmeticOff) flags.push("Cosmética OFF");
      if (cfg.scriptletsOff) flags.push("Scriptlets OFF");
      if (cfg.cookiesOff) flags.push("Cookies OFF");

      const badge = document.createElement("span");
      badge.className = "domain-badge temp";
      badge.textContent = flags.join(" · ") || "Reparación";

      left.appendChild(span);
      left.appendChild(badge);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-remove";
      btn.textContent = "Restaurar";
      btn.addEventListener("click", async () => {
        const res = await sendMessage({ type: "CLEAR_SITE_REPAIR", domain });
        if (res.ok) render(res.state);
      });

      li.appendChild(left);
      li.appendChild(btn);
      repairList.appendChild(li);
    }
  }

  function renderCustomList(domains) {
    customList.innerHTML = "";
    if (!domains || domains.length === 0) {
      customEmpty.style.display = "block";
      return;
    }
    customEmpty.style.display = "none";

    for (const domain of domains) {
      const li = document.createElement("li");
      li.className = "domain-item";

      const span = document.createElement("span");
      span.className = "domain-name";
      span.textContent = domain;

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-remove";
      btn.textContent = "Eliminar";
      btn.addEventListener("click", async () => {
        const res = await sendMessage({ type: "REMOVE_CUSTOM_BLOCK", domain });
        if (res.ok) render(res.state);
      });

      li.appendChild(span);
      li.appendChild(btn);
      customList.appendChild(li);
    }
  }

  function renderCustomCosmeticList(cosmeticMap) {
    customCosmeticList.innerHTML = "";
    const entries = [];
    if (cosmeticMap && typeof cosmeticMap === "object") {
      for (const [domain, selectors] of Object.entries(cosmeticMap)) {
        if (!Array.isArray(selectors)) continue;
        for (const selector of selectors) {
          entries.push({ domain, selector });
        }
      }
    }

    if (entries.length === 0) {
      customCosmeticEmpty.style.display = "block";
      return;
    }
    customCosmeticEmpty.style.display = "none";

    for (const { domain, selector } of entries) {
      const li = document.createElement("li");
      li.className = "domain-item";

      const left = document.createElement("div");
      left.className = "domain-left";

      const span = document.createElement("span");
      span.className = "domain-name";
      span.textContent = `${domain}  →  ${selector}`;
      span.title = selector;

      left.appendChild(span);

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn-remove";
      btn.textContent = "Eliminar";
      btn.addEventListener("click", async () => {
        const res = await sendMessage({
          type: "REMOVE_CUSTOM_COSMETIC",
          domain,
          selector
        });
        if (res.ok) render(res.state);
      });

      li.appendChild(left);
      li.appendChild(btn);
      customCosmeticList.appendChild(li);
    }
  }

  function renderRecent(recentBlocked) {
    recentTbody.innerHTML = "";
    if (!recentBlocked || recentBlocked.length === 0) {
      recentEmpty.style.display = "block";
      return;
    }
    recentEmpty.style.display = "none";

    for (const item of recentBlocked) {
      const tr = document.createElement("tr");

      const tdDomain = document.createElement("td");
      tdDomain.textContent = item.domain;

      const tdCat = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `cat-badge ${item.category}`;
      badge.textContent = CATEGORY_LABELS[item.category] || item.category;
      tdCat.appendChild(badge);

      const tdTime = document.createElement("td");
      tdTime.textContent = formatRelativeTime(item.timestamp);

      tr.appendChild(tdDomain);
      tr.appendChild(tdCat);
      tr.appendChild(tdTime);
      recentTbody.appendChild(tr);
    }
  }

  function renderWebRTCStatus(state, webrtcStatus) {
    if (webrtcStatus) {
      latestWebRTCStatus = webrtcStatus;
    }
    const status = latestWebRTCStatus;
    webrtcStatusPill.classList.remove("accent-rose", "accent-amber");

    if (!status || !status.available) {
      webrtcStatusPill.textContent = "Requiere recargar extensión";
      webrtcStatusPill.classList.add("accent-rose");
      return;
    }

    if (status.levelOfControl === "controlled_by_other_extensions") {
      webrtcStatusPill.textContent = "Otra extensión lo controla";
      webrtcStatusPill.classList.add("accent-amber");
      return;
    }

    if (status.levelOfControl === "not_controllable") {
      webrtcStatusPill.textContent = "Bloqueado por política";
      webrtcStatusPill.classList.add("accent-rose");
      return;
    }

    if (state.enabled && state.webrtcProtectionEnabled && status.value === "disable_non_proxied_udp") {
      webrtcStatusPill.textContent = "Activo en Chromium • 0% CPU";
      return;
    }

    webrtcStatusPill.textContent = "Inactivo • 0% CPU";
  }

  function render(state, webrtcStatus, listsStatus) {
    currentState = state;

    sidebarDot.classList.toggle("disabled", !state.enabled);
    sidebarText.textContent = state.enabled ? "Protección Activa" : "Protección Pausada";
    btnGlobalToggle.textContent = state.enabled ? "Desactivar" : "Activar";

    const ads = (state.stats.ads || 0) + (state.stats.streaming || 0) + (state.stats.popunder || 0);
    const malware = (state.stats.malware || 0) + (state.stats.clickfix || 0) + (state.stats.phishing || 0) + (state.stats.miner || 0);
    const trackers = (state.stats.trackers || 0) + (state.stats.fingerprint || 0);
    const urlClean = state.stats.urlClean || 0;
    const custom = state.stats.custom || 0;

    const savedKB = ads * 85 + trackers * 25 + (malware + custom) * 60 + urlClean * 2;
    const savedSec = (ads * 45 + trackers * 20 + (malware + custom) * 35 + urlClean * 5) / 1000;

    kpiTotal.textContent = (state.stats.total || 0).toLocaleString("es-ES");
    kpiAds.textContent = ads.toLocaleString("es-ES");
    kpiMalware.textContent = malware.toLocaleString("es-ES");
    kpiTrackers.textContent = (trackers + urlClean).toLocaleString("es-ES");
    kpiDataSaved.textContent = formatDataSaved(savedKB);
    kpiTimeSaved.textContent = formatTimeSaved(savedSec);

    const sum = ads + malware + trackers + urlClean + custom;
    if (sum > 0) {
      barAds.style.width = `${(ads / sum) * 100}%`;
      barMalware.style.width = `${(malware / sum) * 100}%`;
      barTrackers.style.width = `${(trackers / sum) * 100}%`;
      barUrlClean.style.width = `${(urlClean / sum) * 100}%`;
      barCustom.style.width = `${(custom / sum) * 100}%`;
      distSummary.textContent = `${sum.toLocaleString("es-ES")} eventos clasificados`;
    } else {
      barAds.style.width = "0%";
      barMalware.style.width = "0%";
      barTrackers.style.width = "0%";
      barUrlClean.style.width = "0%";
      barCustom.style.width = "0%";
      distSummary.textContent = "Sin actividad registrada";
    }

    renderRecent(state.recentBlocked);

    setSwitchState(optToggleAds, state.rulesets.ruleset_ads, !state.enabled);
    setSwitchState(optToggleMalware, state.rulesets.ruleset_malware, !state.enabled);
    setSwitchState(optToggleTrackers, state.rulesets.ruleset_trackers, !state.enabled);
    setSwitchState(optToggleUrlClean, state.rulesets.ruleset_url_cleaner, !state.enabled);
    setSwitchState(optToggleClickFix, state.clipboardGuardEnabled, !state.enabled);
    setSwitchState(optToggleFakeBtn, state.fakeButtonGuardEnabled, !state.enabled);
    setSwitchState(optToggleCosmetic, state.cosmeticEnabled, !state.enabled);
    setSwitchState(optToggleStreaming, state.streamingShieldEnabled, !state.enabled);
    setSwitchState(optToggleAnnoyances, state.annoyancesEnabled, !state.enabled);
    setSwitchState(optToggleCookies, state.cookieAutoRejectEnabled, !state.enabled);
    setSwitchState(optToggleDefuser, state.defuserEnabled, !state.enabled);
    setSwitchState(optToggleFingerprint, state.fingerprintGuardEnabled, !state.enabled);
    if (optFingerprintMode) {
      optFingerprintMode.value = state.fingerprintMode === "strict" ? "strict" : "standard";
      optFingerprintMode.disabled = !state.enabled || !state.fingerprintGuardEnabled;
    }
    setSwitchState(optToggleThreats, state.emergingThreatGuardEnabled, !state.enabled);
    setSwitchState(optTogglePhishing, state.phishingGuardEnabled, !state.enabled);
    setSwitchState(optToggleWebRTC, state.webrtcProtectionEnabled, !state.enabled);
    renderWebRTCStatus(state, webrtcStatus);

    const meta = state.liveFiltersMeta || {};
    const liveTotal = (meta.adsCount || 0) + (meta.malwareCount || 0) + (meta.trackersCount || 0);
    const signedMeta = listsStatus?.signed || null;
    if (signedMeta?.version) {
      const c = signedMeta.counts || {};
      const signedTotal = (c.ads || 0) + (c.trackers || 0) + (c.malware || 0) + (c.cname || 0);
      const dateStr = signedMeta.updatedAt
        ? new Date(signedMeta.updatedAt).toLocaleString("es-ES", {
            day: "2-digit",
            month: "2-digit",
            hour: "2-digit",
            minute: "2-digit"
          })
        : signedMeta.version;
      filterSyncStatus.textContent =
        `Listas firmadas v${signedMeta.version} (${dateStr}, auto-sync cada 12 h) • ${signedTotal.toLocaleString("es-ES")} dominios verificados (Ed25519)`;
    } else if (meta.updatedAt) {
      const dateStr = new Date(meta.updatedAt).toLocaleString("es-ES", {
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit"
      });
      filterSyncStatus.textContent =
        `Última actualización: ${dateStr} (auto-sync cada 12 h) • +${liveTotal.toLocaleString("es-ES")} reglas en vivo y ${(meta.cosmeticDomains || 0).toLocaleString("es-ES")} sitios cosméticos`;
    } else {
      filterSyncStatus.textContent = "80,001 reglas base activas • Auto-sync cada 12 h • Pulsa para sincronizar ahora";
    }

    renderWhitelist(state.whitelist);
    renderRepairList(state.siteRepairs);
    renderCustomList(state.customBlocked);
    renderCustomCosmeticList(state.customCosmeticRules);
  }

  function activateView(target) {
    if (!target) return;
    const hasMatch = Array.from(views).some((v) => v.id === `view-${target}`);
    if (!hasMatch) return;
    navItems.forEach((n) => n.classList.toggle("active", n.dataset.view === target));
    views.forEach((v) => v.classList.toggle("active", v.id === `view-${target}`));
  }

  function syncViewFromHash() {
    const hashView = location.hash.replace(/^#/, "").trim();
    if (hashView) {
      activateView(hashView);
    }
  }

  navItems.forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.view;
      activateView(target);
      if (history.replaceState) {
        history.replaceState(null, "", `#${target}`);
      }
    });
  });

  window.addEventListener("hashchange", syncViewFromHash);
  syncViewFromHash();

  btnGlobalToggle.addEventListener("click", async () => {
    if (!currentState) return;
    const res = await sendMessage({
      type: "SET_GLOBAL_ENABLED",
      enabled: !currentState.enabled
    });
    if (res.ok) render(res.state, res.webrtcStatus);
  });

  btnResetStats.addEventListener("click", async () => {
    const res = await sendMessage({ type: "RESET_STATS" });
    if (res.ok) render(res.state);
  });

  function bindFilterToggle(el, rulesetId) {
    el.addEventListener("click", async () => {
      if (!currentState || !currentState.enabled) return;
      const res = await sendMessage({
        type: "SET_RULESET",
        rulesetId,
        enabled: !currentState.rulesets[rulesetId]
      });
      if (res.ok) render(res.state);
    });
  }

  bindFilterToggle(optToggleAds, "ruleset_ads");
  bindFilterToggle(optToggleMalware, "ruleset_malware");
  bindFilterToggle(optToggleTrackers, "ruleset_trackers");
  bindFilterToggle(optToggleUrlClean, "ruleset_url_cleaner");

  function bindFeatureToggle(el, key) {
    el.addEventListener("click", async () => {
      if (!currentState || !currentState.enabled) return;
      const res = await sendMessage({
        type: "SET_FEATURE_FLAG",
        key,
        enabled: !currentState[key]
      });
      if (key === "webrtcProtectionEnabled") {
        if (res.warning || !res.ok) {
          webrtcFeedback.hidden = false;
          webrtcFeedback.classList.add("error");
          webrtcFeedback.textContent = res.warning || res.error || "No se pudo cambiar la política WebRTC.";
        } else {
          webrtcFeedback.hidden = true;
          webrtcFeedback.classList.remove("error");
          webrtcFeedback.textContent = "";
        }
      }
      if (res.ok) render(res.state, res.webrtcStatus);
    });
  }

  bindFeatureToggle(optToggleClickFix, "clipboardGuardEnabled");
  bindFeatureToggle(optToggleFakeBtn, "fakeButtonGuardEnabled");
  bindFeatureToggle(optToggleCosmetic, "cosmeticEnabled");
  bindFeatureToggle(optToggleStreaming, "streamingShieldEnabled");
  bindFeatureToggle(optToggleAnnoyances, "annoyancesEnabled");
  bindFeatureToggle(optToggleCookies, "cookieAutoRejectEnabled");
  bindFeatureToggle(optToggleDefuser, "defuserEnabled");
  bindFeatureToggle(optToggleFingerprint, "fingerprintGuardEnabled");
  bindFeatureToggle(optToggleThreats, "emergingThreatGuardEnabled");
  bindFeatureToggle(optTogglePhishing, "phishingGuardEnabled");
  bindFeatureToggle(optToggleWebRTC, "webrtcProtectionEnabled");

  if (optFingerprintMode) {
    optFingerprintMode.addEventListener("change", async () => {
      const mode = optFingerprintMode.value === "strict" ? "strict" : "standard";
      const res = await sendMessage({ type: "SET_FINGERPRINT_MODE", mode });
      if (res.ok && res.state) render(res.state);
    });
  }

  btnUpdateFilters.addEventListener("click", async () => {
    if (btnUpdateFilters.disabled) return;
    btnUpdateFilters.disabled = true;
    btnUpdateFilters.classList.add("is-loading");
    btnUpdateLabel.textContent = "Actualizando...";
    filterSyncFeedback.classList.remove("error");
    filterSyncFeedback.textContent = "Descargando y aplicando listas actualizadas...";

    try {
      const res = await sendMessage({ type: "UPDATE_LIVE_FILTERS" });
      if (res.ok && res.state) {
        render(res.state);
        const m = res.meta || {};
        const totalLive = (m.adsCount || 0) + (m.malwareCount || 0) + (m.trackersCount || 0);
        filterSyncFeedback.textContent =
          res.message ||
          `Filtros actualizados (${res.sourcesOk}/${res.sourcesTotal} fuentes): +${totalLive.toLocaleString("es-ES")} reglas en vivo aplicadas.`;
      } else {
        filterSyncFeedback.classList.add("error");
        filterSyncFeedback.textContent = res.error || "No se pudieron actualizar los filtros.";
      }
    } catch {
      filterSyncFeedback.classList.add("error");
      filterSyncFeedback.textContent = "Error al actualizar los filtros.";
    } finally {
      btnUpdateFilters.disabled = false;
      btnUpdateFilters.classList.remove("is-loading");
      btnUpdateLabel.textContent = "Actualizar filtros";
    }
  });

  whitelistForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = whitelistInput.value.trim();
    if (!raw) return;

    const mode = whitelistMode.value || "permanent";
    const res = await sendMessage({ type: "PAUSE_SITE", domain: raw, mode });
    if (res.ok) {
      whitelistInput.value = "";
      showFeedback(whitelistFeedback, "Sitio agregado a la lista blanca.");
      render(res.state);
    } else {
      showFeedback(whitelistFeedback, res.error || "Dominio no válido.", true);
    }
  });

  customForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const raw = customInput.value.trim();
    if (!raw) return;

    const res = await sendMessage({ type: "ADD_CUSTOM_BLOCK", domain: raw });
    if (res.ok) {
      customInput.value = "";
      showFeedback(customFeedback, "Regla de bloqueo agregada correctamente.");
      render(res.state);
    } else {
      showFeedback(customFeedback, res.error || "No se pudo agregar el dominio.", true);
    }
  });

  btnExport.addEventListener("click", () => {
    if (!currentState) return;
    const exportPayload = {
      app: "CrystAD",
      version: "2.1.0",
      exportedAt: new Date().toISOString(),
      enabled: currentState.enabled,
      rulesets: currentState.rulesets,
      cosmeticEnabled: currentState.cosmeticEnabled,
      annoyancesEnabled: currentState.annoyancesEnabled,
      cookieAutoRejectEnabled: currentState.cookieAutoRejectEnabled,
      defuserEnabled: currentState.defuserEnabled,
      fingerprintGuardEnabled: currentState.fingerprintGuardEnabled,
      fingerprintMode: currentState.fingerprintMode || "standard",
      streamingShieldEnabled: currentState.streamingShieldEnabled,
      clipboardGuardEnabled: currentState.clipboardGuardEnabled,
      fakeButtonGuardEnabled: currentState.fakeButtonGuardEnabled,
      phishingGuardEnabled: currentState.phishingGuardEnabled,
      emergingThreatGuardEnabled: currentState.emergingThreatGuardEnabled,
      webrtcProtectionEnabled: currentState.webrtcProtectionEnabled,
      whitelist: currentState.whitelist,
      siteRepairs: currentState.siteRepairs,
      customBlocked: currentState.customBlocked,
      customCosmeticRules: currentState.customCosmeticRules
    };
    const blob = new Blob([JSON.stringify(exportPayload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "crystad-config.json";
    a.click();
    URL.revokeObjectURL(url);
    showFeedback(backupFeedback, "Configuración exportada correctamente.");
  });

  inputImport.addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const res = await sendMessage({ type: "IMPORT_CONFIG", config: parsed });
      if (res.ok) {
        render(res.state, res.webrtcStatus);
        showFeedback(backupFeedback, "Configuración restaurada con éxito.");
      } else {
        showFeedback(backupFeedback, res.error || "Archivo incompatible.", true);
      }
    } catch {
      showFeedback(backupFeedback, "El archivo seleccionado no es un JSON válido.", true);
    } finally {
      inputImport.value = "";
    }
  });

  chrome.storage.onChanged.addListener((_changes, area) => {
    if (area !== "local") return;
    sendMessage({ type: "GET_STATE" }).then((res) => {
      if (res.ok && res.state) render(res.state, res.webrtcStatus, res.listsStatus);
    });
  });

  sendMessage({ type: "GET_STATE" }).then((res) => {
    if (res.ok && res.state) render(res.state, res.webrtcStatus, res.listsStatus);
  });
})();
