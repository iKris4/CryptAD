/**
 * CrystAD — Minimal Active-Tab Popup Controller
 */

(() => {
  const body = document.body;
  const btnPower = document.getElementById("btn-power");
  const statusLabel = document.getElementById("status-label");
  const siteHostnameEl = document.getElementById("site-hostname");
  const toggleSite = document.getElementById("toggle-site");
  const btnPauseOptions = document.getElementById("btn-pause-options");
  const pauseMenu = document.getElementById("pause-menu");
  const pauseOpts = document.querySelectorAll(".pause-opt");

  const btnImpactToggle = document.getElementById("btn-impact-toggle");
  const impactSummaryEl = document.getElementById("impact-summary");
  const domainInspector = document.getElementById("domain-inspector");
  const domainList = document.getElementById("domain-list");
  const domainEmpty = document.getElementById("domain-empty");

  const toggleAds = document.getElementById("toggle-ads");
  const toggleTrackers = document.getElementById("toggle-trackers");
  const toggleMalware = document.getElementById("toggle-malware");
  const countAds = document.getElementById("count-ads");
  const countTrackers = document.getElementById("count-trackers");
  const malwareLockBadge = document.getElementById("malware-lock-badge");

  const metricTotal = document.getElementById("metric-total");
  const metricTrackers = document.getElementById("metric-trackers");
  const metricSaved = document.getElementById("metric-saved");

  const btnElementPicker = document.getElementById("btn-element-picker");
  const btnRepairSite = document.getElementById("btn-repair-site");
  const repairLabel = document.getElementById("repair-label");
  const btnOptions = document.getElementById("btn-options");
  const btnUndoZapper = document.getElementById("btn-undo-zapper");

  let activeTabId = null;
  let activeDomain = "";
  let currentState = null;
  let currentTabSummary = null;

  const CATEGORY_SHORT = {
    ads: "Anuncio",
    streaming: "Streaming",
    popunder: "Popunder",
    trackers: "Rastreador",
    urlClean: "URL limpia",
    cookies: "Cookies",
    malware: "Malware",
    phishing: "Phishing",
    clickfix: "ClickFix",
    fingerprint: "Huella",
    miner: "Minero",
    custom: "Regla"
  };

  function extractSiteDomain(url) {
    if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
      return "";
    }
    try {
      return new URL(url).hostname.replace(/^www\./, "").toLowerCase();
    } catch {
      return "";
    }
  }

  function findWhitelistEntry(domain, whitelist) {
    if (!domain || !Array.isArray(whitelist)) return null;
    return (
      whitelist.find((entry) => {
        const d = typeof entry === "string" ? entry : entry?.domain;
        return d && (domain === d || domain.endsWith(`.${d}`));
      }) || null
    );
  }

  function findRepairEntry(domain, siteRepairs) {
    if (!domain || !siteRepairs || typeof siteRepairs !== "object") return null;
    const parts = domain.split(".").filter(Boolean);
    for (let i = 0; i <= parts.length - 2; i++) {
      const candidate = parts.slice(i).join(".");
      if (siteRepairs[candidate]) return { key: candidate, entry: siteRepairs[candidate] };
    }
    return null;
  }

  function formatBytesCompact(bytes) {
    const b = Math.max(0, Number(bytes) || 0);
    if (b >= 1024 * 1024) return `${(b / (1024 * 1024)).toFixed(1)} MB ahorrados`;
    if (b >= 1024) return `${Math.round(b / 1024)} KB ahorrados`;
    return "";
  }

  function formatMsCompact(ms) {
    const val = Math.max(0, Math.round(Number(ms) || 0));
    if (val >= 1000) return `${(val / 1000).toFixed(1)} s ganados`;
    if (val >= 20) return `${val} ms ganados`;
    return "";
  }

  function setSwitchState(el, checked, disabled = false) {
    el.setAttribute("aria-checked", checked ? "true" : "false");
    el.disabled = disabled;
  }

  function sendMessage(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (response) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false });
          return;
        }
        resolve(response || { ok: false });
      });
    });
  }

  function buildImpactParts(summary) {
    if (!summary || summary.total === 0) {
      return "Sin bloqueos en esta página";
    }
    const adsCount = (summary.ads || 0) + (summary.streaming || 0) + (summary.popunder || 0);
    const trackersCount = (summary.trackers || 0) + (summary.urlClean || 0) + (summary.fingerprint || 0);
    const threatsCount = (summary.malware || 0) + (summary.phishing || 0) + (summary.clickfix || 0) + (summary.miner || 0);
    const cookiesCount = summary.cookies || 0;

    const parts = [];
    if (threatsCount > 0) parts.push(`${threatsCount} ${threatsCount === 1 ? "amenaza" : "amenazas"}`);
    if (trackersCount > 0) parts.push(`${trackersCount} ${trackersCount === 1 ? "rastreador" : "rastreadores"}`);
    if (adsCount > 0) parts.push(`${adsCount} ${adsCount === 1 ? "anuncio" : "anuncios"}`);
    if (cookiesCount > 0) parts.push(`${cookiesCount} ${cookiesCount === 1 ? "cookie" : "cookies"}`);

    const bw = formatBytesCompact(summary.savedBytes);
    const tm = formatMsCompact(summary.savedMs);
    if (bw) parts.push(bw);
    else if (tm) parts.push(tm);

    if (parts.length === 0) {
      parts.push(`${summary.total} ${summary.total === 1 ? "elemento bloqueado" : "elementos bloqueados"}`);
    }
    return parts.join(" · ");
  }

  function renderDomainList(domains) {
    domainList.innerHTML = "";
    if (!Array.isArray(domains) || domains.length === 0) {
      domainEmpty.hidden = false;
      return;
    }
    domainEmpty.hidden = true;

    for (const item of domains) {
      const li = document.createElement("li");
      li.className = "domain-row";

      const name = document.createElement("span");
      name.className = "domain-name";
      name.textContent = item.domain;
      name.title = item.domain;

      const meta = document.createElement("span");
      meta.className = "domain-meta";

      const tag = document.createElement("span");
      tag.className = `cat-tag ${item.category}`;
      tag.textContent = CATEGORY_SHORT[item.category] || item.category;

      const qty = document.createElement("span");
      qty.textContent = `×${item.count}`;

      meta.appendChild(tag);
      meta.appendChild(qty);
      li.appendChild(name);
      li.appendChild(meta);
      domainList.appendChild(li);
    }
  }

  function deriveStatus(state, pauseEntry, repairInfo, summary) {
    if (!state.enabled) {
      return { code: "disabled", label: "Protección desactivada" };
    }
    const threats = (summary?.malware || 0) + (summary?.phishing || 0) + (summary?.clickfix || 0);
    if (threats > 0) {
      return { code: "threat", label: "Amenaza bloqueada" };
    }
    if (repairInfo) {
      return { code: "repair", label: "Modo reparación · Malware activo" };
    }
    if (pauseEntry) {
      if (pauseEntry.mode === "tab") return { code: "paused", label: "Pausado en esta pestaña" };
      if (pauseEntry.expiresAt) {
        const mins = Math.max(1, Math.ceil((pauseEntry.expiresAt - Date.now()) / 60000));
        return { code: "paused", label: `Pausado en este sitio (${mins} min)` };
      }
      return { code: "paused", label: "Pausado en este sitio" };
    }
    const trackers = (summary?.trackers || 0) + (summary?.urlClean || 0);
    if (trackers > 0) {
      return { code: "neutralized", label: "Rastreadores neutralizados" };
    }
    return { code: "active", label: "Protegido" };
  }

  function renderPrivacy(privacy) {
    const card = document.getElementById("privacy-card");
    if (!card) return;
    if (!privacy || !activeDomain) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    card.setAttribute("data-grade", privacy.grade);
    document.getElementById("privacy-grade").textContent = privacy.grade;
    document.getElementById("privacy-score").textContent = `${privacy.score}/100`;
    const list = document.getElementById("privacy-factors");
    list.textContent = "";
    const factors = privacy.factors.length
      ? privacy.factors
      : [{ label: "Sin señales de rastreo", delta: 0, detail: "No se detectó seguimiento ni amenazas en esta página." }];
    for (const f of factors) {
      const li = document.createElement("li");
      const strong = document.createElement("strong");
      strong.textContent = f.delta ? `${f.label} (${f.delta})` : f.label;
      li.append(strong, document.createTextNode(` — ${f.detail}`));
      list.appendChild(li);
    }
  }

  let currentPrivacy = null;
  let currentModules = [];

  function renderModules(modules, globalEnabled) {
    const summaryEl = document.getElementById("modules-summary-text");
    const listEl = document.getElementById("modules-list");
    if (!summaryEl || !listEl) return;
    const items = (modules || []).filter((m) => m && m.flag);
    const activeCount = globalEnabled ? items.filter((m) => m.enabled).length : 0;
    summaryEl.textContent = `Módulos de la suite (${activeCount}/${items.length} activos)`;
    listEl.textContent = "";
    for (const mod of items) {
      const li = document.createElement("li");
      li.className = "module-item";
      const meta = document.createElement("div");
      meta.className = "module-meta";
      const name = document.createElement("span");
      name.className = "module-name";
      name.textContent = mod.label;
      meta.appendChild(name);

      const sw = document.createElement("button");
      sw.className = "switch switch-sm";
      sw.type = "button";
      sw.setAttribute("role", "switch");
      sw.setAttribute("aria-label", mod.label);
      setSwitchState(sw, Boolean(mod.enabled), !globalEnabled);
      sw.addEventListener("click", async () => {
        if (!currentState?.enabled) return;
        const nextVal = !mod.enabled;
        const res = await sendMessage({ type: "SET_FEATURE_FLAG", key: mod.flag, enabled: nextVal });
        if (res.ok && res.state) {
          render(res.state, currentTabSummary, currentPrivacy, res.modules || currentModules);
        }
      });

      li.append(meta, sw);
      listEl.appendChild(li);
    }
  }

  const btnModulesToggle = document.getElementById("btn-modules-toggle");
  const modulesDrawer = document.getElementById("modules-drawer");
  if (btnModulesToggle && modulesDrawer) {
    btnModulesToggle.addEventListener("click", () => {
      const open = modulesDrawer.hidden;
      modulesDrawer.hidden = !open;
      btnModulesToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  function render(state, tabSummary, privacy, modules) {
    if (privacy !== undefined) currentPrivacy = privacy;
    if (Array.isArray(modules)) currentModules = modules;
    renderPrivacy(currentPrivacy);
    renderModules(currentModules, Boolean(state?.enabled));
    currentState = state;
    currentTabSummary = tabSummary || { total: 0, domains: [] };

    const pauseEntry = activeDomain ? findWhitelistEntry(activeDomain, state.whitelist) : null;
    const isPausedOnSite = Boolean(pauseEntry);
    const repairInfo = activeDomain ? findRepairEntry(activeDomain, state.siteRepairs) : null;
    const isRepairMode = Boolean(repairInfo);

    const status = deriveStatus(state, pauseEntry, repairInfo, currentTabSummary);
    body.setAttribute("data-status", status.code);
    statusLabel.textContent = status.label;
    btnPower.setAttribute("aria-pressed", state.enabled ? "true" : "false");

    if (activeDomain) {
      siteHostnameEl.textContent = activeDomain;
      siteHostnameEl.title = activeDomain;
      setSwitchState(toggleSite, state.enabled && !isPausedOnSite, !state.enabled);
      btnPauseOptions.hidden = !state.enabled || isPausedOnSite;
      if (!state.enabled || isPausedOnSite) {
        pauseMenu.hidden = true;
      }
    } else {
      siteHostnameEl.textContent = "Página del navegador";
      siteHostnameEl.title = "";
      setSwitchState(toggleSite, false, true);
      btnPauseOptions.hidden = true;
      pauseMenu.hidden = true;
    }

    impactSummaryEl.textContent = buildImpactParts(currentTabSummary);
    renderDomainList(currentTabSummary.domains);

    const adsTab = (currentTabSummary.ads || 0) + (currentTabSummary.streaming || 0) + (currentTabSummary.popunder || 0);
    const trackersTab = (currentTabSummary.trackers || 0) + (currentTabSummary.urlClean || 0);

    if (metricTotal) metricTotal.textContent = String(currentTabSummary.total || 0);
    if (metricTrackers) metricTrackers.textContent = String(trackersTab);
    if (metricSaved) {
      const b = Math.max(0, Number(currentTabSummary.savedBytes) || 0);
      if (b >= 1024 * 1024) metricSaved.textContent = `${(b / (1024 * 1024)).toFixed(1)} MB`;
      else if (b >= 1024) metricSaved.textContent = `${Math.round(b / 1024)} KB`;
      else metricSaved.textContent = "0 KB";
    }

    countAds.textContent = String(adsTab);
    countAds.hidden = adsTab === 0;
    countTrackers.textContent = String(trackersTab);
    countTrackers.hidden = trackersTab === 0;

    setSwitchState(toggleAds, state.rulesets.ruleset_ads, !state.enabled);
    setSwitchState(toggleTrackers, state.rulesets.ruleset_trackers, !state.enabled);
    setSwitchState(toggleMalware, state.rulesets.ruleset_malware, !state.enabled);
    malwareLockBadge.hidden = !isRepairMode;

    const canActOnSite = Boolean(activeDomain && state.enabled && !isPausedOnSite);
    btnElementPicker.disabled = !canActOnSite;
    btnRepairSite.disabled = !activeDomain || !state.enabled || isPausedOnSite;
    btnRepairSite.setAttribute("aria-pressed", isRepairMode ? "true" : "false");
    repairLabel.textContent = isRepairMode ? "Restaurar sitio" : "Reparar página";

    const customForSite = activeDomain && state.customCosmeticRules?.[activeDomain];
    btnUndoZapper.hidden = !(Array.isArray(customForSite) && customForSite.length > 0);
  }

  async function refreshState() {
    const res = await sendMessage({ type: "GET_STATE", tabId: activeTabId });
    if (res.ok && res.state) {
      render(res.state, res.tabSummary, res.privacy || null, res.modules || []);
    }
  }

  async function init() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab) {
      activeTabId = tab.id;
      activeDomain = extractSiteDomain(tab.url);
    }
    await refreshState();
  }

  btnPower.addEventListener("click", async () => {
    if (!currentState) return;
    const res = await sendMessage({
      type: "SET_GLOBAL_ENABLED",
      enabled: !currentState.enabled
    });
    if (res.ok) await refreshState();
  });

  toggleSite.addEventListener("click", async () => {
    if (!activeDomain || !currentState?.enabled) return;
    const pauseEntry = findWhitelistEntry(activeDomain, currentState.whitelist);
    const res = pauseEntry
      ? await sendMessage({ type: "RESUME_SITE", domain: pauseEntry.domain || activeDomain })
      : await sendMessage({
          type: "PAUSE_SITE",
          domain: activeDomain,
          mode: "permanent",
          tabId: activeTabId
        });
    pauseMenu.hidden = true;
    if (res.ok && res.state) render(res.state, currentTabSummary);
  });

  btnPauseOptions.addEventListener("click", () => {
    pauseMenu.hidden = !pauseMenu.hidden;
  });

  pauseOpts.forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!activeDomain || !currentState?.enabled) return;
      const mode = btn.dataset.mode;
      const res = await sendMessage({
        type: "PAUSE_SITE",
        domain: activeDomain,
        mode,
        tabId: activeTabId
      });
      pauseMenu.hidden = true;
      if (res.ok && res.state) render(res.state, currentTabSummary);
    });
  });

  btnImpactToggle.addEventListener("click", () => {
    const expanded = btnImpactToggle.getAttribute("aria-expanded") === "true";
    btnImpactToggle.setAttribute("aria-expanded", expanded ? "false" : "true");
    domainInspector.hidden = expanded;
  });

  function bindRulesetToggle(el, rulesetId) {
    el.addEventListener("click", async () => {
      if (!currentState || !currentState.enabled) return;
      const res = await sendMessage({
        type: "SET_RULESET",
        rulesetId,
        enabled: !currentState.rulesets[rulesetId]
      });
      if (res.ok && res.state) render(res.state, currentTabSummary);
    });
  }

  bindRulesetToggle(toggleAds, "ruleset_ads");
  bindRulesetToggle(toggleTrackers, "ruleset_trackers");
  bindRulesetToggle(toggleMalware, "ruleset_malware");

  btnElementPicker.addEventListener("click", () => {
    if (typeof activeTabId !== "number" || activeTabId < 0) return;
    chrome.tabs.sendMessage(activeTabId, { type: "START_ELEMENT_PICKER" }, () => {
      void chrome.runtime.lastError;
      window.close();
    });
  });

  btnRepairSite.addEventListener("click", async () => {
    if (!activeDomain || !currentState?.enabled) return;
    const existing = findRepairEntry(activeDomain, currentState.siteRepairs);
    const res = existing
      ? await sendMessage({ type: "CLEAR_SITE_REPAIR", domain: existing.key })
      : await sendMessage({
          type: "SET_SITE_REPAIR",
          domain: activeDomain,
          cosmeticOff: true,
          scriptletsOff: true,
          cookiesOff: false
        });
    if (res.ok && res.state) {
      render(res.state, currentTabSummary);
    }
  });

  btnUndoZapper.addEventListener("click", async () => {
    if (!activeDomain) return;
    const res = await sendMessage({ type: "UNDO_LAST_COSMETIC", domain: activeDomain });
    if (res.ok && res.state) {
      if (typeof activeTabId === "number" && activeTabId >= 0 && res.removedSelector) {
        chrome.tabs.sendMessage(
          activeTabId,
          { type: "UNDO_ELEMENT_HIDE", selector: res.removedSelector },
          () => void chrome.runtime.lastError
        );
      }
      render(res.state, currentTabSummary);
    }
  });

  btnOptions.addEventListener("click", () => {
    chrome.runtime.openOptionsPage();
    window.close();
  });

  init();
})();
