/**
 * CrystAD — Background Service Worker (Manifest V3)
 * Motor nativo declarativeNetRequest, pausa temporal con chrome.alarms,
 * limpiador de URLs, telemetría diferida y registro de escudos activos.
 */

// Actualizador de listas firmadas (Chrome: importScripts; Firefox: se carga vía background.scripts)
if (typeof importScripts === "function") {
  importScripts("updater.js", "privacy-score.js", "modules.js");
}

const STATIC_RULESETS = [
  "ruleset_ads",
  "ruleset_malware",
  "ruleset_trackers",
  "ruleset_url_cleaner"
];

const ALLOWLIST_ID_START = 10001;
const ALLOWLIST_ID_MAX = 14999;
const TAB_ALLOWLIST_ID_START = 15001;
const TAB_ALLOWLIST_ID_MAX = 15999;
const CUSTOM_BLOCK_ID_START = 20001;
const CUSTOM_BLOCK_ID_MAX = 29999;
const LIVE_ADS_ID_START = 30001;
const LIVE_ADS_MAX = 2500;
const LIVE_MALWARE_ID_START = 32501;
const LIVE_MALWARE_MAX = 1500;
const LIVE_TRACKERS_ID_START = 34001;
const LIVE_TRACKERS_MAX = 500;
const MAX_RECENT_ITEMS = 50;
const FLUSH_DELAY_MS = 1500;
const ALARM_PREFIX = "whitelist_expire_";
const AUTO_UPDATE_ALARM = "crystad_auto_update_filters";

const FEATURE_FLAGS = [
  "cosmeticEnabled",
  "annoyancesEnabled",
  "cookieAutoRejectEnabled",
  "defuserEnabled",
  "fingerprintGuardEnabled",
  "streamingShieldEnabled",
  "clipboardGuardEnabled",
  "fakeButtonGuardEnabled",
  "phishingGuardEnabled",
  "emergingThreatGuardEnabled",
  "webrtcProtectionEnabled"
];

const DEFAULT_STATE = {
  enabled: true,
  rulesets: {
    ruleset_ads: true,
    ruleset_malware: true,
    ruleset_trackers: true,
    ruleset_url_cleaner: true
  },
  cosmeticEnabled: true,
  annoyancesEnabled: true,
  cookieAutoRejectEnabled: true,
  defuserEnabled: true,
  fingerprintGuardEnabled: true,
  fingerprintMode: "standard",
  streamingShieldEnabled: true,
  clipboardGuardEnabled: true,
  fakeButtonGuardEnabled: true,
  phishingGuardEnabled: true,
  emergingThreatGuardEnabled: true,
  webrtcProtectionEnabled: false,
  whitelist: [], // Array<{ domain, mode: 'permanent'|'15m'|'1h'|'tab', expiresAt: number|null, tabId: number|null }>
  siteRepairs: {}, // Record<string, { cosmeticOff: boolean, scriptletsOff: boolean, cookiesOff: boolean, updatedAt: number }>
  customBlocked: [],
  customCosmeticRules: {}, // Record<string, string[]>
  liveFiltersMeta: {
    updatedAt: null,
    adsCount: 0,
    malwareCount: 0,
    trackersCount: 0,
    cosmeticDomains: 0
  },
  stats: {
    total: 0,
    ads: 0,
    malware: 0,
    trackers: 0,
    urlClean: 0,
    cookies: 0,
    clickfix: 0,
    phishing: 0,
    streaming: 0,
    popunder: 0,
    fingerprint: 0,
    miner: 0,
    custom: 0
  },
  recentBlocked: []
};

const RESOURCE_IMPACT_WEIGHTS = {
  script: { bytes: 78 * 1024, ms: 48 },
  media: { bytes: 420 * 1024, ms: 90 },
  sub_frame: { bytes: 115 * 1024, ms: 65 },
  image: { bytes: 46 * 1024, ms: 26 },
  xmlhttprequest: { bytes: 18 * 1024, ms: 24 },
  websocket: { bytes: 12 * 1024, ms: 18 },
  stylesheet: { bytes: 28 * 1024, ms: 22 },
  font: { bytes: 54 * 1024, ms: 30 },
  main_frame: { bytes: 95 * 1024, ms: 60 },
  ping: { bytes: 2 * 1024, ms: 8 },
  other: { bytes: 16 * 1024, ms: 16 }
};

const EVENT_IMPACT_WEIGHTS = {
  streaming: { bytes: 380 * 1024, ms: 85 },
  popunder: { bytes: 90 * 1024, ms: 55 },
  cookies: { bytes: 14 * 1024, ms: 15 },
  urlClean: { bytes: 2 * 1024, ms: 5 },
  clickfix: { bytes: 24 * 1024, ms: 20 },
  phishing: { bytes: 80 * 1024, ms: 40 },
  fingerprint: { bytes: 4 * 1024, ms: 8 },
  miner: { bytes: 120 * 1024, ms: 95 }
};

const STATE_KEYS = Object.keys(DEFAULT_STATE);
const tabMetrics = new Map();
const tabMatchedWatermark = new Map();
const HAS_DEBUG_FEEDBACK = Boolean(chrome.declarativeNetRequest.onRuleMatchedDebug);

let pendingStats = {
  total: 0,
  ads: 0,
  malware: 0,
  trackers: 0,
  urlClean: 0,
  cookies: 0,
  clickfix: 0,
  phishing: 0,
  streaming: 0,
  popunder: 0,
  fingerprint: 0,
  miner: 0,
  custom: 0
};
let pendingRecent = [];
let flushTimer = null;
let cosmeticSitesMap = null;
let cosmeticLoadPromise = null;
let liveCosmeticCache = null;

async function loadCosmeticSites() {
  if (cosmeticSitesMap !== null) return cosmeticSitesMap;
  if (cosmeticLoadPromise) return cosmeticLoadPromise;

  cosmeticLoadPromise = (async () => {
    try {
      const url = chrome.runtime.getURL("rules/cosmetic-sites.json");
      const res = await fetch(url);
      if (!res.ok) throw new Error("Failed to load cosmetic-sites.json");
      const data = await res.json();
      cosmeticSitesMap = data && typeof data === "object" ? data : {};
    } catch {
      cosmeticSitesMap = {};
    } finally {
      cosmeticLoadPromise = null;
    }
    return cosmeticSitesMap;
  })();

  return cosmeticLoadPromise;
}

async function loadLiveCosmeticSites() {
  if (liveCosmeticCache !== null) return liveCosmeticCache;
  try {
    const stored = await chrome.storage.local.get("liveCosmeticSites");
    liveCosmeticCache =
      stored.liveCosmeticSites && typeof stored.liveCosmeticSites === "object"
        ? stored.liveCosmeticSites
        : {};
  } catch {
    liveCosmeticCache = {};
  }
  return liveCosmeticCache;
}

async function loadCustomCosmeticSites() {
  try {
    const stored = await chrome.storage.local.get("customCosmeticRules");
    return stored.customCosmeticRules && typeof stored.customCosmeticRules === "object"
      ? stored.customCosmeticRules
      : {};
  } catch {
    return {};
  }
}

async function getCosmeticCssForHostname(rawHostname) {
  const host = String(rawHostname || "").replace(/^www\./, "").toLowerCase();
  if (!host || !host.includes(".")) return "";

  const [staticMap, liveMap, customMap] = await Promise.all([
    loadCosmeticSites(),
    loadLiveCosmeticSites(),
    loadCustomCosmeticSites()
  ]);
  const parts = host.split(".").filter(Boolean);
  const selectors = [];
  const seen = new Set();

  for (let i = 0; i <= parts.length - 2; i++) {
    const candidate = parts.slice(i).join(".");
    for (const sourceMap of [staticMap, liveMap, customMap]) {
      const list = sourceMap[candidate];
      if (Array.isArray(list)) {
        for (const sel of list) {
          if (sel && !seen.has(sel)) {
            seen.add(sel);
            selectors.push(sel);
          }
        }
      }
    }
  }

  if (selectors.length === 0) return "";
  return `${selectors.join(",\n")} { display: none !important; visibility: hidden !important; height: 0 !important; min-height: 0 !important; overflow: hidden !important; }`;
}

function normalizeDomain(raw) {
  if (!raw || typeof raw !== "string") return "";
  let cleaned = raw.trim().toLowerCase();
  if (!cleaned) return "";

  try {
    if (cleaned.includes("://")) {
      cleaned = new URL(cleaned).hostname;
    } else {
      cleaned = cleaned.split("/")[0].split("?")[0].split("#")[0];
    }
  } catch {
    return "";
  }

  cleaned = cleaned.replace(/:\d+$/, "").replace(/^\*\./, "").replace(/^www\./, "");
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(cleaned)) {
    return "";
  }
  return cleaned;
}

function extractHostname(url) {
  try {
    return new URL(url).hostname.replace(/^www\./, "").toLowerCase();
  } catch {
    return "";
  }
}

function normalizeWhitelist(rawList) {
  if (!Array.isArray(rawList)) return [];
  const seen = new Set();
  const result = [];
  for (const item of rawList) {
    let entry = null;
    if (typeof item === "string") {
      const domain = normalizeDomain(item);
      if (domain) {
        entry = { domain, mode: "permanent", expiresAt: null, tabId: null };
      }
    } else if (item && typeof item === "object") {
      const domain = normalizeDomain(item.domain);
      if (domain) {
        const mode = ["permanent", "15m", "1h", "tab"].includes(item.mode) ? item.mode : "permanent";
        const expiresAt = typeof item.expiresAt === "number" ? item.expiresAt : null;
        const tabId = typeof item.tabId === "number" ? item.tabId : null;
        entry = { domain, mode, expiresAt, tabId };
      }
    }
    if (entry && !seen.has(entry.domain)) {
      seen.add(entry.domain);
      result.push(entry);
    }
  }
  return result;
}

function normalizeSiteRepairs(rawMap) {
  if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) return {};
  const result = {};
  for (const [rawDomain, rawEntry] of Object.entries(rawMap)) {
    const domain = normalizeDomain(rawDomain);
    if (!domain || !rawEntry || typeof rawEntry !== "object") continue;
    const cosmeticOff = Boolean(rawEntry.cosmeticOff);
    const scriptletsOff = Boolean(rawEntry.scriptletsOff);
    const cookiesOff = Boolean(rawEntry.cookiesOff);
    if (!cosmeticOff && !scriptletsOff && !cookiesOff) continue;
    result[domain] = {
      cosmeticOff,
      scriptletsOff,
      cookiesOff,
      updatedAt: typeof rawEntry.updatedAt === "number" ? rawEntry.updatedAt : Date.now()
    };
  }
  return result;
}

function createEmptyTabMetrics() {
  return {
    total: 0,
    ads: 0,
    trackers: 0,
    malware: 0,
    urlClean: 0,
    cookies: 0,
    clickfix: 0,
    phishing: 0,
    streaming: 0,
    popunder: 0,
    fingerprint: 0,
    miner: 0,
    custom: 0,
    savedBytes: 0,
    rawSavedMs: 0,
    domains: new Map()
  };
}

function recordTabEvent(tabId, category, domain, impact) {
  if (typeof tabId !== "number" || tabId < 0) return;
  let metrics = tabMetrics.get(tabId);
  if (!metrics) {
    metrics = createEmptyTabMetrics();
    tabMetrics.set(tabId, metrics);
  }
  metrics.total += 1;
  if (typeof metrics[category] === "number") {
    metrics[category] += 1;
  }
  const bytes = impact?.bytes || 0;
  const ms = impact?.ms || 0;
  metrics.savedBytes += bytes;
  metrics.rawSavedMs += ms;

  if (domain) {
    const existing = metrics.domains.get(domain);
    if (existing) {
      existing.count += 1;
      existing.savedBytes += bytes;
      existing.category = category;
    } else if (metrics.domains.size < 120) {
      metrics.domains.set(domain, {
        domain,
        category,
        count: 1,
        savedBytes: bytes
      });
    }
  }
}

function serializeTabMetrics(metrics) {
  if (!metrics) {
    const empty = createEmptyTabMetrics();
    return {
      total: 0,
      ads: 0,
      trackers: 0,
      malware: 0,
      urlClean: 0,
      cookies: 0,
      clickfix: 0,
      phishing: 0,
      streaming: 0,
      popunder: 0,
      fingerprint: 0,
      miner: 0,
      custom: 0,
      savedBytes: 0,
      savedMs: 0,
      domains: []
    };
  }
  const domains = Array.from(metrics.domains.values())
    .sort((a, b) => b.count - a.count)
    .slice(0, 40);

  return {
    total: metrics.total,
    ads: metrics.ads,
    trackers: metrics.trackers,
    malware: metrics.malware,
    urlClean: metrics.urlClean,
    cookies: metrics.cookies,
    clickfix: metrics.clickfix,
    phishing: metrics.phishing,
    streaming: metrics.streaming,
    popunder: metrics.popunder,
    fingerprint: metrics.fingerprint || 0,
    miner: metrics.miner || 0,
    custom: metrics.custom,
    savedBytes: metrics.savedBytes,
    savedMs: Math.round(metrics.rawSavedMs * 0.45),
    domains
  };
}

function normalizeCustomCosmeticMap(rawMap) {
  if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) return {};
  const result = {};
  for (const [rawDomain, rawList] of Object.entries(rawMap)) {
    const domain = normalizeDomain(rawDomain);
    if (!domain || !Array.isArray(rawList)) continue;
    const clean = [];
    const seen = new Set();
    for (const sel of rawList) {
      if (typeof sel !== "string") continue;
      const trimmed = sel.trim();
      if (!trimmed || trimmed.length > 300 || !hasBalancedBrackets(trimmed)) continue;
      if (!seen.has(trimmed)) {
        seen.add(trimmed);
        clean.push(trimmed);
      }
    }
    if (clean.length > 0) {
      result[domain] = clean;
    }
  }
  return result;
}

async function getState() {
  // Solo las claves de estado: evita cargar listas grandes (signedLists, liveRules, caché cosmética) en cada llamada
  const stored = await chrome.storage.local.get(STATE_KEYS);
  return {
    enabled: typeof stored.enabled === "boolean" ? stored.enabled : DEFAULT_STATE.enabled,
    rulesets: {
      ...DEFAULT_STATE.rulesets,
      ...(stored.rulesets || {})
    },
    cosmeticEnabled:
      typeof stored.cosmeticEnabled === "boolean" ? stored.cosmeticEnabled : DEFAULT_STATE.cosmeticEnabled,
    annoyancesEnabled:
      typeof stored.annoyancesEnabled === "boolean" ? stored.annoyancesEnabled : DEFAULT_STATE.annoyancesEnabled,
    cookieAutoRejectEnabled:
      typeof stored.cookieAutoRejectEnabled === "boolean"
        ? stored.cookieAutoRejectEnabled
        : DEFAULT_STATE.cookieAutoRejectEnabled,
    defuserEnabled:
      typeof stored.defuserEnabled === "boolean" ? stored.defuserEnabled : DEFAULT_STATE.defuserEnabled,
    fingerprintGuardEnabled:
      typeof stored.fingerprintGuardEnabled === "boolean"
        ? stored.fingerprintGuardEnabled
        : DEFAULT_STATE.fingerprintGuardEnabled,
    fingerprintMode: stored.fingerprintMode === "strict" ? "strict" : "standard",
    streamingShieldEnabled:
      typeof stored.streamingShieldEnabled === "boolean"
        ? stored.streamingShieldEnabled
        : DEFAULT_STATE.streamingShieldEnabled,
    clipboardGuardEnabled:
      typeof stored.clipboardGuardEnabled === "boolean"
        ? stored.clipboardGuardEnabled
        : DEFAULT_STATE.clipboardGuardEnabled,
    fakeButtonGuardEnabled:
      typeof stored.fakeButtonGuardEnabled === "boolean"
        ? stored.fakeButtonGuardEnabled
        : DEFAULT_STATE.fakeButtonGuardEnabled,
    phishingGuardEnabled:
      typeof stored.phishingGuardEnabled === "boolean"
        ? stored.phishingGuardEnabled
        : DEFAULT_STATE.phishingGuardEnabled,
    emergingThreatGuardEnabled:
      typeof stored.emergingThreatGuardEnabled === "boolean"
        ? stored.emergingThreatGuardEnabled
        : DEFAULT_STATE.emergingThreatGuardEnabled,
    webrtcProtectionEnabled:
      typeof stored.webrtcProtectionEnabled === "boolean"
        ? stored.webrtcProtectionEnabled
        : DEFAULT_STATE.webrtcProtectionEnabled,
    whitelist: normalizeWhitelist(stored.whitelist),
    siteRepairs: normalizeSiteRepairs(stored.siteRepairs),
    customBlocked: Array.isArray(stored.customBlocked) ? stored.customBlocked : [],
    customCosmeticRules: normalizeCustomCosmeticMap(stored.customCosmeticRules),
    liveFiltersMeta: {
      ...DEFAULT_STATE.liveFiltersMeta,
      ...(stored.liveFiltersMeta || {})
    },
    stats: {
      ...DEFAULT_STATE.stats,
      ...(stored.stats || {})
    },
    recentBlocked: Array.isArray(stored.recentBlocked) ? stored.recentBlocked : []
  };
}

async function ensureDefaults() {
  const current = await chrome.storage.local.get(Object.keys(DEFAULT_STATE));
  const patch = {};
  for (const [key, val] of Object.entries(DEFAULT_STATE)) {
    if (current[key] === undefined) {
      patch[key] = val;
    }
  }
  if (current.rulesets && current.rulesets.ruleset_url_cleaner === undefined) {
    patch.rulesets = { ...DEFAULT_STATE.rulesets, ...current.rulesets };
  }
  if (current.stats && (current.stats.streaming === undefined || current.stats.popunder === undefined || current.stats.cookies === undefined)) {
    patch.stats = { ...DEFAULT_STATE.stats, ...current.stats };
  }
  if (Object.keys(patch).length > 0) {
    await chrome.storage.local.set(patch);
  }
}

async function syncWhitelistAlarms(whitelist) {
  const existingAlarms = await chrome.alarms.getAll();
  const activeDomains = new Set();

  for (const entry of whitelist) {
    if (entry.expiresAt && entry.expiresAt > Date.now()) {
      const alarmName = `${ALARM_PREFIX}${entry.domain}`;
      activeDomains.add(alarmName);
      await chrome.alarms.create(alarmName, { when: entry.expiresAt });
    }
  }

  for (const alarm of existingAlarms) {
    if (alarm.name.startsWith(ALARM_PREFIX) && !activeDomains.has(alarm.name)) {
      await chrome.alarms.clear(alarm.name);
    }
  }
}

async function pruneExpiredWhitelist(state) {
  const now = Date.now();
  const filtered = state.whitelist.filter((entry) => !(entry.expiresAt && entry.expiresAt <= now));
  if (filtered.length !== state.whitelist.length) {
    state.whitelist = filtered;
    await chrome.storage.local.set({ whitelist: filtered });
    await syncDNR(state);
    await syncWhitelistAlarms(filtered);
    return true;
  }
  return false;
}

/** Comparación canónica (claves ordenadas) para detectar reglas realmente modificadas. */
function canonicalRule(rule) {
  const sortKeys = (v) => {
    if (Array.isArray(v)) return v.map(sortKeys);
    if (v && typeof v === "object") {
      return Object.keys(v).sort().reduce((o, k) => ((o[k] = sortKeys(v[k])), o), {});
    }
    return v;
  };
  return JSON.stringify(sortKeys(rule));
}

function diffRules(existing, desired) {
  const existingMap = new Map(existing.map((r) => [r.id, canonicalRule(r)]));
  const desiredIds = new Set(desired.map((r) => r.id));
  const removeRuleIds = existing.filter((r) => !desiredIds.has(r.id)).map((r) => r.id);
  const addRules = [];
  for (const rule of desired) {
    const prev = existingMap.get(rule.id);
    if (prev === undefined) {
      addRules.push(rule);
    } else if (prev !== canonicalRule(rule)) {
      removeRuleIds.push(rule.id);
      addRules.push(rule);
    }
  }
  return { removeRuleIds, addRules };
}

/**
 * Reglas dinámicas incrementales: solo se tocan las que cambian (una única llamada atómica).
 * Si se supera el límite del navegador, se descartan categorías de listas firmadas de menor valor.
 */
async function applyDynamicRulesDiff(existing, baseRules, signedLists, skipCategories) {
  const dropped = [];
  const drop = new Set();
  for (let attempt = 0; attempt <= SIGNED_DROP_ORDER.length; attempt++) {
    const skip = [...skipCategories, ...drop];
    const desired = [...baseRules, ...(signedLists ? buildSignedListRules(signedLists, skip) : [])];
    const { removeRuleIds, addRules } = diffRules(existing, desired);
    if (removeRuleIds.length === 0 && addRules.length === 0) {
      return { dropped, count: desired.length };
    }
    try {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
      return { dropped, count: desired.length };
    } catch (err) {
      const next = SIGNED_DROP_ORDER.find((c) => !drop.has(c) && !skipCategories.includes(c));
      if (!signedLists || !next) throw err;
      drop.add(next);
      dropped.push(next);
    }
  }
  return { dropped, count: 0 };
}

async function applySessionRulesDiff(existing, desired) {
  const { removeRuleIds, addRules } = diffRules(existing, desired);
  if (removeRuleIds.length === 0 && addRules.length === 0) return;
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds, addRules });
}

/**
 * Activa rulesets estáticos respetando el presupuesto global del navegador.
 * Si el conjunto completo no cabe, activa uno a uno por prioridad (malware > trackers > ads) y registra los fallidos.
 */
async function applyEnabledRulesets(enableRulesetIds, disableRulesetIds) {
  const status = { failedRulesets: [], availableStaticRules: null };
  try {
    await chrome.declarativeNetRequest.updateEnabledRulesets({ enableRulesetIds, disableRulesetIds });
  } catch {
    if (disableRulesetIds.length) {
      await chrome.declarativeNetRequest.updateEnabledRulesets({ disableRulesetIds }).catch(() => {});
    }
    const priority = ["ruleset_url_cleaner", "ruleset_malware", "ruleset_trackers", "ruleset_ads"];
    const ordered = [...enableRulesetIds].sort((a, b) => priority.indexOf(a) - priority.indexOf(b));
    for (const id of ordered) {
      try {
        await chrome.declarativeNetRequest.updateEnabledRulesets({ enableRulesetIds: [id] });
      } catch {
        status.failedRulesets.push(id);
      }
    }
  }
  try {
    status.availableStaticRules = await chrome.declarativeNetRequest.getAvailableStaticRuleCount();
  } catch {
    // API no disponible
  }
  return status;
}

async function syncDNR(state) {
  const enableRulesetIds = [];
  const disableRulesetIds = [];

  for (const id of STATIC_RULESETS) {
    if (state.enabled && state.rulesets[id]) {
      enableRulesetIds.push(id);
    } else {
      disableRulesetIds.push(id);
    }
  }

  const dnrStatus = await applyEnabledRulesets(enableRulesetIds, disableRulesetIds);

  const existingDynamic = await chrome.declarativeNetRequest.getDynamicRules();
  const addRules = [];

  const existingSession = await chrome.declarativeNetRequest.getSessionRules();
  const addSessionRules = [];
  let signedLists = null;

  if (state.enabled) {
    const storedLive = await chrome.storage.local.get("liveRules");
    const liveRules = storedLive.liveRules || {};

    const globalWhitelist = state.whitelist.filter((entry) => entry.mode !== "tab");
    const tabWhitelist = state.whitelist.filter(
      (entry) => entry.mode === "tab" && typeof entry.tabId === "number" && entry.tabId >= 0
    );

    globalWhitelist.slice(0, ALLOWLIST_ID_MAX - ALLOWLIST_ID_START + 1).forEach((entry, idx) => {
      addRules.push({
        id: ALLOWLIST_ID_START + idx,
        priority: 100,
        action: { type: "allowAllRequests" },
        condition: {
          urlFilter: `||${entry.domain}^`,
          resourceTypes: ["main_frame", "sub_frame"]
        }
      });
    });

    tabWhitelist.slice(0, TAB_ALLOWLIST_ID_MAX - TAB_ALLOWLIST_ID_START + 1).forEach((entry, idx) => {
      addSessionRules.push({
        id: TAB_ALLOWLIST_ID_START + idx,
        priority: 100,
        action: { type: "allowAllRequests" },
        condition: {
          urlFilter: `||${entry.domain}^`,
          tabIds: [entry.tabId],
          resourceTypes: ["main_frame", "sub_frame"]
        }
      });
    });

    state.customBlocked.slice(0, CUSTOM_BLOCK_ID_MAX - CUSTOM_BLOCK_ID_START + 1).forEach((domain, idx) => {
      addRules.push({
        id: CUSTOM_BLOCK_ID_START + idx,
        priority: 50,
        action: { type: "block" },
        condition: {
          urlFilter: `||${domain}^`,
          resourceTypes: [
            "main_frame",
            "sub_frame",
            "script",
            "image",
            "xmlhttprequest",
            "media",
            "stylesheet",
            "ping",
            "other"
          ]
        }
      });
    });

    if (state.rulesets.ruleset_ads && Array.isArray(liveRules.ads)) {
      addRules.push(...liveRules.ads.slice(0, LIVE_ADS_MAX));
    }
    if (state.rulesets.ruleset_malware && Array.isArray(liveRules.malware)) {
      addRules.push(...liveRules.malware.slice(0, LIVE_MALWARE_MAX));
    }
    if (state.rulesets.ruleset_trackers && Array.isArray(liveRules.trackers)) {
      addRules.push(...liveRules.trackers.slice(0, LIVE_TRACKERS_MAX));
    }

    const storedSigned = await chrome.storage.local.get("signedLists");
    signedLists = storedSigned.signedLists || null;
  }

  // Listas firmadas: respetan los toggles de categoría; el malware siempre activo mientras la protección global lo esté
  const skipCategories = [];
  if (!state.rulesets.ruleset_ads) skipCategories.push("ads");
  if (!state.rulesets.ruleset_trackers) skipCategories.push("trackers", "cname");
  if (!state.rulesets.ruleset_malware) skipCategories.push("malware");

  const dynamicResult = await applyDynamicRulesDiff(existingDynamic, addRules, signedLists, skipCategories);
  dnrStatus.dynamicDropped = dynamicResult.dropped;
  dnrStatus.dynamicRuleCount = dynamicResult.count;

  await applySessionRulesDiff(existingSession, addSessionRules);
  await chrome.storage.local.set({ dnrStatus: { ...dnrStatus, checkedAt: Date.now() } });

  await chrome.declarativeNetRequest.setExtensionActionOptions({
    displayActionCountAsBadgeText: state.enabled
  });

  await chrome.action.setBadgeBackgroundColor({
    color: state.enabled ? "#6366F1" : "#64748B"
  });

  await chrome.action.setTitle({
    title: state.enabled ? "CrystAD — Protección Activa" : "CrystAD — Protección Pausada"
  });
}

async function getWebRTCStatus() {
  if (!chrome.privacy?.network?.webRTCIPHandlingPolicy) {
    return { available: false, levelOfControl: "unavailable", value: null };
  }
  try {
    const details = await chrome.privacy.network.webRTCIPHandlingPolicy.get({});
    return {
      available: true,
      levelOfControl: details?.levelOfControl || "unknown",
      value: details?.value ?? null
    };
  } catch {
    return { available: false, levelOfControl: "unavailable", value: null };
  }
}

async function syncWebRTCPrivacy(state) {
  const status = await getWebRTCStatus();
  if (!status.available) {
    return {
      ok: false,
      status,
      reason: "Permiso 'privacy' no activo. Recarga CrystAD en chrome://extensions."
    };
  }
  if (status.levelOfControl === "controlled_by_other_extensions") {
    return {
      ok: false,
      status,
      reason: "Otra extensión controla actualmente WebRTC en tu navegador."
    };
  }
  if (status.levelOfControl === "not_controllable") {
    return {
      ok: false,
      status,
      reason: "WebRTC está restringido por una política del navegador."
    };
  }

  try {
    if (state.enabled && state.webrtcProtectionEnabled) {
      await chrome.privacy.network.webRTCIPHandlingPolicy.set({
        value: "disable_non_proxied_udp"
      });
    } else {
      await chrome.privacy.network.webRTCIPHandlingPolicy.clear({});
    }
    return { ok: true, status: await getWebRTCStatus() };
  } catch (err) {
    return {
      ok: false,
      status: await getWebRTCStatus(),
      reason: err?.message || "No se pudo actualizar la política WebRTC."
    };
  }
}

async function flushPendingStats() {
  flushTimer = null;
  if (pendingStats.total === 0 && pendingRecent.length === 0) return;

  const delta = pendingStats;
  const newItems = pendingRecent;
  pendingStats = {
    total: 0,
    ads: 0,
    malware: 0,
    trackers: 0,
    urlClean: 0,
    cookies: 0,
    clickfix: 0,
    phishing: 0,
    streaming: 0,
    popunder: 0,
    fingerprint: 0,
    miner: 0,
    custom: 0
  };
  pendingRecent = [];

  const state = await getState();
  const updatedStats = {
    total: state.stats.total + delta.total,
    ads: state.stats.ads + delta.ads,
    malware: state.stats.malware + delta.malware,
    trackers: state.stats.trackers + delta.trackers,
    urlClean: state.stats.urlClean + delta.urlClean,
    cookies: (state.stats.cookies || 0) + (delta.cookies || 0),
    clickfix: state.stats.clickfix + delta.clickfix,
    phishing: (state.stats.phishing || 0) + (delta.phishing || 0),
    streaming: (state.stats.streaming || 0) + (delta.streaming || 0),
    popunder: (state.stats.popunder || 0) + (delta.popunder || 0),
    fingerprint: (state.stats.fingerprint || 0) + (delta.fingerprint || 0),
    miner: (state.stats.miner || 0) + (delta.miner || 0),
    custom: state.stats.custom + delta.custom
  };

  const updatedRecent = [...newItems, ...state.recentBlocked].slice(0, MAX_RECENT_ITEMS);

  await chrome.storage.local.set({
    stats: updatedStats,
    recentBlocked: updatedRecent
  });
}

function scheduleFlush() {
  if (flushTimer !== null) return;
  flushTimer = setTimeout(() => {
    flushPendingStats().catch(() => {});
  }, FLUSH_DELAY_MS);
}

function classifyRule(rule) {
  if (!rule) return null;
  const { rulesetId, ruleId } = rule;
  if (rulesetId === "_dynamic") {
    if (ruleId >= ALLOWLIST_ID_START && ruleId <= ALLOWLIST_ID_MAX) {
      return null;
    }
    if (ruleId >= LIVE_ADS_ID_START && ruleId < LIVE_ADS_ID_START + LIVE_ADS_MAX) {
      return "ads";
    }
    if (ruleId >= LIVE_MALWARE_ID_START && ruleId < LIVE_MALWARE_ID_START + LIVE_MALWARE_MAX) {
      return "malware";
    }
    if (ruleId >= LIVE_TRACKERS_ID_START && ruleId < LIVE_TRACKERS_ID_START + LIVE_TRACKERS_MAX) {
      return "trackers";
    }
    const signedCat = classifySignedRuleId(ruleId);
    if (signedCat) return signedCat;
    return "custom";
  }
  if (rulesetId === "_session") {
    return null;
  }
  if (rulesetId === "ruleset_ads") return "ads";
  if (rulesetId === "ruleset_malware") return "malware";
  if (rulesetId === "ruleset_trackers") return "trackers";
  if (rulesetId === "ruleset_url_cleaner") return "urlClean";
  return null;
}

if (chrome.declarativeNetRequest.onRuleMatchedDebug) {
  chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
    const category = classifyRule(info.rule);
    if (!category) return;

    const tabId = info.request?.tabId ?? -1;
    const domain = extractHostname(info.request?.url || "");
    const reqType = info.request?.type || "other";
    const impact =
      category === "urlClean"
        ? EVENT_IMPACT_WEIGHTS.urlClean
        : RESOURCE_IMPACT_WEIGHTS[reqType] || RESOURCE_IMPACT_WEIGHTS.other;

    if (tabId >= 0) {
      recordTabEvent(tabId, category, domain, impact);
    }

    pendingStats.total += 1;
    pendingStats[category] += 1;

    if (domain) {
      pendingRecent.unshift({
        domain,
        category,
        timestamp: Date.now(),
        tabId
      });
      if (pendingRecent.length > MAX_RECENT_ITEMS) {
        pendingRecent.length = MAX_RECENT_ITEMS;
      }
    }

    scheduleFlush();
  });
}

// Expiración automática de pausas temporales y sincronización periódica cada 24h
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === AUTO_UPDATE_ALARM || alarm.name === LISTS_RETRY_ALARM) {
    const state = await getState();
    if (state.enabled) {
      await refreshFilters().catch(() => {});
    }
    return;
  }
  if (!alarm.name.startsWith(ALARM_PREFIX)) return;
  const state = await getState();
  await pruneExpiredWhitelist(state);
});

/**
 * En builds empaquetados (Chrome Web Store / AMO), onRuleMatchedDebug no existe.
 * Sincronizamos los bloqueos reales de la pestaña usando getMatchedRules({ tabId, minTimeStamp })
 * con una marca de agua por pestaña para no contar dos veces y mantener estadísticas globales.
 */
async function syncTabMatchedStats(tabId) {
  if (HAS_DEBUG_FEEDBACK || typeof tabId !== "number" || tabId < 0) return;
  if (!chrome.declarativeNetRequest?.getMatchedRules) return;
  try {
    const minTimeStamp = tabMatchedWatermark.get(tabId) || 0;
    const matched = await chrome.declarativeNetRequest.getMatchedRules({ tabId, minTimeStamp });
    const list = matched.rulesMatchedInfo || [];
    if (list.length === 0) return;
    let maxTs = minTimeStamp;
    let added = 0;
    for (const item of list) {
      if (typeof item.timeStamp === "number" && item.timeStamp <= minTimeStamp) continue;
      if (typeof item.timeStamp === "number" && item.timeStamp > maxTs) maxTs = item.timeStamp;
      const category = classifyRule(item.rule);
      if (!category) continue;
      const impact =
        category === "urlClean" ? EVENT_IMPACT_WEIGHTS.urlClean : RESOURCE_IMPACT_WEIGHTS.other;
      recordTabEvent(tabId, category, "", impact);
      pendingStats.total += 1;
      pendingStats[category] = (pendingStats[category] || 0) + 1;
      added += 1;
    }
    if (maxTs > minTimeStamp) {
      tabMatchedWatermark.set(tabId, maxTs);
    }
    if (added > 0) scheduleFlush();
  } catch {
    // getMatchedRules puede no estar disponible en pestañas internas
  }
}

// Limpieza de contadores y pausas "solo esta pestaña" al cerrar pestañas
chrome.tabs.onRemoved.addListener(async (tabId) => {
  await syncTabMatchedStats(tabId).catch(() => {});
  tabMetrics.delete(tabId);
  tabMatchedWatermark.delete(tabId);
  const state = await getState();
  const nextWhitelist = state.whitelist.filter(
    (entry) => !(entry.mode === "tab" && entry.tabId === tabId)
  );
  if (nextWhitelist.length !== state.whitelist.length) {
    state.whitelist = nextWhitelist;
    await chrome.storage.local.set({ whitelist: nextWhitelist });
    await syncDNR(state);
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading") {
    tabMetrics.set(tabId, createEmptyTabMetrics());
    tabMatchedWatermark.set(tabId, Date.now());
  } else if (changeInfo.status === "complete") {
    syncTabMatchedStats(tabId).catch(() => {});
  }
});

async function ensureAutoUpdateAlarm() {
  const existing = await chrome.alarms.get(AUTO_UPDATE_ALARM);
  // Cada 12 h con jitter inicial (evita picos simultáneos en el hosting estático)
  if (!existing || existing.periodInMinutes !== 720) {
    await chrome.alarms.create(AUTO_UPDATE_ALARM, {
      delayInMinutes: 2 + Math.floor(Math.random() * 28),
      periodInMinutes: 720
    });
  }
}

async function initializeExtension() {
  await ensureDefaults();
  const state = await getState();
  // Al reiniciar navegador, eliminar pausas ligadas a pestañas antiguas
  const cleaned = state.whitelist.filter((entry) => entry.mode !== "tab");
  if (cleaned.length !== state.whitelist.length) {
    state.whitelist = cleaned;
    await chrome.storage.local.set({ whitelist: cleaned });
  }
  await pruneExpiredWhitelist(state);
  await syncDNR(state);
  await reconcileContentModules(state).catch(() => {});
  await syncWebRTCPrivacy(state);
  await syncWhitelistAlarms(state.whitelist);
  await ensureAutoUpdateAlarm();
}

chrome.runtime.onInstalled.addListener(() => {
  initializeExtension().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  initializeExtension().catch(() => {});
});

async function getTabSummary(tabId) {
  if (typeof tabId !== "number" || tabId < 0) {
    return serializeTabMetrics(null);
  }
  await syncTabMatchedStats(tabId);
  if (tabMetrics.has(tabId)) {
    return serializeTabMetrics(tabMetrics.get(tabId));
  }
  const metrics = createEmptyTabMetrics();
  try {
    const matched = await chrome.declarativeNetRequest.getMatchedRules({ tabId });
    for (const item of matched.rulesMatchedInfo || []) {
      const category = classifyRule(item.rule);
      if (!category) continue;
      const impact =
        category === "urlClean" ? EVENT_IMPACT_WEIGHTS.urlClean : RESOURCE_IMPACT_WEIGHTS.other;
      metrics.total += 1;
      if (typeof metrics[category] === "number") {
        metrics[category] += 1;
      }
      metrics.savedBytes += impact.bytes;
      metrics.rawSavedMs += impact.ms;
    }
    tabMetrics.set(tabId, metrics);
  } catch {
    // getMatchedRules puede no estar disponible sin permiso o en pestañas especiales
  }
  return serializeTabMetrics(metrics);
}

const LIVE_FILTER_SOURCES = [
  {
    name: "URLHaus Abuse.ch",
    url: "https://urlhaus.abuse.ch/downloads/hostfile/",
    category: "malware",
    plainDomains: true
  },
  {
    name: "uBlock Quick Fixes",
    url: "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/quick-fixes.txt",
    category: "ads",
    allowPaths: true,
    extractCosmetic: true
  },
  {
    name: "EasyList Spanish",
    url: "https://easylist-downloads.adblockplus.org/easylistspanish.txt",
    category: "ads",
    allowPaths: true,
    extractCosmetic: true
  },
  {
    name: "uBlock Badware Risks",
    url: "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
    category: "malware",
    allowDocAll: true
  },
  {
    name: "Phishing Army",
    url: "https://phishing.army/download/phishing_army_blocklist.txt",
    category: "malware",
    plainDomains: true
  },
  {
    name: "EasyPrivacy",
    url: "https://easylist.to/easylist/easyprivacy.txt",
    category: "trackers",
    allowPaths: true
  }
];

const LIVE_SAFETY_ALLOWLIST = new Set([
  "google.com", "googleapis.com", "gstatic.com", "youtube.com", "ytimg.com",
  "github.com", "githubusercontent.com", "cloudflare.com", "microsoft.com",
  "apple.com", "amazon.com", "twitch.tv", "kick.com", "pivigames.blog",
  "instant-gaming.com", "wordpress.com", "wp.com", "discord.com", "discord.gg",
  "telegram.org", "t.me", "facebook.com", "instagram.com", "twitter.com",
  "x.com", "reddit.com", "wikipedia.org", "mozilla.org", "w3.org",
  "jsdelivr.net", "cdnjs.cloudflare.com", "unpkg.com"
]);

const LIVE_RESOURCE_MAP = {
  script: "script",
  image: "image",
  xmlhttprequest: "xmlhttprequest",
  xhr: "xmlhttprequest",
  subdocument: "sub_frame",
  media: "media",
  ping: "ping",
  stylesheet: "stylesheet",
  font: "font",
  object: "object",
  other: "other"
};

const LIVE_DEFAULT_RESOURCE_TYPES = {
  ads: ["script", "image", "sub_frame", "xmlhttprequest", "ping", "other", "media"],
  malware: ["main_frame", "sub_frame", "script", "image", "xmlhttprequest", "websocket", "other", "media"],
  trackers: ["script", "image", "sub_frame", "xmlhttprequest", "ping", "other"]
};

const LIVE_HOST_RX = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
const LIVE_PURE_RX = /^\|\|([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\^(?:\$(.*))?$/;
const LIVE_PATH_RX = /^\|\|([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(\/[^$]*?)(?:\$(.*))?$/;
const LIVE_EXC_RX = /^@@\|\|([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)\^(?:\$(.*))?$/;
const LIVE_PLAIN_RX = /^(?:(?:0\.0\.0\.0|127\.0\.0\.1)\s+)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)$/;
const LIVE_ASCII_URL_RX = /^[\x21-\x7E]+$/;
const LIVE_ASCII_TEXT_RX = /^[\x20-\x7E]+$/;
const LIVE_BAD_PATH_RX = /[\{\}\(\)\[\]\\]/;
const LIVE_PROCEDURAL_MARKERS = [
  "+js(", ":has-text(", ":xpath(", ":style(", ":upward(", ":matches-",
  ":remove(", ":-abp-", ":watch-attr", ":min-text-length", ":others",
  ":nth-ancestor"
];

function hasBalancedBrackets(text) {
  let paren = 0;
  let sq = 0;
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      continue;
    }
    if (inSingle || inDouble) continue;
    if (ch === "(") paren++;
    else if (ch === ")") {
      if (--paren < 0) return false;
    } else if (ch === "[") sq++;
    else if (ch === "]") {
      if (--sq < 0) return false;
    }
  }
  return paren === 0 && sq === 0 && !inSingle && !inDouble;
}

function parseLiveAbpOptions(optsRaw, allowDocAll) {
  let thirdParty = false;
  let initDomains = null;
  let exclDomains = null;
  let resTypes = null;

  if (!optsRaw) {
    return { valid: true, thirdParty, initDomains, exclDomains, resTypes };
  }

  const parts = optsRaw.split(",");
  for (const rawOpt of parts) {
    const o = rawOpt.trim();
    if (!o) continue;

    if (o === "third-party" || o === "3p" || o === "~first-party" || o === "~1p") {
      thirdParty = true;
      continue;
    }
    if (o === "match-case") continue;
    if (allowDocAll && (o === "doc" || o === "document" || o === "all")) continue;

    if (LIVE_RESOURCE_MAP[o]) {
      if (!resTypes) resTypes = [];
      const mapped = LIVE_RESOURCE_MAP[o];
      if (!resTypes.includes(mapped)) resTypes.push(mapped);
      continue;
    }

    if (o.startsWith("domain=")) {
      const spec = o.slice(7);
      if (!spec) return { valid: false };
      for (const rawDom of spec.split("|")) {
        const entry = rawDom.trim();
        if (!entry) return { valid: false };
        if (entry.startsWith("~")) {
          const clean = entry.slice(1);
          if (!LIVE_HOST_RX.test(clean)) return { valid: false };
          if (!exclDomains) exclDomains = [];
          if (!exclDomains.includes(clean)) exclDomains.push(clean);
        } else {
          if (!LIVE_HOST_RX.test(entry)) return { valid: false };
          if (!initDomains) initDomains = [];
          if (!initDomains.includes(entry)) initDomains.push(entry);
        }
      }
      continue;
    }

    return { valid: false };
  }

  return { valid: true, thirdParty, initDomains, exclDomains, resTypes };
}

function extractLiveCosmetic(lines, cosmeticMap, maxDomains = 1500, maxPerDomain = 20) {
  let domainCount = Object.keys(cosmeticMap).length;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line[0] === "!" || line[0] === "[") continue;
    const idx = line.indexOf("##");
    if (idx <= 0) continue;
    if (line.includes("#@#") || line.includes("#?#") || line.includes("#%#") || line.includes("#@$#")) continue;

    const domainsPart = line.slice(0, idx).trim().toLowerCase();
    const selector = line.slice(idx + 2).trim();
    if (!selector || selector.length > 240 || selector[0] === "^" || selector[0] === "+") continue;
    if (!LIVE_ASCII_TEXT_RX.test(selector)) continue;

    const lowerSel = selector.toLowerCase();
    if (LIVE_PROCEDURAL_MARKERS.some((m) => lowerSel.includes(m))) continue;
    if (!hasBalancedBrackets(selector)) continue;

    const tokens = domainsPart.split(",");
    const validDomains = [];
    let skip = false;
    for (const dt of tokens) {
      const d = dt.trim();
      if (!d) continue;
      if (d[0] === "~" || d.includes("*") || !LIVE_HOST_RX.test(d)) {
        skip = true;
        break;
      }
      validDomains.push(d);
    }
    if (skip || validDomains.length === 0) continue;

    for (const dom of validDomains) {
      let list = cosmeticMap[dom];
      if (!list) {
        if (domainCount >= maxDomains) continue;
        list = [];
        cosmeticMap[dom] = list;
        domainCount++;
      }
      if (list.length < maxPerDomain && !list.includes(selector)) {
        list.push(selector);
      }
    }
  }
}

async function fetchTextWithTimeout(url, timeoutMs = 25000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { cache: "no-store", signal: controller.signal });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

async function updateLiveFilters() {
  const fetched = await Promise.allSettled(
    LIVE_FILTER_SOURCES.map(async (src) => {
      const text = await fetchTextWithTimeout(src.url);
      return { src, lines: text.split(/\r?\n/) };
    })
  );

  const okResults = [];
  for (const item of fetched) {
    if (item.status === "fulfilled" && Array.isArray(item.value.lines)) {
      okResults.push(item.value);
    }
  }

  if (okResults.length === 0) {
    return {
      ok: false,
      error: "No se pudo descargar ninguna lista de filtros. Verifica tu conexión a internet."
    };
  }

  const exceptions = new Set();
  for (const { src, lines } of okResults) {
    if (src.plainDomains) continue;
    for (const raw of lines) {
      const line = raw.trim();
      if (!line.startsWith("@@||")) continue;
      const m = LIVE_EXC_RX.exec(line.toLowerCase());
      if (!m) continue;
      const opts = m[2] || "";
      if (!opts || (!opts.startsWith("domain=") && !opts.includes(",domain="))) {
        exceptions.add(m[1]);
      }
    }
  }

  const buckets = { ads: [], malware: [], trackers: [] };
  const caps = { ads: LIVE_ADS_MAX, malware: LIVE_MALWARE_MAX, trackers: LIVE_TRACKERS_MAX };
  const idStarts = {
    ads: LIVE_ADS_ID_START,
    malware: LIVE_MALWARE_ID_START,
    trackers: LIVE_TRACKERS_ID_START
  };
  const priorities = { ads: 1, malware: 2, trackers: 1 };

  const seenDomains = {
    ads: new Set(),
    malware: new Set(),
    trackers: new Set()
  };
  const seenKeys = new Set();
  const liveCosmeticSites = {};

  for (const { src, lines } of okResults) {
    const cat = src.category;
    const list = buckets[cat];
    const cap = caps[cat];
    const defaultTypes = LIVE_DEFAULT_RESOURCE_TYPES[cat];
    const priority = priorities[cat];

    if (src.extractCosmetic) {
      extractLiveCosmetic(lines, liveCosmeticSites);
    }

    for (const raw of lines) {
      if (list.length >= cap) break;
      const line = raw.trim();
      if (!line) continue;
      const first = line[0];
      if (first === "!" || first === "#" || first === "[" || first === "@" || first === "/") continue;

      if (src.plainDomains) {
        const pm = LIVE_PLAIN_RX.exec(line.toLowerCase());
        if (!pm) continue;
        const dom = pm[1];
        if (dom.length > 253 || LIVE_SAFETY_ALLOWLIST.has(dom) || exceptions.has(dom)) continue;
        if (seenDomains[cat].has(dom)) continue;
        const uf = `||${dom}^`;
        const rk = `${cat}|${uf}|0`;
        if (seenKeys.has(rk)) continue;
        seenKeys.add(rk);
        seenDomains[cat].add(dom);
        list.push({
          id: idStarts[cat] + list.length,
          priority,
          action: { type: "block" },
          condition: { urlFilter: uf, resourceTypes: defaultTypes }
        });
        continue;
      }

      if (line.includes("##") || line.includes("#@#") || line.includes("#?#") || line.includes("#%#")) {
        continue;
      }
      if (!line.startsWith("||")) continue;

      const lower = line.toLowerCase();
      const mPure = LIVE_PURE_RX.exec(lower);
      if (mPure) {
        const dom = mPure[1];
        if (dom.length > 253 || LIVE_SAFETY_ALLOWLIST.has(dom) || exceptions.has(dom)) continue;
        if (seenDomains[cat].has(dom)) continue;

        const opts = parseLiveAbpOptions(mPure[2] || "", Boolean(src.allowDocAll));
        if (!opts.valid) continue;

        const uf = `||${dom}^`;
        const types = opts.resTypes && opts.resTypes.length > 0 ? opts.resTypes : defaultTypes;
        const rk = `${cat}|${uf}|${opts.thirdParty ? 1 : 0}|${opts.initDomains?.join(",") || ""}|${opts.exclDomains?.join(",") || ""}|${types.join(",")}`;
        if (seenKeys.has(rk)) continue;
        seenKeys.add(rk);

        if (!opts.thirdParty && !opts.initDomains && !opts.exclDomains && !opts.resTypes) {
          seenDomains[cat].add(dom);
        }

        const condition = { urlFilter: uf, resourceTypes: types };
        if (opts.thirdParty) condition.domainType = "thirdParty";
        if (opts.initDomains && opts.initDomains.length > 0) condition.initiatorDomains = opts.initDomains;
        if (opts.exclDomains && opts.exclDomains.length > 0) condition.excludedInitiatorDomains = opts.exclDomains;

        list.push({
          id: idStarts[cat] + list.length,
          priority,
          action: { type: "block" },
          condition
        });
        continue;
      }

      if (src.allowPaths) {
        const mPath = LIVE_PATH_RX.exec(lower);
        if (!mPath) continue;
        const dom = mPath[1];
        const pathPart = mPath[2];
        const optsRaw = mPath[3] || "";

        if (!pathPart || pathPart.length < 3 || pathPart === "/*" || pathPart === "/^") continue;
        if (LIVE_BAD_PATH_RX.test(pathPart)) continue;

        const uf = `||${dom}${pathPart}`;
        if (uf.length > 200 || !LIVE_ASCII_URL_RX.test(uf)) continue;
        if (exceptions.has(dom) || seenDomains[cat].has(dom)) continue;

        const opts = parseLiveAbpOptions(optsRaw, Boolean(src.allowDocAll));
        if (!opts.valid) continue;

        const types = opts.resTypes && opts.resTypes.length > 0 ? opts.resTypes : defaultTypes;
        const rk = `${cat}|${uf}|${opts.thirdParty ? 1 : 0}|${opts.initDomains?.join(",") || ""}|${opts.exclDomains?.join(",") || ""}|${types.join(",")}`;
        if (seenKeys.has(rk)) continue;
        seenKeys.add(rk);

        const condition = { urlFilter: uf, resourceTypes: types };
        if (opts.thirdParty) condition.domainType = "thirdParty";
        if (opts.initDomains && opts.initDomains.length > 0) condition.initiatorDomains = opts.initDomains;
        if (opts.exclDomains && opts.exclDomains.length > 0) condition.excludedInitiatorDomains = opts.exclDomains;

        list.push({
          id: idStarts[cat] + list.length,
          priority,
          action: { type: "block" },
          condition
        });
      }
    }
  }

  const liveFiltersMeta = {
    updatedAt: Date.now(),
    adsCount: buckets.ads.length,
    malwareCount: buckets.malware.length,
    trackersCount: buckets.trackers.length,
    cosmeticDomains: Object.keys(liveCosmeticSites).length
  };

  liveCosmeticCache = liveCosmeticSites;

  await chrome.storage.local.set({
    liveRules: buckets,
    liveCosmeticSites,
    liveFiltersMeta
  });

  const state = await getState();
  await syncDNR(state);

  return {
    ok: true,
    state,
    meta: liveFiltersMeta,
    sourcesOk: okResults.length,
    sourcesTotal: LIVE_FILTER_SOURCES.length
  };
}

async function getListsStatus() {
  const { signedListsMeta, dnrStatus } = await chrome.storage.local.get(["signedListsMeta", "dnrStatus"]);
  return { signed: signedListsMeta || null, dnr: dnrStatus || null };
}

/**
 * Actualización unificada: primero listas firmadas (ligero, verificado); el parseo en el
 * dispositivo (updateLiveFilters) queda solo como arranque si nunca hubo una lista firmada válida.
 */
async function refreshFilters() {
  const signed = await updateSignedLists();
  if (signed.ok) {
    let state = await getState();
    if (signed.updated) {
      await syncDNR(state);
      state = await getState();
    }
    const meta = (await getListsStatus()).signed || {};
    const c = meta.counts || {};
    const total = (c.ads || 0) + (c.trackers || 0) + (c.malware || 0) + (c.cname || 0);
    return {
      ok: true,
      state,
      signed: true,
      updated: Boolean(signed.updated),
      message: signed.updated
        ? `Listas firmadas v${signed.version} verificadas y aplicadas (${total.toLocaleString("es-ES")} dominios).`
        : `Ya tienes la versión más reciente (v${signed.version}).`
    };
  }
  const { signedListsMeta } = await chrome.storage.local.get("signedListsMeta");
  if (!signedListsMeta?.version) {
    const legacy = await updateLiveFilters();
    if (legacy.ok) {
      const m = legacy.meta || {};
      const totalLive = (m.adsCount || 0) + (m.malwareCount || 0) + (m.trackersCount || 0);
      legacy.message = `Filtros actualizados (${legacy.sourcesOk}/${legacy.sourcesTotal} fuentes): +${totalLive.toLocaleString("es-ES")} reglas en vivo aplicadas.`;
    }
    return legacy;
  }
  return { ok: false, error: `${signed.error}. Se conserva la última lista verificada (v${signedListsMeta.version}).` };
}

async function handleMessage(msg, sender) {
  if (!msg || typeof msg.type !== "string") {
    return { ok: false, error: "Mensaje inválido" };
  }

  switch (msg.type) {
    case "GET_TAB_ID": {
      return { ok: true, tabId: sender?.tab?.id ?? null };
    }

    case "GET_SITE_COSMETIC": {
      const css = await getCosmeticCssForHostname(msg.hostname || extractHostname(sender?.url || ""));
      return { ok: true, css };
    }

    case "UPDATE_LIVE_FILTERS": {
      return refreshFilters();
    }

    case "GET_STATE": {
      if (flushTimer !== null) {
        clearTimeout(flushTimer);
        await flushPendingStats();
      }
      const state = await getState();
      await pruneExpiredWhitelist(state);
      let webrtcStatus = await getWebRTCStatus();
      if (
        state.enabled &&
        state.webrtcProtectionEnabled &&
        webrtcStatus.available &&
        webrtcStatus.levelOfControl === "controllable_by_this_extension"
      ) {
        const synced = await syncWebRTCPrivacy(state);
        if (synced.status) webrtcStatus = synced.status;
      }
      const tabSummary =
        typeof msg.tabId === "number" ? await getTabSummary(msg.tabId) : serializeTabMetrics(null);
      let tabUrl = "";
      if (typeof msg.tabId === "number" && msg.tabId >= 0) {
        tabUrl = await chrome.tabs.get(msg.tabId).then((t) => t.url || "").catch(() => "");
      }
      const privacy = computePrivacyScore(tabSummary, tabUrl);
      const modules = describeModules(state);
      return { ok: true, state, tabCount: tabSummary.total, tabSummary, webrtcStatus, listsStatus: await getListsStatus(), privacy, modules };
    }

    case "SET_GLOBAL_ENABLED": {
      const state = await getState();
      state.enabled = Boolean(msg.enabled);
      await chrome.storage.local.set({ enabled: state.enabled });
      await syncDNR(state);
      await reconcileContentModules(state).catch(() => {});
      const webrtcSync = await syncWebRTCPrivacy(state);
      return {
        ok: true,
        state,
        modules: describeModules(state),
        webrtcStatus: webrtcSync.status,
        warning: webrtcSync.ok ? undefined : webrtcSync.reason
      };
    }

    case "SET_RULESET": {
      if (!STATIC_RULESETS.includes(msg.rulesetId)) {
        return { ok: false, error: "Lista de filtros desconocida" };
      }
      const state = await getState();
      state.rulesets[msg.rulesetId] = Boolean(msg.enabled);
      await chrome.storage.local.set({ rulesets: state.rulesets });
      await syncDNR(state);
      return { ok: true, state };
    }

    case "SET_COSMETIC": {
      const state = await getState();
      state.cosmeticEnabled = Boolean(msg.enabled);
      await chrome.storage.local.set({ cosmeticEnabled: state.cosmeticEnabled });
      return { ok: true, state };
    }

    case "SET_FEATURE_FLAG": {
      if (!FEATURE_FLAGS.includes(msg.key)) {
        return { ok: false, error: "Escudo desconocido" };
      }
      const state = await getState();
      state[msg.key] = Boolean(msg.enabled);
      await chrome.storage.local.set({ [msg.key]: state[msg.key] });
      if (MODULE_FLAGS.includes(msg.key)) {
        await reconcileContentModules(state).catch(() => {});
      }
      let webrtcSync = null;
      if (msg.key === "webrtcProtectionEnabled") {
        webrtcSync = await syncWebRTCPrivacy(state);
      }
      return {
        ok: true,
        state,
        modules: describeModules(state),
        webrtcStatus: webrtcSync ? webrtcSync.status : await getWebRTCStatus(),
        warning: webrtcSync && !webrtcSync.ok ? webrtcSync.reason : undefined
      };
    }

    case "SET_FINGERPRINT_MODE": {
      const mode = msg.mode === "strict" ? "strict" : "standard";
      const state = await getState();
      state.fingerprintMode = mode;
      await chrome.storage.local.set({ fingerprintMode: mode });
      return { ok: true, state };
    }

    case "PAUSE_SITE": {
      const domain = normalizeDomain(msg.domain);
      if (!domain) return { ok: false, error: "Dominio no válido" };

      const mode = ["15m", "1h", "tab", "permanent"].includes(msg.mode) ? msg.mode : "permanent";
      let expiresAt = null;
      if (mode === "15m") expiresAt = Date.now() + 15 * 60 * 1000;
      if (mode === "1h") expiresAt = Date.now() + 60 * 60 * 1000;
      const tabId = mode === "tab" && typeof msg.tabId === "number" ? msg.tabId : null;

      const state = await getState();
      const filtered = state.whitelist.filter((e) => e.domain !== domain);
      state.whitelist = [{ domain, mode, expiresAt, tabId }, ...filtered];
      await chrome.storage.local.set({ whitelist: state.whitelist });
      await syncDNR(state);
      await syncWhitelistAlarms(state.whitelist);
      return { ok: true, state };
    }

    case "RESUME_SITE": {
      const domain = normalizeDomain(msg.domain);
      if (!domain) return { ok: false, error: "Dominio no válido" };
      const state = await getState();
      state.whitelist = state.whitelist.filter((e) => e.domain !== domain);
      await chrome.storage.local.set({ whitelist: state.whitelist });
      await syncDNR(state);
      await syncWhitelistAlarms(state.whitelist);
      return { ok: true, state };
    }

    case "TOGGLE_WHITELIST": {
      const domain = normalizeDomain(msg.domain);
      if (!domain) return { ok: false, error: "Dominio no válido" };
      const state = await getState();
      const exists = state.whitelist.some((e) => e.domain === domain);
      if (exists) {
        state.whitelist = state.whitelist.filter((e) => e.domain !== domain);
      } else {
        const mode = ["15m", "1h", "tab", "permanent"].includes(msg.mode) ? msg.mode : "permanent";
        let expiresAt = null;
        if (mode === "15m") expiresAt = Date.now() + 15 * 60 * 1000;
        if (mode === "1h") expiresAt = Date.now() + 60 * 60 * 1000;
        state.whitelist = [{ domain, mode, expiresAt, tabId: null }, ...state.whitelist];
      }
      await chrome.storage.local.set({ whitelist: state.whitelist });
      await syncDNR(state);
      await syncWhitelistAlarms(state.whitelist);
      return { ok: true, state, whitelisted: !exists };
    }

    case "ADD_CUSTOM_BLOCK": {
      const domain = normalizeDomain(msg.domain);
      if (!domain) {
        return { ok: false, error: "Introduce un dominio válido (ej. anuncios.ejemplo.com)" };
      }
      const state = await getState();
      if (state.customBlocked.includes(domain)) {
        return { ok: false, error: "El dominio ya está en la lista de bloqueo" };
      }
      state.customBlocked = [domain, ...state.customBlocked];
      await chrome.storage.local.set({ customBlocked: state.customBlocked });
      await syncDNR(state);
      return { ok: true, state };
    }

    case "REMOVE_CUSTOM_BLOCK": {
      const domain = normalizeDomain(msg.domain);
      const state = await getState();
      state.customBlocked = state.customBlocked.filter((d) => d !== domain);
      await chrome.storage.local.set({ customBlocked: state.customBlocked });
      await syncDNR(state);
      return { ok: true, state };
    }

    case "ADD_CUSTOM_COSMETIC": {
      const domain = normalizeDomain(msg.domain);
      const selector = typeof msg.selector === "string" ? msg.selector.trim() : "";
      if (!domain) {
        return { ok: false, error: "Dominio no válido" };
      }
      if (!selector || selector.length > 300 || !hasBalancedBrackets(selector)) {
        return { ok: false, error: "Selector CSS no válido" };
      }
      const state = await getState();
      const map = { ...state.customCosmeticRules };
      const list = Array.isArray(map[domain]) ? [...map[domain]] : [];
      if (!list.includes(selector)) {
        list.unshift(selector);
      }
      map[domain] = list.slice(0, 100);
      await chrome.storage.local.set({ customCosmeticRules: map });
      state.customCosmeticRules = map;
      return { ok: true, state };
    }

    case "REMOVE_CUSTOM_COSMETIC": {
      const domain = normalizeDomain(msg.domain);
      const selector = typeof msg.selector === "string" ? msg.selector.trim() : "";
      const state = await getState();
      const map = { ...state.customCosmeticRules };
      if (domain && Array.isArray(map[domain])) {
        const filtered = map[domain].filter((s) => s !== selector);
        if (filtered.length > 0) {
          map[domain] = filtered;
        } else {
          delete map[domain];
        }
        await chrome.storage.local.set({ customCosmeticRules: map });
      }
      state.customCosmeticRules = map;
      return { ok: true, state };
    }

    case "SET_SITE_REPAIR": {
      const domain = normalizeDomain(msg.domain);
      if (!domain) return { ok: false, error: "Dominio no válido" };
      const cosmeticOff = msg.cosmeticOff !== undefined ? Boolean(msg.cosmeticOff) : true;
      const scriptletsOff = msg.scriptletsOff !== undefined ? Boolean(msg.scriptletsOff) : true;
      const cookiesOff = msg.cookiesOff !== undefined ? Boolean(msg.cookiesOff) : false;

      const state = await getState();
      const nextRepairs = { ...state.siteRepairs };
      if (!cosmeticOff && !scriptletsOff && !cookiesOff) {
        delete nextRepairs[domain];
      } else {
        nextRepairs[domain] = {
          cosmeticOff,
          scriptletsOff,
          cookiesOff,
          updatedAt: Date.now()
        };
      }
      await chrome.storage.local.set({ siteRepairs: nextRepairs });
      state.siteRepairs = nextRepairs;
      return { ok: true, state };
    }

    case "CLEAR_SITE_REPAIR": {
      const domain = normalizeDomain(msg.domain);
      if (!domain) return { ok: false, error: "Dominio no válido" };
      const state = await getState();
      const nextRepairs = { ...state.siteRepairs };
      if (nextRepairs[domain]) {
        delete nextRepairs[domain];
        await chrome.storage.local.set({ siteRepairs: nextRepairs });
      }
      state.siteRepairs = nextRepairs;
      return { ok: true, state };
    }

    case "UNDO_LAST_COSMETIC": {
      const domain = normalizeDomain(msg.domain);
      if (!domain) return { ok: false, error: "Dominio no válido" };
      const state = await getState();
      const map = { ...state.customCosmeticRules };
      const list = Array.isArray(map[domain]) ? [...map[domain]] : [];
      const removedSelector = list.shift() || null;
      if (list.length > 0) {
        map[domain] = list;
      } else {
        delete map[domain];
      }
      await chrome.storage.local.set({ customCosmeticRules: map });
      state.customCosmeticRules = map;
      return { ok: true, state, removedSelector };
    }

    case "CLEAR_CUSTOM_COSMETIC_DOMAIN": {
      const domain = normalizeDomain(msg.domain);
      const state = await getState();
      const map = { ...state.customCosmeticRules };
      if (domain && map[domain]) {
        delete map[domain];
        await chrome.storage.local.set({ customCosmeticRules: map });
      }
      state.customCosmeticRules = map;
      return { ok: true, state };
    }

    case "RECORD_SHIELD_EVENT": {
      const allowedCategories = ["clickfix", "phishing", "streaming", "popunder", "cookies", "fingerprint", "miner"];
      const category = allowedCategories.includes(msg.category) ? msg.category : null;
      if (!category) return { ok: false };
      const domain = normalizeDomain(msg.domain) || extractHostname(sender?.url || "") || "sitio-desconocido";
      const tabId = sender?.tab?.id ?? -1;

      if (tabId >= 0) {
        recordTabEvent(tabId, category, domain, EVENT_IMPACT_WEIGHTS[category] || RESOURCE_IMPACT_WEIGHTS.other);
      }

      pendingStats.total += 1;
      pendingStats[category] += 1;
      pendingRecent.unshift({
        domain,
        category,
        timestamp: Date.now(),
        tabId
      });
      if (pendingRecent.length > MAX_RECENT_ITEMS) {
        pendingRecent.length = MAX_RECENT_ITEMS;
      }
      await flushPendingStats();
      return { ok: true };
    }

    case "RESET_STATS": {
      pendingStats = {
        total: 0,
        ads: 0,
        malware: 0,
        trackers: 0,
        urlClean: 0,
        cookies: 0,
        clickfix: 0,
        phishing: 0,
        streaming: 0,
        popunder: 0,
        fingerprint: 0,
        miner: 0,
        custom: 0
      };
      pendingRecent = [];
      if (flushTimer !== null) {
        clearTimeout(flushTimer);
        flushTimer = null;
      }
      await chrome.storage.local.set({
        stats: { ...DEFAULT_STATE.stats },
        recentBlocked: []
      });
      const state = await getState();
      return { ok: true, state };
    }

    case "IMPORT_CONFIG": {
      const payload = msg.config;
      if (!payload || typeof payload !== "object") {
        return { ok: false, error: "Archivo de configuración inválido" };
      }
      const current = await getState();
      const nextRulesets = { ...current.rulesets };
      if (payload.rulesets && typeof payload.rulesets === "object") {
        for (const id of STATIC_RULESETS) {
          if (typeof payload.rulesets[id] === "boolean") {
            nextRulesets[id] = payload.rulesets[id];
          }
        }
      }

      const nextWhitelist = Array.isArray(payload.whitelist)
        ? normalizeWhitelist(payload.whitelist)
        : current.whitelist;

      const nextCustomBlocked = Array.isArray(payload.customBlocked)
        ? [...new Set(payload.customBlocked.map(normalizeDomain).filter(Boolean))]
        : current.customBlocked;

      const nextCustomCosmeticRules =
        payload.customCosmeticRules && typeof payload.customCosmeticRules === "object"
          ? normalizeCustomCosmeticMap(payload.customCosmeticRules)
          : current.customCosmeticRules;

      const nextSiteRepairs =
        payload.siteRepairs && typeof payload.siteRepairs === "object"
          ? normalizeSiteRepairs(payload.siteRepairs)
          : current.siteRepairs;

      const updated = {
        enabled: typeof payload.enabled === "boolean" ? payload.enabled : current.enabled,
        rulesets: nextRulesets,
        cosmeticEnabled:
          typeof payload.cosmeticEnabled === "boolean" ? payload.cosmeticEnabled : current.cosmeticEnabled,
        annoyancesEnabled:
          typeof payload.annoyancesEnabled === "boolean"
            ? payload.annoyancesEnabled
            : current.annoyancesEnabled,
        cookieAutoRejectEnabled:
          typeof payload.cookieAutoRejectEnabled === "boolean"
            ? payload.cookieAutoRejectEnabled
            : current.cookieAutoRejectEnabled,
        defuserEnabled:
          typeof payload.defuserEnabled === "boolean" ? payload.defuserEnabled : current.defuserEnabled,
        fingerprintGuardEnabled:
          typeof payload.fingerprintGuardEnabled === "boolean"
            ? payload.fingerprintGuardEnabled
            : current.fingerprintGuardEnabled,
        fingerprintMode:
          payload.fingerprintMode === "strict" || payload.fingerprintMode === "standard"
            ? payload.fingerprintMode
            : current.fingerprintMode,
        streamingShieldEnabled:
          typeof payload.streamingShieldEnabled === "boolean"
            ? payload.streamingShieldEnabled
            : current.streamingShieldEnabled,
        clipboardGuardEnabled:
          typeof payload.clipboardGuardEnabled === "boolean"
            ? payload.clipboardGuardEnabled
            : current.clipboardGuardEnabled,
        fakeButtonGuardEnabled:
          typeof payload.fakeButtonGuardEnabled === "boolean"
            ? payload.fakeButtonGuardEnabled
            : current.fakeButtonGuardEnabled,
        phishingGuardEnabled:
          typeof payload.phishingGuardEnabled === "boolean"
            ? payload.phishingGuardEnabled
            : current.phishingGuardEnabled,
        emergingThreatGuardEnabled:
          typeof payload.emergingThreatGuardEnabled === "boolean"
            ? payload.emergingThreatGuardEnabled
            : current.emergingThreatGuardEnabled,
        webrtcProtectionEnabled:
          typeof payload.webrtcProtectionEnabled === "boolean"
            ? payload.webrtcProtectionEnabled
            : current.webrtcProtectionEnabled,
        whitelist: nextWhitelist,
        siteRepairs: nextSiteRepairs,
        customBlocked: nextCustomBlocked,
        customCosmeticRules: nextCustomCosmeticRules
      };

      await chrome.storage.local.set(updated);
      const state = await getState();
      await pruneExpiredWhitelist(state);
      await syncDNR(state);
      await reconcileContentModules(state).catch(() => {});
      const webrtcSync = await syncWebRTCPrivacy(state);
      await syncWhitelistAlarms(state.whitelist);
      return {
        ok: true,
        state,
        webrtcStatus: webrtcSync.status,
        warning: webrtcSync.ok ? undefined : webrtcSync.reason
      };
    }

    default:
      return { ok: false, error: "Acción no soportada" };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender)
    .then((res) => sendResponse(res))
    .catch((err) => sendResponse({ ok: false, error: err?.message || "Error interno" }));
  return true;
});
