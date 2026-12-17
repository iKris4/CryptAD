/**
 * CrystAD — Registro de módulos de contenido (carga dinámica).
 *
 * Cada módulo de la suite declara su bandera de activación y los content scripts que necesita.
 * Los scripts se registran con chrome.scripting.registerContentScripts solo mientras el módulo
 * está activo: un módulo apagado (o la protección global en pausa) no inyecta NADA en las páginas.
 * Esto reduce RAM/CPU frente a inyectar todo siempre y comprobar banderas en tiempo de ejecución.
 */

const MODULE_SCRIPT_PREFIX = "crystad-mod-";
const ALL_URLS = ["http://*/*", "https://*/*"];

/** flag: clave booleana en storage (null = sigue solo al interruptor global). */
const CONTENT_MODULES = [
  {
    id: "defuser",
    label: "Anti-adblock y scriptlets",
    description: "Neutraliza detectores de bloqueadores y mineros conocidos.",
    flag: "defuserEnabled",
    scripts: [{ id: "defuser", js: ["content/defuser-main.js"], world: "MAIN", runAt: "document_start", matches: ALL_URLS }]
  },
  {
    id: "fingerprint",
    label: "Anti-fingerprinting",
    description: "Ruido en Canvas/Audio y reducción de señales del dispositivo.",
    flag: "fingerprintGuardEnabled",
    scripts: [{ id: "fingerprint", js: ["content/fingerprint-main.js"], world: "MAIN", runAt: "document_start", matches: ALL_URLS }]
  },
  {
    id: "clipboard",
    label: "Anti-ClickFix",
    description: "Bloquea copias silenciosas de comandos al portapapeles.",
    flag: "clipboardGuardEnabled",
    scripts: [{ id: "clipboard", js: ["content/clipboard-guard-main.js"], world: "MAIN", runAt: "document_start", matches: ALL_URLS }]
  },
  {
    id: "popunder",
    label: "Bloqueo de pop-unders",
    description: "Detiene ventanas emergentes y redirecciones no solicitadas.",
    flag: null,
    scripts: [{ id: "popunder", js: ["content/popunder-guard-main.js"], world: "MAIN", runAt: "document_start", matches: ALL_URLS }]
  },
  {
    id: "streaming",
    label: "Escudo de streaming",
    description: "Anuncios en Twitch y YouTube.",
    flag: "streamingShieldEnabled",
    scripts: [
      { id: "twitch", js: ["content/twitch-guard-main.js"], world: "MAIN", runAt: "document_start", matches: ["*://*.twitch.tv/*"] },
      { id: "youtube", js: ["content/youtube-guard-main.js"], world: "MAIN", runAt: "document_start", matches: ["*://*.youtube.com/*"] }
    ]
  },
  {
    id: "cookies",
    label: "Rechazo de cookies",
    description: "Rechaza automáticamente avisos de cookies (CMP).",
    flag: "cookieAutoRejectEnabled",
    scripts: [{ id: "cookies", js: ["content/cookie-rejector.js"], world: "ISOLATED", runAt: "document_idle", matches: ALL_URLS }]
  },
  {
    id: "threats",
    label: "Detector de amenazas emergentes",
    description: "Criptomineros, scripts ofuscados y comportamiento anómalo.",
    flag: "emergingThreatGuardEnabled",
    scripts: [
      { id: "threats-main", js: ["content/miner-guard-main.js"], world: "MAIN", runAt: "document_start", matches: ALL_URLS },
      { id: "threats-scan", js: ["content/threat-scan.js"], world: "ISOLATED", runAt: "document_idle", matches: ALL_URLS }
    ]
  },
  {
    id: "phish-form",
    label: "Anti-phishing de formularios",
    description: "Puntúa formularios de contraseña sospechosos (marca, destino, TLD).",
    flag: "phishingGuardEnabled",
    scripts: [
      { id: "phish-form", js: ["content/phish-heuristics.js", "content/phish-form.js"], world: "ISOLATED", runAt: "document_idle", matches: ALL_URLS }
    ]
  }
];

/** Banderas que gobiernan módulos (para escuchar cambios de storage). */
const MODULE_FLAGS = CONTENT_MODULES.map((m) => m.flag).filter(Boolean);

function isModuleActive(mod, state) {
  if (!state.enabled) return false;
  return mod.flag ? state[mod.flag] !== false : true;
}

function buildDesiredModuleScripts(state) {
  const desired = new Map();
  for (const mod of CONTENT_MODULES) {
    if (!isModuleActive(mod, state)) continue;
    for (const s of mod.scripts) {
      desired.set(`${MODULE_SCRIPT_PREFIX}${s.id}`, {
        id: `${MODULE_SCRIPT_PREFIX}${s.id}`,
        js: s.js,
        matches: s.matches,
        runAt: s.runAt,
        world: s.world,
        allFrames: false,
        persistAcrossSessions: true
      });
    }
  }
  return desired;
}

let moduleReconcileChain = Promise.resolve();

/** Serializa las reconciliaciones para evitar registros duplicados por carreras. */
function reconcileContentModules(state) {
  moduleReconcileChain = moduleReconcileChain
    .catch(() => {})
    .then(async () => {
      if (!chrome.scripting?.registerContentScripts) return { ok: false, reason: "scripting API no disponible" };
      const desired = buildDesiredModuleScripts(state);
      const existing = (await chrome.scripting.getRegisteredContentScripts()).filter((s) => s.id.startsWith(MODULE_SCRIPT_PREFIX));
      const existingMap = new Map(existing.map((s) => [s.id, s]));

      const removeIds = [];
      const toAdd = [];
      for (const s of existing) {
        if (!desired.has(s.id)) removeIds.push(s.id);
      }
      for (const [id, def] of desired) {
        const cur = existingMap.get(id);
        const same =
          cur &&
          JSON.stringify(cur.js) === JSON.stringify(def.js) &&
          JSON.stringify(cur.matches) === JSON.stringify(def.matches) &&
          (cur.world || "ISOLATED") === def.world &&
          cur.runAt === def.runAt;
        if (!same) {
          if (cur) removeIds.push(id);
          toAdd.push(def);
        }
      }
      if (removeIds.length) await chrome.scripting.unregisterContentScripts({ ids: removeIds });
      if (toAdd.length) await chrome.scripting.registerContentScripts(toAdd);
      return { ok: true, active: desired.size };
    });
  return moduleReconcileChain;
}

function describeModules(state) {
  return CONTENT_MODULES.map((m) => ({
    id: m.id,
    label: m.label,
    description: m.description,
    flag: m.flag,
    enabled: isModuleActive(m, { ...state, enabled: true }),
    locked: !m.flag
  }));
}
