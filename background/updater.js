/**
 * CrystAD — Actualizador de listas firmadas (cliente).
 *
 * Flujo (todo local, sin telemetría; solo 2 GET a archivos estáticos del release de GitHub):
 *   1. Descarga manifest.json  -> verifica firma Ed25519 (clave pública incrustada).
 *   2. Si la versión es nueva, descarga lists.json.gz -> verifica tamaño y SHA-256 del manifest firmado.
 *   3. Descomprime (DecompressionStream), valida estructura/dominios y guarda en storage.local.
 *   4. El service worker convierte las listas en reglas DNR dinámicas compactas (requestDomains por lotes).
 * Si algo falla, se conserva la última versión válida (rollback implícito) y se reintenta con backoff.
 *
 * No se ejecuta nunca código descargado: solo datos (dominios) validados.
 */

const LISTS_BASE_URL = "https://github.com/iKris4/CrystAD/releases/download/lists-latest/";
const LISTS_PUBLIC_KEY_B64 = "R8ExRDU9pWkdt9Nxa2u5oeSRGj8Q8RcwGvjg6zMrXrI=";
const LISTS_RETRY_ALARM = "crystad_lists_retry";
const LISTS_MAX_GZ_BYTES = 4 * 1024 * 1024;
const LISTS_MAX_JSON_BYTES = 16 * 1024 * 1024;
const LISTS_CATEGORY_CAPS = { ads: 15000, trackers: 30000, malware: 60000, cname: 40000 };
const LISTS_DOMAIN_RX = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/;

// Rangos de IDs de reglas dinámicas para listas firmadas (cada lote = 1 regla)
const SIGNED_RULE_CHUNK = 1000;
const SIGNED_RULE_BASES = { ads: 100001, trackers: 110001, malware: 120001, cname: 130001 };
const SIGNED_RULE_SPAN = 9999;
// Orden de sacrificio si se supera el límite de reglas dinámicas del navegador
const SIGNED_DROP_ORDER = ["ads", "trackers", "cname", "malware"];

const SIGNED_RESOURCE_TYPES = {
  ads: ["script", "image", "sub_frame", "xmlhttprequest", "ping", "media", "other"],
  trackers: ["script", "image", "sub_frame", "xmlhttprequest", "ping", "other"],
  malware: ["main_frame", "sub_frame", "script", "image", "xmlhttprequest", "websocket", "media", "other"],
  // CNAME cloaking: subdominios "propios" que en realidad sirven rastreadores; no se bloquea la navegación
  cname: ["script", "image", "sub_frame", "xmlhttprequest", "ping", "websocket", "other"]
};

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function verifyManifestSignature(manifest) {
  if (!manifest || typeof manifest.signature !== "string") return false;
  let key;
  try {
    key = await crypto.subtle.importKey("raw", b64ToBytes(LISTS_PUBLIC_KEY_B64), { name: "Ed25519" }, false, ["verify"]);
  } catch {
    throw new Error("Este navegador no soporta Ed25519 en WebCrypto; actualización firmada deshabilitada");
  }
  const msg = new TextEncoder().encode(`crystad-lists-v1\n${manifest.version}\n${manifest.sha256}\n${manifest.size}`);
  return crypto.subtle.verify({ name: "Ed25519" }, key, b64ToBytes(manifest.signature), msg);
}

async function fetchWithTimeout(url, opts = {}, timeoutMs = 30000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...opts, signal: ctrl.signal, credentials: "omit", cache: "no-cache" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res;
  } finally {
    clearTimeout(t);
  }
}

async function gunzipToText(bytes) {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > LISTS_MAX_JSON_BYTES) {
      await reader.cancel();
      throw new Error("Lista descomprimida excede el tamaño permitido");
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    all.set(c, off);
    off += c.length;
  }
  return new TextDecoder().decode(all);
}

function validateListPayload(payload) {
  if (!payload || payload.schema !== 1 || typeof payload.categories !== "object") {
    throw new Error("Estructura de lista inválida");
  }
  const clean = {};
  for (const cat of Object.keys(LISTS_CATEGORY_CAPS)) {
    const src = Array.isArray(payload.categories[cat]) ? payload.categories[cat] : [];
    const out = [];
    for (const d of src) {
      if (typeof d === "string" && LISTS_DOMAIN_RX.test(d)) out.push(d);
      if (out.length >= LISTS_CATEGORY_CAPS[cat]) break;
    }
    clean[cat] = out;
  }
  return clean;
}

/** Convierte las listas validadas en reglas DNR dinámicas (1 regla por 1000 dominios). */
function buildSignedListRules(lists, skipCategories = []) {
  const rules = [];
  for (const cat of Object.keys(SIGNED_RULE_BASES)) {
    if (skipCategories.includes(cat)) continue;
    const domains = Array.isArray(lists?.[cat]) ? lists[cat] : [];
    for (let i = 0, n = 0; i < domains.length && n < SIGNED_RULE_SPAN; i += SIGNED_RULE_CHUNK, n++) {
      rules.push({
        id: SIGNED_RULE_BASES[cat] + n,
        priority: cat === "malware" ? 2 : 1,
        action: { type: "block" },
        condition: {
          requestDomains: domains.slice(i, i + SIGNED_RULE_CHUNK),
          resourceTypes: SIGNED_RESOURCE_TYPES[cat]
        }
      });
    }
  }
  return rules;
}

function classifySignedRuleId(ruleId) {
  for (const [cat, base] of Object.entries(SIGNED_RULE_BASES)) {
    if (ruleId >= base && ruleId <= base + SIGNED_RULE_SPAN) return cat === "cname" ? "trackers" : cat;
  }
  return null;
}

async function recordListsMeta(patch) {
  const { signedListsMeta } = await chrome.storage.local.get("signedListsMeta");
  const next = { ...(signedListsMeta || {}), ...patch };
  await chrome.storage.local.set({ signedListsMeta: next });
  return next;
}

async function scheduleListsRetry(failCount) {
  // Backoff exponencial: 15, 30, 60, 120, 240, 480, 720 min (tope 12 h)
  const minutes = Math.min(15 * 2 ** Math.max(0, failCount - 1), 720);
  await chrome.alarms.create(LISTS_RETRY_ALARM, { delayInMinutes: minutes });
}

/**
 * @returns {Promise<{ok:boolean, updated?:boolean, version?:string, error?:string}>}
 * No aplica las reglas: el llamador debe invocar syncDNR() si `updated` es true.
 */
async function updateSignedLists() {
  const stored = await chrome.storage.local.get(["signedListsMeta"]);
  const meta = stored.signedListsMeta || {};
  try {
    const manifestRes = await fetchWithTimeout(`${LISTS_BASE_URL}manifest.json`);
    const manifestText = await manifestRes.text();
    if (manifestText.length > 64 * 1024) throw new Error("Manifest demasiado grande");
    const manifest = JSON.parse(manifestText);

    if (
      manifest.schema !== 1 ||
      typeof manifest.version !== "string" || !/^\d{12}$/.test(manifest.version) ||
      typeof manifest.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(manifest.sha256) ||
      !Number.isInteger(manifest.size) || manifest.size <= 0 || manifest.size > LISTS_MAX_GZ_BYTES ||
      manifest.file !== "lists.json.gz"
    ) {
      throw new Error("Manifest inválido");
    }
    if (!(await verifyManifestSignature(manifest))) throw new Error("Firma del manifest inválida; actualización rechazada");

    if (meta.version && manifest.version <= meta.version) {
      await recordListsMeta({ checkedAt: Date.now(), lastError: null, failCount: 0 });
      await chrome.alarms.clear(LISTS_RETRY_ALARM);
      return { ok: true, updated: false, version: meta.version };
    }

    const gzRes = await fetchWithTimeout(`${LISTS_BASE_URL}${manifest.file}`, {}, 60000);
    const gz = new Uint8Array(await gzRes.arrayBuffer());
    if (gz.length !== manifest.size) throw new Error("Tamaño de lista no coincide con el manifest firmado");
    const digest = bytesToHex(await crypto.subtle.digest("SHA-256", gz));
    if (digest !== manifest.sha256) throw new Error("SHA-256 de lista no coincide con el manifest firmado");

    const payload = JSON.parse(await gunzipToText(gz));
    const lists = validateListPayload(payload);
    const counts = Object.fromEntries(Object.entries(lists).map(([k, v]) => [k, v.length]));

    await chrome.storage.local.set({ signedLists: lists });
    await recordListsMeta({
      version: manifest.version,
      generatedAt: payload.generatedAt || null,
      checkedAt: Date.now(),
      updatedAt: Date.now(),
      counts,
      lastError: null,
      failCount: 0
    });
    await chrome.alarms.clear(LISTS_RETRY_ALARM);
    return { ok: true, updated: true, version: manifest.version };
  } catch (err) {
    const failCount = (meta.failCount || 0) + 1;
    await recordListsMeta({ checkedAt: Date.now(), lastError: String(err?.message || err), failCount });
    await scheduleListsRetry(failCount).catch(() => {});
    return { ok: false, error: String(err?.message || err) };
  }
}
