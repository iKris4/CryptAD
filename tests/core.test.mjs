import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import vm from "node:vm";

const require = createRequire(import.meta.url);
const { computePrivacyScore } = require("../background/privacy-score.js");

/** Carga updater.js (script clásico) en un contexto aislado para probar sus funciones puras. */
function loadUpdater() {
  const ctx = vm.createContext({
    crypto: globalThis.crypto, atob, TextEncoder, TextDecoder, Blob, DecompressionStream, URL,
    fetch: () => { throw new Error("sin red en tests"); },
    chrome: { storage: { local: { get: async () => ({}), set: async () => {} } }, alarms: { create: async () => {}, clear: async () => {} } },
    setTimeout, clearTimeout, AbortController
  });
  vm.runInContext(readFileSync("background/updater.js", "utf8"), ctx);
  return ctx;
}

test("puntuación de privacidad: página limpia = A", () => {
  const r = computePrivacyScore({ total: 0, domains: [] }, "https://example.com/");
  assert.equal(r.score, 100);
  assert.equal(r.grade, "A");
});

test("puntuación de privacidad: HTTP + amenazas penalizan y explican", () => {
  const r = computePrivacyScore({ malware: 2, trackers: 20, ads: 30, domains: [] }, "http://malo.example/");
  assert.ok(r.score <= 10, `score ${r.score}`);
  assert.equal(r.grade, "F");
  assert.ok(r.factors.some((f) => f.id === "insecure") && r.factors.some((f) => f.id === "threats"));
});

test("puntuación nunca sale de 0..100", () => {
  const r = computePrivacyScore({ malware: 99, phishing: 9, trackers: 999, ads: 999, popunder: 9, domains: new Array(200).fill({}) }, "http://x/");
  assert.ok(r.score >= 0 && r.score <= 100);
});

test("buildSignedListRules agrupa dominios y respeta categorías omitidas", () => {
  const u = loadUpdater();
  const domains = Array.from({ length: 2500 }, (_, i) => `d${i}.example.com`);
  const rules = u.buildSignedListRules({ ads: domains, malware: ["evil.example.net"] }, ["ads"]);
  assert.equal(rules.length, 1);
  assert.deepEqual(rules[0].condition.requestDomains, ["evil.example.net"]);
  assert.ok(rules[0].condition.resourceTypes.includes("main_frame"));
  const all = u.buildSignedListRules({ ads: domains });
  assert.equal(all.length, 3); // 2500 dominios => 3 reglas
  assert.ok(new Set(all.map((r) => r.id)).size === 3);
});

test("validateListPayload descarta dominios inválidos y rechaza esquemas desconocidos", () => {
  const u = loadUpdater();
  const clean = u.validateListPayload({ schema: 1, categories: { ads: ["ok.example.com", "NOT A DOMAIN", "javascript:alert(1)", "1.2.3.4"] } });
  assert.deepEqual(Array.from(clean.ads), ["ok.example.com"]);
  assert.throws(() => u.validateListPayload({ schema: 2, categories: {} }));
});

test("la firma Ed25519 del manifest generado verifica y detecta manipulación", { skip: !existsSync("dist/lists/manifest.json") }, async () => {
  const u = loadUpdater();
  const manifest = JSON.parse(readFileSync("dist/lists/manifest.json", "utf8"));
  if (!manifest.signature) return;
  assert.equal(await u.verifyManifestSignature(manifest), true);
  assert.equal(await u.verifyManifestSignature({ ...manifest, sha256: "0".repeat(64) }), false);
  assert.equal(await u.verifyManifestSignature({ ...manifest, version: "199001010000" }), false);
});

const { scorePhishingForm } = require("../content/phish-heuristics.js");

function loadModules() {
  const ctx = vm.createContext({ chrome: {} });
  vm.runInContext(readFileSync("background/modules.js", "utf8"), ctx);
  return ctx;
}

test("phish-heuristics: sitio oficial con contraseña no es sospechoso", () => {
  const r = scorePhishingForm({
    url: "https://www.paypal.com/signin",
    title: "Log in to your PayPal account",
    hasPassword: true,
    formAction: "/signin"
  });
  assert.equal(r.suspicious, false);
  assert.equal(r.score, 0);
});

test("phish-heuristics: imitación de marca + TLD sospechoso + envío externo dispara alerta", () => {
  const r = scorePhishingForm({
    url: "https://paypal-verify-login.secure.xyz/auth",
    title: "PayPal Verification",
    hasPassword: true,
    formAction: "https://stealer.top/collect"
  });
  assert.equal(r.suspicious, true);
  assert.ok(r.score >= 80, `score ${r.score}`);
  assert.ok(r.reasons.length >= 3);
});

test("phish-heuristics: sin campo de contraseña no dispara alerta", () => {
  const r = scorePhishingForm({
    url: "http://paypal-news.xyz/",
    title: "Noticias PayPal",
    hasPassword: false
  });
  assert.equal(r.suspicious, false);
  assert.equal(r.score, 0);
});

test("modules.js: un módulo apagado no genera content script (coste cero)", () => {
  const m = loadModules();
  const full = m.buildDesiredModuleScripts({
    enabled: true,
    defuserEnabled: true,
    fingerprintGuardEnabled: false,
    clipboardGuardEnabled: true,
    streamingShieldEnabled: false,
    cookieAutoRejectEnabled: true,
    emergingThreatGuardEnabled: true,
    phishingGuardEnabled: true
  });
  assert.equal(full.has("crystad-mod-fingerprint"), false);
  assert.equal(full.has("crystad-mod-twitch"), false);
  assert.equal(full.has("crystad-mod-youtube"), false);
  assert.equal(full.has("crystad-mod-threats-main"), true);
  assert.equal(full.has("crystad-mod-phish-form"), true);

  const paused = m.buildDesiredModuleScripts({ enabled: false });
  assert.equal(paused.size, 0);
});

test("puntuación de privacidad penaliza fingerprinting y mineros", () => {
  const r = computePrivacyScore({ fingerprint: 1, miner: 1, domains: [] }, "https://example.com/");
  assert.equal(r.score, 50);
  assert.equal(r.grade, "D");
  assert.ok(r.factors.some((f) => f.id === "fingerprint"));
  assert.ok(r.factors.some((f) => f.id === "threats"));
});

test("service-worker: arranque, WebRTC on/off, módulos dinámicos y eventos", async () => {
  const store = {};
  let dynamicRules = [];
  let sessionRules = [];
  let registeredScripts = [];
  let webrtcPolicy = "default";

  const ctx = vm.createContext({
    console, setTimeout, clearTimeout, URL, TextEncoder, TextDecoder, Blob, DecompressionStream, AbortController, atob,
    crypto: globalThis.crypto,
    fetch: async () => { throw new Error("sin red"); },
    importScripts: (...files) => {
      for (const f of files) vm.runInContext(readFileSync(`background/${f}`, "utf8"), ctx, { filename: f });
    },
    chrome: {
      storage: {
        local: {
          get: async (keys) => {
            if (!keys) return { ...store };
            const arr = Array.isArray(keys) ? keys : [keys];
            const out = {};
            for (const k of arr) if (k in store) out[k] = store[k];
            return out;
          },
          set: async (obj) => { Object.assign(store, obj); }
        }
      },
      alarms: { create: async () => {}, clear: async () => {}, get: async () => null, getAll: async () => [], onAlarm: { addListener: () => {} } },
      declarativeNetRequest: {
        updateEnabledRulesets: async () => {},
        getDynamicRules: async () => dynamicRules,
        updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
          const rm = new Set(removeRuleIds);
          dynamicRules = dynamicRules.filter((r) => !rm.has(r.id)).concat(addRules);
        },
        getSessionRules: async () => sessionRules,
        updateSessionRules: async ({ removeRuleIds = [], addRules = [] }) => {
          const rm = new Set(removeRuleIds);
          sessionRules = sessionRules.filter((r) => !rm.has(r.id)).concat(addRules);
        },
        setExtensionActionOptions: async () => {},
        getAvailableStaticRuleCount: async () => 30000,
        getMatchedRules: async () => ({ rulesMatchedInfo: [] })
      },
      action: { setBadgeBackgroundColor: async () => {}, setTitle: async () => {} },
      tabs: { onRemoved: { addListener: () => {} }, onUpdated: { addListener: () => {} }, get: async () => ({ url: "https://example.com" }) },
      runtime: { onInstalled: { addListener: () => {} }, onStartup: { addListener: () => {} }, onMessage: { addListener: () => {} }, getURL: (p) => p },
      scripting: {
        getRegisteredContentScripts: async () => registeredScripts,
        registerContentScripts: async (arr) => { registeredScripts = registeredScripts.concat(arr); },
        unregisterContentScripts: async ({ ids }) => { const rm = new Set(ids); registeredScripts = registeredScripts.filter((s) => !rm.has(s.id)); }
      },
      privacy: {
        network: {
          webRTCIPHandlingPolicy: {
            get: async () => ({ levelOfControl: "controllable_by_this_extension", value: webrtcPolicy }),
            set: async (d) => { webrtcPolicy = d.value; },
            clear: async () => { webrtcPolicy = "default"; }
          }
        }
      }
    }
  });

  vm.runInContext(readFileSync("background/service-worker.js", "utf8"), ctx, { filename: "service-worker.js" });
  await ctx.initializeExtension();

  const s0 = await ctx.handleMessage({ type: "GET_STATE", tabId: 1 }, {});
  assert.equal(s0.ok, true);
  assert.equal(s0.state.webrtcProtectionEnabled, false);
  assert.equal(s0.webrtcStatus.value, "default");

  const wOn = await ctx.handleMessage({ type: "SET_FEATURE_FLAG", key: "webrtcProtectionEnabled", enabled: true }, {});
  assert.equal(wOn.ok, true);
  assert.equal(wOn.state.webrtcProtectionEnabled, true);
  assert.equal(wOn.webrtcStatus.value, "disable_non_proxied_udp");

  const wOff = await ctx.handleMessage({ type: "SET_FEATURE_FLAG", key: "webrtcProtectionEnabled", enabled: false }, {});
  assert.equal(wOff.ok, true);
  assert.equal(wOff.state.webrtcProtectionEnabled, false);
  assert.equal(wOff.webrtcStatus.value, "default");

  const before = registeredScripts.length;
  assert.ok(before > 0);
  await ctx.handleMessage({ type: "SET_FEATURE_FLAG", key: "emergingThreatGuardEnabled", enabled: false }, {});
  assert.ok(registeredScripts.length < before);
  await ctx.handleMessage({ type: "SET_FEATURE_FLAG", key: "emergingThreatGuardEnabled", enabled: true }, {});
  assert.equal(registeredScripts.length, before);
});
