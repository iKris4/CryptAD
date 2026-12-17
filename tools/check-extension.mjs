#!/usr/bin/env node
/**
 * CrystAD — Validador multiplataforma (CI y local). Sin dependencias.
 *   node tools/check-extension.mjs
 * Comprueba: manifests, archivos referenciados, sintaxis JS, rulesets DNR (ids únicos, estructura, tamaños).
 */
import { readFileSync, existsSync, readdirSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";

const errors = [];
const warnings = [];
const err = (m) => errors.push(m);

const readJson = (p) => {
  try {
    return JSON.parse(readFileSync(p, "utf8"));
  } catch (e) {
    err(`${p}: JSON inválido (${e.message})`);
    return null;
  }
};

// 1. Manifests y archivos referenciados
const manifest = readJson("manifest.json");
const ff = readJson("manifest.firefox.json");
const need = new Set();
if (manifest) {
  if (manifest.manifest_version !== 3) err("manifest.json debe ser Manifest V3");
  if (manifest.background?.service_worker) need.add(manifest.background.service_worker);
  if (manifest.action?.default_popup) need.add(manifest.action.default_popup);
  if (manifest.options_page) need.add(manifest.options_page);
  for (const cs of manifest.content_scripts || []) for (const f of [...(cs.js || []), ...(cs.css || [])]) need.add(f);
  for (const r of manifest.declarative_net_request?.rule_resources || []) need.add(r.path);
  for (const v of Object.values(manifest.icons || {})) need.add(v);
}
// Verificar también los scripts declarados en background/modules.js
if (existsSync("background/modules.js")) {
  const modSrc = readFileSync("background/modules.js", "utf8");
  for (const m of modSrc.matchAll(/"(content\/[a-z0-9_.-]+\.js)"/g)) need.add(m[1]);
}
for (const f of need) if (!existsSync(f)) err(`Archivo referenciado no existe: ${f}`);

if (manifest && ff) {
  const scripts = ff.background?.scripts || [];
  if (!scripts.includes(manifest.background.service_worker)) err("manifest.firefox.json no incluye el service worker en background.scripts");
  for (const f of ["background/updater.js", "background/privacy-score.js", "background/modules.js"]) {
    if (!scripts.includes(f)) err(`manifest.firefox.json: falta ${f} en background.scripts (ejecuta: python scripts/compile-rules.py --firefox-manifest)`);
  }
  if (ff.version !== manifest.version) err(`Versiones distintas: manifest ${manifest.version} vs firefox ${ff.version}`);
}

// 2. Sintaxis JS
const jsFiles = [];
const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    if (["node_modules", ".git", "_metadata", "dist", ".secrets"].includes(name)) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (/\.(js|mjs)$/.test(name)) jsFiles.push(p);
  }
};
for (const d of ["background", "content", "popup", "options", "tools", "tests"]) if (existsSync(d)) walk(d);
for (const f of jsFiles) {
  try {
    execFileSync(process.execPath, ["--check", f], { stdio: "pipe" });
  } catch (e) {
    err(`Sintaxis inválida en ${f}: ${String(e.stderr || e.message).split("\n").slice(0, 3).join(" | ")}`);
  }
}

// 3. Rulesets DNR
const VALID_ACTIONS = new Set(["block", "redirect", "allow", "upgradeScheme", "modifyHeaders", "allowAllRequests"]);
const MAX_STATIC_PER_RULESET = 330000; // límite duro de Chrome por ruleset (MAX_NUMBER_OF_RULES)
const GUARANTEED_STATIC = 30000; // mínimo garantizado por extensión; el resto depende del pool global
let enabledTotal = 0;
for (const r of manifest?.declarative_net_request?.rule_resources || []) {
  if (!existsSync(r.path)) continue;
  const rules = readJson(r.path);
  if (!Array.isArray(rules)) {
    err(`${r.path}: debe ser un array`);
    continue;
  }
  const ids = new Set();
  rules.forEach((rule, i) => {
    if (!Number.isInteger(rule.id) || rule.id < 1) err(`${r.path}[${i}]: id inválido`);
    else if (ids.has(rule.id)) err(`${r.path}: id duplicado ${rule.id}`);
    else ids.add(rule.id);
    if (!rule.action || !VALID_ACTIONS.has(rule.action.type)) err(`${r.path}[${i}]: action.type inválido`);
    if (!rule.condition || typeof rule.condition !== "object") err(`${r.path}[${i}]: falta condition`);
  });
  if (rules.length > MAX_STATIC_PER_RULESET) err(`${r.path}: ${rules.length} reglas supera el máximo por ruleset`);
  if (r.enabled) enabledTotal += rules.length;
  console.log(`  ${r.id}: ${rules.length} reglas`);
}
if (enabledTotal > GUARANTEED_STATIC) {
  warnings.push(
    `Rulesets estáticos habilitados: ${enabledTotal} reglas (> ${GUARANTEED_STATIC} garantizadas). ` +
      "El exceso usa el pool global del navegador; el service worker degrada por prioridad si falta presupuesto."
  );
}

// 4. Rangos de ids dinámicos sin solapamiento (service-worker vs updater)
if (existsSync("background/service-worker.js") && existsSync("background/updater.js")) {
  const sw = readFileSync("background/service-worker.js", "utf8");
  const up = readFileSync("background/updater.js", "utf8");
  const swMax = Math.max(...[...sw.matchAll(/_ID_(?:START|MAX)\s*=\s*(\d+)/g)].map((m) => Number(m[1])));
  const upMin = Math.min(...[...up.matchAll(/(?:ads|trackers|malware|cname):\s*(\d{6})/g)].map((m) => Number(m[1])));
  if (swMax >= upMin) err(`Rangos de ids dinámicos solapados (service-worker hasta ${swMax}, updater desde ${upMin})`);
}

for (const w of warnings) console.warn(`AVISO: ${w}`);
if (errors.length) {
  console.error(`\nVALIDACIÓN FALLIDA (${errors.length} errores):`);
  for (const e of errors) console.error(` - ${e}`);
  process.exit(1);
}
console.log(`\nOK: ${jsFiles.length} archivos JS y ${manifest?.declarative_net_request?.rule_resources?.length || 0} rulesets validados.`);
