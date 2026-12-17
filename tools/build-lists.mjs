#!/usr/bin/env node
/**
 * CrystAD — Compilador de listas firmadas (se ejecuta en CI, nunca en el navegador).
 *
 *   node tools/build-lists.mjs [--offline <dir>] [--out dist/lists] [--key .secrets/lists-signing.pem]
 *
 * Produce en <out>/:
 *   lists.json.gz   dominios por categoría (ads, trackers, malware, cname), deduplicados y SIN los
 *                   que ya cubren los rulesets estáticos (solo el "delta" va a reglas dinámicas)
 *   manifest.json   { version, sha256, size, signature(Ed25519) }
 *
 * Clave privada: --key, o variable CRYSTAD_SIGNING_KEY (contenido PEM). Sin clave => sin firma (solo para pruebas).
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { createHash, createPrivateKey, sign as edSign } from "node:crypto";
import { join } from "node:path";

const args = process.argv.slice(2);
const opt = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : def;
};
const OUT = opt("--out", "dist/lists");
const OFFLINE = opt("--offline", null);
const KEY_PATH = opt("--key", ".secrets/lists-signing.pem");

const CAPS = { ads: 10000, trackers: 20000, malware: 40000, cname: 30000 };
const MIN_PER_CATEGORY_RATIO = 0.5; // si una categoría cae >50% respecto a lo anterior, abortar (anti-envenenamiento)

const SOURCES = [
  { id: "urlhaus", category: "malware", url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt" },
  { id: "phishing-army", category: "malware", url: "https://phishing.army/download/phishing_army_blocklist.txt" },
  { id: "hagezi-tif", category: "malware", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt" },
  { id: "peter-lowe", category: "ads", url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=nohtml&showintro=0&mimetype=plaintext" },
  { id: "hagezi-light", category: "ads", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt" },
  { id: "hagezi-pro", category: "trackers", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt" },
  { id: "adguard-cname", category: "cname", url: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_disguised_trackers_justdomains.txt" }
];

const SAFETY = new Set(
  ("google.com googleapis.com gstatic.com youtube.com ytimg.com github.com githubusercontent.com cloudflare.com " +
    "microsoft.com apple.com amazon.com twitch.tv discord.com wikipedia.org mozilla.org w3.org jsdelivr.net unpkg.com " +
    "facebook.com instagram.com x.com twitter.com reddit.com wordpress.com wp.com localhost").split(" ")
);

const DOMAIN_RX = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/;

function parseDomains(text) {
  const out = new Set();
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.trim().toLowerCase();
    if (!line || line[0] === "#" || line[0] === "!") continue;
    line = line.replace(/\s+#.*$/, "");
    const parts = line.split(/\s+/);
    // Formato hosts ("0.0.0.0 dominio") o dominio plano
    const cand = parts.length >= 2 && /^(0\.0\.0\.0|127\.0\.0\.1|::1?)$/.test(parts[0]) ? parts[1] : parts[0];
    if (!DOMAIN_RX.test(cand) || /^\d+\.\d+\.\d+\.\d+$/.test(cand)) continue;
    out.add(cand);
  }
  return out;
}

/** Dominios ya cubiertos por reglas estáticas (urlFilter "||dom^" o requestDomains). */
function loadStaticCovered() {
  const covered = new Set();
  if (!existsSync("rules")) return covered;
  for (const f of readdirSync("rules")) {
    if (!/^(ads|malware|trackers|custom-(ads|malware|trackers))\.json$/.test(f)) continue;
    const text = readFileSync(join("rules", f), "utf8");
    for (const m of text.matchAll(/"urlFilter"\s*:\s*"\|\|([a-z0-9._-]+)\^"/g)) covered.add(m[1]);
    for (const m of text.matchAll(/"requestDomains"\s*:\s*\[([^\]]*)\]/g)) {
      for (const d of m[1].matchAll(/"([^"]+)"/g)) covered.add(d[1]);
    }
  }
  return covered;
}

/** Un dominio está cubierto si él o cualquier sufijo padre está en el conjunto. */
function isCovered(dom, set) {
  const labels = dom.split(".");
  for (let i = 0; i <= labels.length - 2; i++) {
    if (set.has(labels.slice(i).join("."))) return true;
  }
  return false;
}

async function fetchSource(src) {
  if (OFFLINE) {
    const p = join(OFFLINE, `${src.id}.txt`);
    return existsSync(p) ? readFileSync(p, "utf8") : null;
  }
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(src.url, { signal: AbortSignal.timeout(60000), headers: { "user-agent": "CrystAD-list-builder" } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.text();
    } catch (e) {
      console.warn(`  [${src.id}] intento ${attempt} falló: ${e.message}`);
    }
  }
  return null;
}

async function main() {
  const covered = loadStaticCovered();
  console.log(`Dominios ya cubiertos por reglas estáticas: ${covered.size}`);

  const cats = { ads: new Set(), trackers: new Set(), malware: new Set(), cname: new Set() };
  const report = [];
  for (const src of SOURCES) {
    const text = await fetchSource(src);
    if (!text) {
      report.push({ id: src.id, ok: false, count: 0 });
      continue;
    }
    const doms = parseDomains(text);
    for (const d of doms) cats[src.category].add(d);
    report.push({ id: src.id, ok: true, count: doms.size });
    console.log(`  ${src.id}: ${doms.size} dominios`);
  }

  // Deduplicación entre categorías: prioridad malware > cname > trackers > ads
  const order = ["malware", "cname", "trackers", "ads"];
  const taken = new Set();
  const result = {};
  for (const c of order) {
    const arr = [];
    for (const d of cats[c]) { // orden de inserción = prioridad de la fuente (las primeras son las más fiables)
      if (taken.has(d) || isCovered(d, SAFETY)) continue;
      // cname: el delta estático no aplica (son subdominios propios del sitio), se incluyen siempre
      if (c !== "cname" && isCovered(d, covered)) continue;
      taken.add(d);
      arr.push(d);
      if (arr.length >= CAPS[c]) break;
    }
    result[c] = arr.sort();
  }

  // Protección anti-envenenamiento / fallo parcial: comparar contra la última versión publicada (si existe)
  const prevPath = join(OUT, "lists.prev.json");
  if (existsSync(prevPath)) {
    const prev = JSON.parse(readFileSync(prevPath, "utf8"));
    for (const c of order) {
      const before = prev.categories?.[c]?.length || 0;
      if (before > 100 && result[c].length < before * MIN_PER_CATEGORY_RATIO) {
        throw new Error(`Categoría ${c} cayó de ${before} a ${result[c].length}; se aborta la publicación.`);
      }
    }
  }
  const total = order.reduce((n, c) => n + result[c].length, 0);
  if (total === 0) throw new Error("Ninguna fuente produjo dominios; se aborta.");

  const now = new Date();
  const version = now.toISOString().replace(/[-:T]/g, "").slice(0, 12); // YYYYMMDDHHmm
  const payload = { schema: 1, version, generatedAt: now.toISOString(), categories: result };
  const json = Buffer.from(JSON.stringify(payload));
  const gz = gzipSync(json, { level: 9 });
  const sha256 = createHash("sha256").update(gz).digest("hex");

  const manifest = { schema: 1, version, file: "lists.json.gz", sha256, size: gz.length, counts: Object.fromEntries(order.map((c) => [c, result[c].length])), sources: report };
  const message = Buffer.from(`crystad-lists-v1\n${version}\n${sha256}\n${gz.length}`);

  let pem = process.env.CRYSTAD_SIGNING_KEY || (existsSync(KEY_PATH) ? readFileSync(KEY_PATH, "utf8") : null);
  if (pem) {
    manifest.signature = edSign(null, message, createPrivateKey(pem)).toString("base64");
  } else {
    console.warn("ADVERTENCIA: sin clave privada; manifest NO firmado (el navegador lo rechazará).");
  }

  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, "lists.json.gz"), gz);
  writeFileSync(join(OUT, "manifest.json"), JSON.stringify(manifest, null, 2));
  console.log(`OK versión ${version}: ${total} dominios, ${(gz.length / 1024).toFixed(0)} KB gzip, firmado=${Boolean(manifest.signature)}`);
}

main().catch((e) => {
  console.error("ERROR:", e.message);
  process.exit(1);
});
