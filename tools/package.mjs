#!/usr/bin/env node
/**
 * Empaqueta la extensión (sin dependencias): dist/crystad-chrome-<v>.zip y dist/crystad-firefox-<v>.zip
 *   node tools/package.mjs
 * Excluye fuentes de compilación (custom-*.json), scripts, tests, _metadata y secretos.
 */
import { readFileSync, readdirSync, statSync, writeFileSync, mkdirSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { join, posix } from "node:path";

const INCLUDE_DIRS = ["background", "content", "icons", "options", "popup"];
const RULE_FILES = ["ads.json", "malware.json", "trackers.json", "url-cleaner.json", "cosmetic-sites.json"];

const crcTable = new Uint32Array(256).map((_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};

function collect() {
  const files = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) walk(p);
      else files.push(p);
    }
  };
  INCLUDE_DIRS.forEach(walk);
  RULE_FILES.forEach((f) => files.push(join("rules", f)));
  return files.map((f) => ({ name: f.split("\\").join("/"), data: readFileSync(f) }));
}

function zip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  const date = new Date(2020, 0, 1); // fecha fija => paquete reproducible
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | (date.getSeconds() >> 1);
  const dosDate = ((date.getFullYear() - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name);
    const comp = deflateRawSync(data, { level: 9 });
    const crc = crc32(data);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(0x0800, 6); lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(dosTime, 10); lh.writeUInt16LE(dosDate, 12); lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18); lh.writeUInt32LE(data.length, 22); lh.writeUInt16LE(nameBuf.length, 26);
    locals.push(lh, nameBuf, comp);
    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(0x0800, 8); ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(dosTime, 12); ch.writeUInt16LE(dosDate, 14); ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20); ch.writeUInt32LE(data.length, 24); ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt32LE(offset, 42);
    centrals.push(ch, nameBuf);
    offset += lh.length + nameBuf.length + comp.length;
  }
  const centralBuf = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralBuf.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, centralBuf, end]);
}

const version = JSON.parse(readFileSync("manifest.json", "utf8")).version;
const base = collect();
mkdirSync("dist", { recursive: true });
for (const [target, manifestFile] of [["chrome", "manifest.json"], ["firefox", "manifest.firefox.json"]]) {
  const entries = [{ name: "manifest.json", data: readFileSync(manifestFile) }, ...base].sort((a, b) => a.name.localeCompare(b.name));
  const out = posix.join("dist", `crystad-${target}-${version}.zip`);
  const buf = zip(entries);
  writeFileSync(out, buf);
  console.log(`${out}: ${entries.length} archivos, ${(buf.length / 1024 / 1024).toFixed(1)} MB`);
}
