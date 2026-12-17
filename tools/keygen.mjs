#!/usr/bin/env node
/**
 * Genera un par de claves Ed25519 para firmar las listas de CrystAD.
 *   node tools/keygen.mjs
 * - Clave privada  -> .secrets/lists-signing.pem  (NUNCA se versiona; subir como secreto CRYSTAD_SIGNING_KEY)
 * - Clave pública  -> imprimir en base64 (raw, 32 bytes) para pegar en background/updater.js (LISTS_PUBLIC_KEY_B64)
 */
import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, writeFileSync, existsSync } from "node:fs";

const out = ".secrets/lists-signing.pem";
if (existsSync(out) && !process.argv.includes("--force")) {
  console.error(`Ya existe ${out}. Usa --force para sobrescribir (invalidará firmas anteriores).`);
  process.exit(1);
}
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
mkdirSync(".secrets", { recursive: true });
writeFileSync(out, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
console.log("Clave privada guardada en", out);
console.log("LISTS_PUBLIC_KEY_B64 =", raw.toString("base64"));
