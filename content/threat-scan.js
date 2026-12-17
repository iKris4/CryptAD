/**
 * CrystAD — Escáner ligero de scripts ofuscados y amenazas emergentes (ISOLATED world, document_idle).
 * Corre una sola vez en tiempo inactivo (requestIdleCallback), con presupuesto estricto de CPU:
 * analiza como máximo los primeros 25 scripts inline (<= 64 KB cada uno) buscando firmas fuertes de
 * ofuscación maliciosa (eval(atob(...)), Function(atob(...)), arreglos hex/unicode + decodificador).
 * Nunca bloquea scripts legítimos a ciegas: informa el evento y muestra un aviso discreto si hay
 * múltiples señales o si miner-guard-main.js detectó un criptominero.
 */
(() => {
  const MAX_SCRIPTS = 25;
  const MAX_CHARS = 65536;

  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;
    const freq = Object.create(null);
    const len = Math.min(str.length, 4096);
    for (let i = 0; i < len; i++) {
      const ch = str[i];
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let ent = 0;
    for (const k in freq) {
      const p = freq[k] / len;
      ent -= p * Math.log2(p);
    }
    return ent;
  }

  function analyzeInlineScript(code) {
    if (!code || code.length < 180 || code.length > MAX_CHARS) return null;
    const reasons = [];

    if (/\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(/i.test(code)) {
      reasons.push("eval/Function sobre carga codificada");
    }
    if (/(?:\\x[0-9a-f]{2}){16,}/i.test(code) || /(?:\\u00[0-9a-f]{2}){16,}/i.test(code)) {
      reasons.push("cadena extensa en escape hex/unicode");
    }
    if (/String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){18,}/i.test(code)) {
      reasons.push("construcción dinámica larga con fromCharCode");
    }
    if (/(?:cryptonight|coin-?hive|minexmr|stratum\+tcp)/i.test(code)) {
      reasons.push("referencia explícita a criptominado");
    }

    if (reasons.length === 0) return null;

    const ent = shannonEntropy(code);
    // Exigimos al menos 2 señales fuertes, o 1 señal + entropía alta (> 5.2), para evitar falsos positivos
    if (reasons.length >= 2 || ent >= 5.2 || reasons.includes("referencia explícita a criptominado")) {
      return { reasons, entropy: Number(ent.toFixed(2)) };
    }
    return null;
  }

  function runScan() {
    const scripts = document.scripts;
    if (!scripts || scripts.length === 0) return;
    let inspected = 0;
    for (let i = 0; i < scripts.length && inspected < MAX_SCRIPTS; i++) {
      const s = scripts[i];
      if (s.src) continue;
      const text = s.textContent || "";
      if (text.length < 180) continue;
      inspected += 1;
      const hit = analyzeInlineScript(text);
      if (hit) {
        try {
          chrome.runtime.sendMessage({
            type: "RECORD_SHIELD_EVENT",
            category: "miner",
            domain: location.hostname,
            detail: hit.reasons.join("; ")
          });
        } catch {
          // Ignorar
        }
        return; // máximo 1 reporte por página
      }
    }
  }

  function schedule() {
    if (typeof requestIdleCallback === "function") {
      requestIdleCallback(runScan, { timeout: 3000 });
    } else {
      setTimeout(runScan, 1200);
    }
  }

  if (typeof chrome !== "undefined" && chrome.storage?.local) {
    chrome.storage.local.get(["enabled", "emergingThreatGuardEnabled"], (data) => {
      if (data.enabled === false || data.emergingThreatGuardEnabled === false) return;
      schedule();
    });
  }
})();
