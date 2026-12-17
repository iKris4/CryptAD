/**
 * CrystAD — Detector de amenazas emergentes en tiempo de ejecución (MAIN world).
 * Detecta patrones típicos de criptomineros en navegador y abuso de Workers/WASM/WebSocket:
 *  - WebSockets hacia pools Stratum/minado conocidos (stratum+tcp, monero, xmr, pool.*, etc.)
 *  - Creación en ráfaga de Web Workers combinada con instanciación de WebAssembly (típico de mineros JS/WASM).
 *  - Bloquea conexiones a pools explícitos y avisa a la capa aislada (sin falsos positivos en apps normales).
 */
(() => {
  let active = true;
  let reported = false;
  let workerCount = 0;
  let wasmCount = 0;
  const workerTimestamps = [];

  window.addEventListener("crystad-config", (e) => {
    const d = e.detail;
    if (!d) return;
    if (typeof d.emergingThreatGuard === "boolean") active = d.emergingThreatGuard;
    else if (typeof d.enabled === "boolean") active = d.enabled;
  });

  const POOL_WS_RX = /(?:stratum|minexmr|supportxmr|nanopool|moneroocean|hashvault|coinhive|coinimp|webminepool|cryptonight|xmrig|pool\.(?:minexmr|supportxmr|hashvault))/i;
  const MINER_BLOB_RX = /(?:cryptonight|cn\/r|randomx|stratum|mining\.submit|coinhive|coinimp|wasm_miner)/i;

  function emitThreat(kind, detail) {
    if (reported) return;
    reported = true;
    try {
      window.dispatchEvent(new CustomEvent("crystad-miner-detected", { detail: { kind, detail } }));
    } catch {
      // Ignorar
    }
  }

  function checkBurst() {
    if (!active) return;
    const now = Date.now();
    while (workerTimestamps.length && now - workerTimestamps[0] > 10000) {
      workerTimestamps.shift();
    }
    const cores = Math.max(2, navigator.hardwareConcurrency || 4);
    // Ráfaga de >= max(4, cores) workers en <10s junto con WebAssembly => señal fuerte de minado/abuso CPU
    if (workerTimestamps.length >= Math.max(4, cores) && wasmCount > 0) {
      emitThreat("wasm-worker-burst", `${workerTimestamps.length} Workers + WebAssembly en <10s`);
    }
  }

  // 1. WebSocket hacia pools de minado
  try {
    const OrigWS = window.WebSocket;
    if (typeof OrigWS === "function") {
      window.WebSocket = new Proxy(OrigWS, {
        construct(target, args, newTarget) {
          const url = String(args[0] || "");
          if (active && POOL_WS_RX.test(url)) {
            emitThreat("mining-pool-ws", url.slice(0, 120));
            throw new DOMException("Conexión a pool de criptominado bloqueada por CrystAD", "SecurityError");
          }
          return Reflect.construct(target, args, newTarget);
        }
      });
    }
  } catch {
    // Ignorar
  }

  // 2. Web Workers (conteo + inspección de URLs/blob sospechosas)
  try {
    const OrigWorker = window.Worker;
    if (typeof OrigWorker === "function") {
      window.Worker = new Proxy(OrigWorker, {
        construct(target, args, newTarget) {
          const scriptUrl = String(args[0] || "");
          if (active) {
            if (MINER_BLOB_RX.test(scriptUrl)) {
              emitThreat("miner-worker", scriptUrl.slice(0, 120));
              throw new DOMException("Worker de criptominado bloqueado por CrystAD", "SecurityError");
            }
            workerCount += 1;
            workerTimestamps.push(Date.now());
            checkBurst();
          }
          return Reflect.construct(target, args, newTarget);
        }
      });
    }
  } catch {
    // Ignorar
  }

  // 3. WebAssembly instantiation (solo cuenta; la alerta solo salta si hay ráfaga de Workers)
  try {
    if (typeof WebAssembly === "object" && WebAssembly) {
      for (const fnName of ["instantiate", "instantiateStreaming"]) {
        const orig = WebAssembly[fnName];
        if (typeof orig === "function") {
          WebAssembly[fnName] = function (...args) {
            if (active) {
              wasmCount += 1;
              checkBurst();
            }
            return orig.apply(this, args);
          };
        }
      }
    }
  } catch {
    // Ignorar
  }
})();
