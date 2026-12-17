/**
 * CrystAD — Capa 4: Defuser Anti-Adblock, Cryptojacking & Anti-Fingerprinting (MAIN world)
 * Scriptlets modulares ligeros sin sobrecarga sobre páginas legítimas.
 */

(() => {
  let defuserActive = true;

  window.addEventListener("crystad-config", (e) => {
    if (!e.detail) return;
    if (typeof e.detail.defuser === "boolean") {
      defuserActive = e.detail.defuser;
    } else if (typeof e.detail.enabled === "boolean") {
      defuserActive = e.detail.enabled;
    }
  });

  // =========================================================================
  // 1. SCRIPTLET: noopAdGlobals (stubs seguros anti-detección de AdBlock)
  // =========================================================================
  function defineReadFlag(name, value) {
    try {
      if (name in window) return;
      Object.defineProperty(window, name, {
        configurable: true,
        get: () => (defuserActive ? value : undefined),
        set: () => {}
      });
    } catch {
      // Ignorar si no es configurable
    }
  }

  defineReadFlag("canRunAds", true);
  defineReadFlag("canShowAds", true);
  defineReadFlag("isAdBlockActive", false);
  defineReadFlag("adblockDetected", false);
  defineReadFlag("adBlockEnabled", false);
  defineReadFlag("noAdblock", true);

  function createNoopAdBlockInstance() {
    const inst = {
      onDetected: () => inst,
      onNotDetected: (cb) => {
        if (typeof cb === "function") {
          try {
            cb();
          } catch {
            // Ignorar
          }
        }
        return inst;
      },
      on: (event, cb) => {
        if (event === false && typeof cb === "function") {
          try {
            cb();
          } catch {
            // Ignorar
          }
        }
        return inst;
      },
      check: () => false,
      setOption: () => inst,
      clearEvent: () => inst,
      emitEvent: () => inst
    };
    return inst;
  }

  for (const globalName of ["fuckAdBlock", "blockAdBlock", "sniffAdBlock"]) {
    try {
      if (!(globalName in window)) {
        const stub = createNoopAdBlockInstance();
        Object.defineProperty(window, globalName, {
          configurable: true,
          get: () => (defuserActive ? stub : undefined),
          set: () => {}
        });
      }
    } catch {
      // Ignorar
    }
  }

  // =========================================================================
  // 2. SCRIPTLET: antiAdblockTimers (neutraliza timers explícitos de detección)
  // =========================================================================
  const ADBLOCK_TIMER_RX = /\b(?:fuckAdBlock|blockAdBlock|adblockDetected|detectAdBlock|admiral)\b/i;
  try {
    const origSetTimeout = window.setTimeout;
    if (typeof origSetTimeout === "function") {
      window.setTimeout = function (handler, delay, ...args) {
        if (defuserActive && handler) {
          const source =
            typeof handler === "string"
              ? handler
              : typeof handler === "function"
                ? handler.name || (handler.length === 0 ? String(handler).slice(0, 260) : "")
                : "";
          if (source && ADBLOCK_TIMER_RX.test(source)) {
            return 0;
          }
        }
        return origSetTimeout.call(this, handler, delay, ...args);
      };
    }
  } catch {
    // Ignorar
  }

  // =========================================================================
  // 3. SCRIPTLET: cryptominerDefuser (bloqueo local de mineros Web/Worker)
  // =========================================================================
  const MINER_WORKER_RX = /(?:coinhive|cryptonight|minero\.cc|webminepool|monero-?miner|deepminer|coin-hive)/i;
  const noopMiner = {
    Anonymous: function () {
      return { start: () => {}, stop: () => {}, isRunning: () => false, on: () => {} };
    },
    User: function () {
      return { start: () => {}, stop: () => {}, isRunning: () => false, on: () => {} };
    }
  };

  for (const minerGlobal of ["CoinHive", "CryptoLoot", "CRLT", "deepMiner", "WebMinePool"]) {
    try {
      if (!(minerGlobal in window)) {
        Object.defineProperty(window, minerGlobal, {
          configurable: true,
          get: () => (defuserActive ? noopMiner : undefined),
          set: () => {}
        });
      }
    } catch {
      // Ignorar
    }
  }

  try {
    const OrigWorker = window.Worker;
    if (typeof OrigWorker === "function") {
      window.Worker = new Proxy(OrigWorker, {
        construct(target, args, newTarget) {
          const scriptUrl = typeof args[0] === "string" ? args[0] : String(args[0] || "");
          if (defuserActive && MINER_WORKER_RX.test(scriptUrl)) {
            throw new DOMException("Cryptominer Worker bloqueado por CrystAD", "SecurityError");
          }
          return Reflect.construct(target, args, newTarget);
        }
      });
    }
  } catch {
    // Ignorar
  }

})();
