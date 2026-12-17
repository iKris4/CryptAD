/**
 * CrystAD — Anti-fingerprinting (MAIN world).
 * Modos: "standard" (seguro, sin roturas esperables) y "strict" (más señales, puede afectar a algunos sitios).
 *  - Canvas 2D: ruido determinista por carga de página sobre una COPIA (el canvas original no se altera).
 *  - Audio: ruido imperceptible (~1e-7) en buffers cortos y en datos de AnalyserNode.
 *  - Strict: WebGL vendor/renderer genéricos, languages reducido, performance.now() a 0.1 ms.
 *  - Siempre: concurrencia/memoria agrupadas y batería neutra.
 * Se informa como máximo UNA vez por página (evento crystad-fingerprint-blocked) para no inflar estadísticas.
 */
(() => {
  let active = true;
  let mode = "standard";
  let reported = false;

  window.addEventListener("crystad-config", (e) => {
    const d = e.detail;
    if (!d) return;
    if (typeof d.fingerprintGuard === "boolean") active = d.fingerprintGuard;
    if (d.fingerprintMode === "strict" || d.fingerprintMode === "standard") mode = d.fingerprintMode;
  });

  const seedBuf = new Uint32Array(1);
  crypto.getRandomValues(seedBuf);
  const SEED = seedBuf[0] || 0x9e3779b9;

  function mulberry32(a) {
    return function () {
      a |= 0;
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function report(api) {
    if (reported) return;
    reported = true;
    try {
      window.dispatchEvent(new CustomEvent("crystad-fingerprint-blocked", { detail: { api } }));
    } catch {
      // Ignorar
    }
  }

  const strict = () => mode === "strict";
  const canvasLimit = () => (strict() ? 2000000 : 120000);

  /** Modifica unos pocos canales (±1) en posiciones fijas derivadas de la semilla. */
  function noiseImageData(data) {
    const rnd = mulberry32(SEED);
    const n = strict() ? 32 : 10;
    const pixels = data.length >> 2;
    if (pixels === 0) return;
    for (let i = 0; i < n; i++) {
      const p = Math.floor(rnd() * pixels);
      const ch = Math.floor(rnd() * 3);
      const idx = p * 4 + ch;
      data[idx] = data[idx] > 127 ? data[idx] - 1 : data[idx] + 1;
    }
  }

  // ---------------------------------------------------------------- Canvas 2D
  try {
    const ctxKinds = new WeakMap();
    const origGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (type, ...rest) {
      const ctx = origGetContext.call(this, type, ...rest);
      if (ctx && !ctxKinds.has(this)) ctxKinds.set(this, String(type));
      return ctx;
    };

    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    const origToBlob = HTMLCanvasElement.prototype.toBlob;

    const noisyCopy = (canvas) => {
      if (!active || ctxKinds.get(canvas) !== "2d") return null;
      const w = canvas.width;
      const h = canvas.height;
      if (w < 2 || h < 2 || w * h > canvasLimit()) return null;
      try {
        const copy = document.createElement("canvas");
        copy.width = w;
        copy.height = h;
        const c2 = origGetContext.call(copy, "2d");
        c2.drawImage(canvas, 0, 0);
        const img = origGetImageData.call(c2, 0, 0, w, h);
        noiseImageData(img.data);
        c2.putImageData(img, 0, 0);
        report("canvas");
        return copy;
      } catch {
        return null; // canvas contaminado (CORS): comportamiento original
      }
    };

    HTMLCanvasElement.prototype.toDataURL = function (...args) {
      const copy = noisyCopy(this);
      return origToDataURL.apply(copy || this, args);
    };
    HTMLCanvasElement.prototype.toBlob = function (...args) {
      const copy = noisyCopy(this);
      return origToBlob.apply(copy || this, args);
    };
    CanvasRenderingContext2D.prototype.getImageData = function (sx, sy, sw, sh, ...rest) {
      const img = origGetImageData.call(this, sx, sy, sw, sh, ...rest);
      if (active && img && img.data && img.width * img.height >= 4 && img.width * img.height <= canvasLimit()) {
        try {
          noiseImageData(img.data);
          report("canvas");
        } catch {
          // Ignorar
        }
      }
      return img;
    };
  } catch {
    // Ignorar
  }

  // -------------------------------------------------------------------- Audio
  try {
    const seen = new WeakMap();
    const origGetChannelData = AudioBuffer.prototype.getChannelData;
    AudioBuffer.prototype.getChannelData = function (channel) {
      const arr = origGetChannelData.call(this, channel);
      if (active && arr && arr.length > 0 && arr.length <= 500000) {
        let done = seen.get(this);
        if (!done) seen.set(this, (done = new Set()));
        if (!done.has(channel)) {
          done.add(channel);
          const rnd = mulberry32(SEED ^ 0xa5a5);
          for (let i = 0; i < arr.length; i += 16) arr[i] += (rnd() - 0.5) * 2e-7;
          report("audio");
        }
      }
      return arr;
    };
    if (typeof AnalyserNode !== "undefined") {
      const origFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
      AnalyserNode.prototype.getFloatFrequencyData = function (array) {
        origFloatFreq.call(this, array);
        if (active && array && array.length) {
          const rnd = mulberry32(SEED ^ 0x5a5a);
          for (let i = 0; i < array.length; i++) array[i] += (rnd() - 0.5) * 0.002;
          report("audio");
        }
      };
    }
  } catch {
    // Ignorar
  }

  // ------------------------------------------------------------------- WebGL
  try {
    const patchGL = (proto) => {
      if (!proto) return;
      const origGetParameter = proto.getParameter;
      proto.getParameter = function (pname) {
        if (active && strict()) {
          if (pname === 37445) {
            report("webgl");
            return "Google Inc.";
          }
          if (pname === 37446) {
            report("webgl");
            return "ANGLE (Generic Renderer)";
          }
        }
        return origGetParameter.call(this, pname);
      };
    };
    patchGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
    patchGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);
  } catch {
    // Ignorar
  }

  // ------------------------------------------------------- Navigator / tiempo
  const defineGetter = (obj, prop, getter) => {
    try {
      Object.defineProperty(obj, prop, { configurable: true, get: getter });
    } catch {
      // Ignorar
    }
  };

  const realConcurrency = navigator.hardwareConcurrency || 4;
  const bucketConcurrency = realConcurrency >= 8 ? 8 : 4;
  defineGetter(navigator, "hardwareConcurrency", () => (active ? bucketConcurrency : realConcurrency));

  if ("deviceMemory" in navigator) {
    const realMemory = navigator.deviceMemory || 8;
    const bucketMemory = realMemory >= 8 ? 8 : 4;
    defineGetter(navigator, "deviceMemory", () => (active ? bucketMemory : realMemory));
  }

  try {
    const realLanguages = Object.freeze(Array.from(navigator.languages || []));
    const firstOnly = Object.freeze(realLanguages.slice(0, 1));
    defineGetter(navigator, "languages", () => (active && strict() ? firstOnly : realLanguages));
  } catch {
    // Ignorar
  }

  try {
    if (typeof navigator.getBattery === "function") {
      const origGetBattery = navigator.getBattery.bind(navigator);
      navigator.getBattery = function () {
        if (!active) return origGetBattery();
        return Promise.resolve({
          charging: true,
          chargingTime: 0,
          dischargingTime: Infinity,
          level: 1,
          addEventListener: () => {},
          removeEventListener: () => {},
          dispatchEvent: () => true
        });
      };
    }
  } catch {
    // Ignorar
  }

  try {
    const origNow = Performance.prototype.now;
    Performance.prototype.now = function () {
      const t = origNow.call(this);
      return active && strict() ? Math.round(t * 10) / 10 : t;
    };
  } catch {
    // Ignorar
  }
})();
