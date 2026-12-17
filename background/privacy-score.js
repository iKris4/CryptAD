/**
 * CrystAD — Puntuación de privacidad por sitio (100% local, función pura).
 * Entrada: resumen de la pestaña (bloqueos por categoría) y la URL.
 * Salida:  { score: 0-100, grade: "A".."F", factors: [{ id, label, delta, detail }] }
 * La nota refleja a cuánto rastreo/riesgo estaba expuesta la página (antes de bloquear),
 * y explica cada penalización en lenguaje claro.
 */
function computePrivacyScore(summary, url) {
  const s = summary || {};
  const factors = [];
  let score = 100;
  const add = (id, label, delta, detail) => {
    if (!delta) return;
    score += delta;
    factors.push({ id, label, delta, detail });
  };

  let protocol = "";
  try {
    protocol = new URL(url || "").protocol;
  } catch {
    // URL no analizable (página interna del navegador)
  }
  if (protocol === "http:") {
    add("insecure", "Conexión sin cifrar", -25, "La página usa HTTP: cualquiera en tu red puede leer lo que envías.");
  }

  const threats = (s.malware || 0) + (s.phishing || 0) + (s.clickfix || 0) + (s.miner || 0);
  if (threats > 0) {
    add("threats", "Amenazas detectadas", -40, `Se bloquearon ${threats} intentos de malware, phishing, criptominado o engaño.`);
  }

  if ((s.fingerprint || 0) > 0) {
    add("fingerprint", "Intentos de fingerprinting", -10, "La página intentó leer huellas de Canvas, Audio o WebGL (protegido).");
  }

  const trackers = (s.trackers || 0) + (s.urlClean || 0);
  if (trackers > 0) {
    add(
      "trackers",
      "Rastreadores",
      -Math.min(30, trackers * 2),
      `${trackers} peticiones de seguimiento o parámetros de rastreo eliminados.`
    );
  }

  const ads = (s.ads || 0) + (s.streaming || 0);
  if (ads > 0) {
    add("ads", "Publicidad de terceros", -Math.min(12, ads), `${ads} recursos publicitarios bloqueados (suelen perfilarte).`);
  }

  if ((s.popunder || 0) > 0) {
    add("popunder", "Ventanas emergentes agresivas", -8, `${s.popunder} aperturas no solicitadas bloqueadas.`);
  }

  const distinctDomains = Array.isArray(s.domains) ? s.domains.length : 0;
  if (distinctDomains >= 10) {
    add("domains", "Muchos dominios externos", -Math.min(10, Math.floor(distinctDomains / 5)), `La página contactó con ${distinctDomains}+ dominios de terceros bloqueables.`);
  }

  if ((s.cookies || 0) > 0) {
    factors.push({ id: "cookies", label: "Cookies", delta: 0, detail: "Se rechazó automáticamente un aviso de cookies." });
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade, factors };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { computePrivacyScore };
}
