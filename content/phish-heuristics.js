/**
 * CrystAD — Motor heurístico local de phishing para formularios (funciones puras, testeables en Node).
 * Evalúa señales de la URL, el título y el formulario de contraseña sin ninguna llamada externa.
 * Salida: { score: number, suspicious: boolean, reasons: string[] }
 */
(function (root) {
  const SUSPICIOUS_TLDS = new Set([
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz", "click", "loan",
    "work", "zip", "mov", "kim", "men", "date", "racing", "win", "bid", "icu", "cfd", "sbs"
  ]);

  const PROTECTED_BRANDS = [
    { name: "PayPal", token: "paypal", domains: ["paypal.com"] },
    { name: "Google", token: "google", domains: ["google.com", "accounts.google.com", "googleapis.com"] },
    { name: "Microsoft", token: "microsoft", domains: ["microsoft.com", "live.com", "office.com", "microsoftonline.com"] },
    { name: "Apple", token: "apple", domains: ["apple.com", "icloud.com"] },
    { name: "Amazon", token: "amazon", domains: ["amazon.com", "amazon.es", "amazon.com.mx", "amazon.co.uk"] },
    { name: "Netflix", token: "netflix", domains: ["netflix.com"] },
    { name: "Facebook", token: "facebook", domains: ["facebook.com", "fb.com", "meta.com"] },
    { name: "Instagram", token: "instagram", domains: ["instagram.com"] },
    { name: "MercadoLibre", token: "mercadolibre", domains: ["mercadolibre.com", "mercadolibre.com.ar", "mercadolibre.com.mx", "mercadolibre.com.co", "mercadopago.com"] },
    { name: "BBVA", token: "bbva", domains: ["bbva.com", "bbva.es", "bbva.mx", "bbva.com.co"] },
    { name: "Santander", token: "santander", domains: ["santander.com", "bancosantander.es", "santander.com.mx"] },
    { name: "Binance", token: "binance", domains: ["binance.com", "binance.us"] },
    { name: "Steam", token: "steam", domains: ["steampowered.com", "steamcommunity.com"] },
    { name: "Discord", token: "discord", domains: ["discord.com", "discordapp.com"] }
  ];

  const IP_HOST_RX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

  function hostMatchesAny(host, allowed) {
    const h = String(host || "").toLowerCase().replace(/^www\./, "");
    return allowed.some((d) => h === d || h.endsWith(`.${d}`));
  }

  function getBaseDomain(host) {
    const parts = String(host || "").toLowerCase().replace(/^www\./, "").split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    return parts.slice(-2).join(".");
  }

  /**
   * @param {object} ctx
   * @param {string} ctx.url            URL completa de la página
   * @param {string} [ctx.title]        document.title
   * @param {boolean} ctx.hasPassword   si la página tiene <input type="password">
   * @param {string} [ctx.formAction]   action resuelto del formulario (si existe)
   * @param {string} [ctx.pageText]     muestra corta de texto visible del formulario/encabezado
   */
  function scorePhishingForm(ctx) {
    const reasons = [];
    let score = 0;

    if (!ctx || !ctx.hasPassword || !ctx.url) {
      return { score: 0, suspicious: false, reasons };
    }

    let parsed;
    try {
      parsed = new URL(ctx.url);
    } catch {
      return { score: 0, suspicious: false, reasons };
    }

    const host = parsed.hostname.toLowerCase();
    // Ignorar entorno local de desarrollo
    if (host === "localhost" || host === "127.0.0.1" || host.endsWith(".local")) {
      return { score: 0, suspicious: false, reasons };
    }

    const labels = host.split(".").filter(Boolean);
    const tld = labels[labels.length - 1] || "";

    // 1. Contraseña sobre HTTP sin cifrar
    if (parsed.protocol === "http:") {
      score += 35;
      reasons.push("Formulario de contraseña en conexión HTTP sin cifrar");
    }

    // 2. Host es una dirección IP cruda
    if (IP_HOST_RX.test(host)) {
      score += 40;
      reasons.push("Inicio de sesión alojado en una dirección IP sin dominio");
    }

    // 3. TLD de alto abuso en campañas de phishing
    if (SUSPICIOUS_TLDS.has(tld)) {
      score += 20;
      reasons.push(`Dominio con extensión de alto riesgo (.${tld})`);
    }

    // 4. Profundidad excesiva de subdominios o exceso de guiones (típico: login-paypal-verify.a.b.xyz)
    if (labels.length >= 5) {
      score += 15;
      reasons.push("Exceso de subdominios en la dirección");
    }
    const hyphenCount = (host.match(/-/g) || []).length;
    if (hyphenCount >= 3) {
      score += 15;
      reasons.push("Dominio con múltiples guiones sospechosos");
    }

    // 5. Envío del formulario a un dominio externo diferente
    if (ctx.formAction) {
      try {
        const actUrl = new URL(ctx.formAction, ctx.url);
        if (actUrl.protocol === "http:" && parsed.protocol === "https:") {
          score += 35;
          reasons.push("El formulario envía tu contraseña por HTTP sin cifrar");
        }
        const actBase = getBaseDomain(actUrl.hostname);
        const pageBase = getBaseDomain(host);
        if (actBase && pageBase && actBase !== pageBase) {
          score += 35;
          reasons.push(`El formulario envía los datos a otro dominio (${actBase})`);
        }
      } catch {
        // Ignorar action inválido
      }
    }

    // 6. Imitación de marca protegida en subdominio/ruta/título sin ser el dominio oficial
    const combined = `${host} ${parsed.pathname} ${ctx.title || ""} ${ctx.pageText || ""}`.toLowerCase();
    for (const brand of PROTECTED_BRANDS) {
      if (hostMatchesAny(host, brand.domains)) {
        // Sitio oficial de la marca: no marcar por marca
        break;
      }
      const inHost = host.includes(brand.token);
      const inTitleOrPath =
        parsed.pathname.toLowerCase().includes(brand.token) ||
        String(ctx.title || "").toLowerCase().includes(brand.token);

      if (inHost) {
        score += 45;
        reasons.push(`El dominio incluye "${brand.name}" pero no pertenece al sitio oficial`);
        break;
      }
      if (inTitleOrPath) {
        score += 30;
        reasons.push(`La página menciona "${brand.name}" en un dominio no oficial (${getBaseDomain(host)})`);
        break;
      }
    }

    return {
      score: Math.min(100, score),
      suspicious: score >= 50,
      reasons
    };
  }

  root.CrystADPhishHeuristics = { scorePhishingForm };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { scorePhishingForm };
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
