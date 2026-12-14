/**
 * CryptAD — Escudo Anti-ClickFix / Secuestro de Portapapeles (MAIN world)
 * Intercepta intentos maliciosos de páginas web de copiar comandos ejecutables
 * (PowerShell, mshta, cmd, certutil, curl|sh) al portapapeles.
 */

(() => {
  let guardActive = true;
  let allowOnceText = null;

  const CLICKFIX_PATTERNS = [
    /\bpowershell(?:\.exe)?\b[\s\S]{0,180}(?:-e(?:nc|ncodedcommand)?\b|-w(?:indowstyle)?\s+hidden\b|-nop(?:rofile)?\b|-ep\s+bypass\b|-executionpolicy\s+bypass\b|\biex\b|invoke-expression|downloadstring|\birm\s+https?:\/\/)/i,
    /\bmshta(?:\.exe)?\s+["']?https?:\/\//i,
    /\bcmd(?:\.exe)?\s+\/[ck]\s+[\s\S]{0,160}(?:https?:\/\/|powershell|mshta|certutil|bitsadmin|curl\b)/i,
    /\bcertutil(?:\.exe)?\b[\s\S]{0,120}-urlcache\b/i,
    /\bbitsadmin(?:\.exe)?\b[\s\S]{0,120}\/transfer\b/i,
    /\b(?:curl|wget)\s+[^\n]{0,200}https?:\/\/[^\n]{0,200}\|\s*(?:ba)?sh\b/i,
    /\bregsvr32(?:\.exe)?\s+[^\n]*\/i:https?:\/\//i,
    /\b(?:wscript|cscript)(?:\.exe)?\s+[^\n]*https?:\/\//i
  ];

  function isMaliciousPayload(text) {
    if (typeof text !== "string" || text.length < 10) return false;
    return CLICKFIX_PATTERNS.some((rx) => rx.test(text));
  }

  function notifyBlocked(text) {
    const clean = text.replace(/\s+/g, " ").trim();
    const preview = clean.length > 140 ? `${clean.slice(0, 140)}…` : clean;
    window.dispatchEvent(
      new CustomEvent("cryptad-clipboard-blocked", {
        detail: { preview, fullText: text }
      })
    );
  }

  window.addEventListener("cryptad-config", (e) => {
    if (e.detail && typeof e.detail.clipboardGuard === "boolean") {
      guardActive = e.detail.clipboardGuard;
    }
  });

  window.addEventListener("cryptad-clipboard-allow-once", (e) => {
    const text = e.detail?.text;
    if (typeof text === "string" && origWriteText && navigator.clipboard) {
      allowOnceText = text;
      origWriteText.call(navigator.clipboard, text).catch(() => {});
    }
  });

  // 1. Interceptar navigator.clipboard.writeText
  const origWriteText = navigator.clipboard?.writeText?.bind(navigator.clipboard);
  if (navigator.clipboard && typeof origWriteText === "function") {
    try {
      Object.defineProperty(navigator.clipboard, "writeText", {
        configurable: true,
        writable: true,
        value: function (text) {
          if (guardActive && typeof text === "string") {
            if (allowOnceText !== null && text === allowOnceText) {
              allowOnceText = null;
              return origWriteText(text);
            }
            if (isMaliciousPayload(text)) {
              notifyBlocked(text);
              return Promise.reject(new DOMException("Bloqueado por CryptAD (Anti-ClickFix)", "NotAllowedError"));
            }
          }
          return origWriteText(text);
        }
      });
    } catch {
      // Algunos navegadores congelan navigator.clipboard en contextos no seguros
    }
  }

  // 2. Interceptar DataTransfer.prototype.setData (secuestro en evento 'copy')
  const origSetData = DataTransfer?.prototype?.setData;
  if (typeof origSetData === "function") {
    try {
      DataTransfer.prototype.setData = function (format, data) {
        if (
          guardActive &&
          typeof data === "string" &&
          String(format || "").toLowerCase().includes("text")
        ) {
          if (allowOnceText !== null && data === allowOnceText) {
            allowOnceText = null;
            return origSetData.call(this, format, data);
          }
          if (isMaliciousPayload(data)) {
            notifyBlocked(data);
            return;
          }
        }
        return origSetData.call(this, format, data);
      };
    } catch {
      // Ignorar si no es configurable
    }
  }
})();
