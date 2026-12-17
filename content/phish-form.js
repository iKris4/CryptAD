/**
 * CrystAD — Escudo heurístico de formularios de contraseña (ISOLATED world, document_idle).
 * Analiza localmente si la página contiene un campo de contraseña en un contexto sospechoso
 * (imitación de marca, envío a dominio externo, HTTP sin cifrar, TLD de riesgo) y muestra
 * una advertencia clara en Shadow DOM sin bloquear el uso si el usuario decide continuar.
 */
(() => {
  const BANNER_ID = "crystad-phish-form-banner";
  const DISMISS_KEY = `crystad_phish_form_ok_${location.hostname}`;

  function showWarning(result) {
    if (document.getElementById(BANNER_ID)) return;
    const host = document.createElement("div");
    host.id = BANNER_ID;
    host.style.cssText =
      "position:fixed;top:14px;right:14px;z-index:2147483647;max-width:380px;font-family:system-ui,-apple-system,sans-serif;";
    const shadow = host.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      .card{background:#fff;color:#0f172a;border:2px solid #e11d48;border-radius:12px;
        box-shadow:0 12px 32px rgba(15,23,42,.22);padding:14px 16px;font-size:13px;line-height:1.45;}
      .head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;}
      .title{font-weight:700;color:#be123c;font-size:14px;}
      .score{font-size:11px;font-weight:700;background:#ffe4e6;color:#be123c;padding:2px 7px;border-radius:999px;}
      ul{margin:6px 0 10px;padding-left:18px;color:#334155;}
      li{margin-bottom:3px;}
      .actions{display:flex;gap:8px;justify-content:flex-end;}
      button{border:none;border-radius:8px;padding:6px 10px;font-size:12px;font-weight:600;cursor:pointer;}
      .leave{background:#e11d48;color:#fff;}
      .dismiss{background:#f1f5f9;color:#334155;}
    `;

    const card = document.createElement("div");
    card.className = "card";

    const head = document.createElement("div");
    head.className = "head";
    const title = document.createElement("span");
    title.className = "title";
    title.textContent = "CrystAD: posible formulario de phishing";
    const score = document.createElement("span");
    score.className = "score";
    score.textContent = `Riesgo ${result.score}/100`;
    head.append(title, score);

    const ul = document.createElement("ul");
    for (const r of result.reasons.slice(0, 4)) {
      const li = document.createElement("li");
      li.textContent = r;
      ul.appendChild(li);
    }

    const actions = document.createElement("div");
    actions.className = "actions";
    const btnDismiss = document.createElement("button");
    btnDismiss.className = "dismiss";
    btnDismiss.textContent = "Entiendo, cerrar aviso";
    btnDismiss.addEventListener("click", () => {
      try {
        sessionStorage.setItem(DISMISS_KEY, "1");
      } catch {
        // Ignorar
      }
      host.remove();
    });

    const btnLeave = document.createElement("button");
    btnLeave.className = "leave";
    btnLeave.textContent = "Salir de esta página";
    btnLeave.addEventListener("click", () => {
      if (history.length > 1) history.back();
      else location.href = "about:blank";
    });

    actions.append(btnDismiss, btnLeave);
    card.append(head, ul, actions);
    shadow.append(style, card);
    (document.documentElement || document.body).appendChild(host);
  }

  function inspect() {
    if (!globalThis.CrystADPhishHeuristics?.scorePhishingForm) return;
    try {
      if (sessionStorage.getItem(DISMISS_KEY) === "1") return;
    } catch {
      // Ignorar
    }

    const pwd = document.querySelector('input[type="password"]');
    if (!pwd) return;

    const form = pwd.closest("form");
    const formAction = form ? form.getAttribute("action") || "" : "";
    const pageText = (form ? form.textContent : document.body?.textContent || "").slice(0, 400);

    const result = globalThis.CrystADPhishHeuristics.scorePhishingForm({
      url: location.href,
      title: document.title || "",
      hasPassword: true,
      formAction,
      pageText
    });

    if (result.suspicious) {
      showWarning(result);
      try {
        chrome.runtime.sendMessage({
          type: "RECORD_SHIELD_EVENT",
          category: "phishing",
          domain: location.hostname
        });
      } catch {
        // Ignorar
      }
    }
  }

  if (typeof chrome !== "undefined" && chrome.storage?.local) {
    chrome.storage.local.get(["enabled", "phishingGuardEnabled"], (data) => {
      if (data.enabled === false || data.phishingGuardEnabled === false) return;
      if (typeof requestIdleCallback === "function") {
        requestIdleCallback(inspect, { timeout: 2500 });
      } else {
        setTimeout(inspect, 800);
      }
    });
  }
})();
