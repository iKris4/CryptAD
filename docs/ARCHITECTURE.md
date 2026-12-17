# CrystAD — Arquitectura, actualización segura y sostenibilidad

## Flujo de actualización de listas (v2.1)

```
GitHub Actions (diario)                       Navegador del usuario (cada 12 h + jitter)
 tools/build-lists.mjs                         background/updater.js
  ├─ descarga fuentes públicas                 ├─ GET manifest.json  ──► verifica firma Ed25519 (clave pública incrustada)
  ├─ deduplica y excluye lo ya cubierto        ├─ si versión nueva: GET lists.json.gz
  │   por los rulesets estáticos (delta)       ├─ valida tamaño + SHA-256 del manifest firmado
  ├─ guarda anti-envenenamiento (-50 %)        ├─ descomprime (DecompressionStream) y valida cada dominio
  ├─ lists.json.gz + manifest.json firmado     ├─ guarda en storage.local y reconstruye reglas DNR dinámicas
  └─ release "lists-latest" (gratis)           └─ ante cualquier fallo: conserva la última lista válida + backoff (15 min → 12 h)
```

- Solo se descargan **datos** (dominios), nunca código. Compatible con las reglas de Manifest V3.
- Las reglas dinámicas usan `requestDomains` en lotes de 1000 dominios (1 regla = 1000 dominios), así que
  ~100 000 dominios ocupan ~100 reglas de las 30 000 permitidas.
- `syncDNR` es incremental: calcula el diff y hace **una sola** llamada atómica a `updateDynamicRules`.
  Si el navegador rechaza por límite, descarta categorías de menor valor (ads → trackers → cname) y lo registra en `dnrStatus`.
- Los rulesets estáticos que no caben en el presupuesto global se activan por prioridad (url-cleaner > malware > trackers > ads).
- El parseo en el dispositivo (`updateLiveFilters`) queda solo como arranque si nunca hubo una lista firmada válida.

## Clave de firma (una sola vez)

1. `node tools/keygen.mjs` genera `.secrets/lists-signing.pem` (ignorado por git) e imprime la clave pública.
2. La clave pública ya está en `background/updater.js` (`LISTS_PUBLIC_KEY_B64`).
3. Añade el contenido del PEM como secreto del repositorio **`CRYSTAD_SIGNING_KEY`** (Settings → Secrets → Actions).
4. Haz una copia de seguridad cifrada del PEM. Si se pierde, hay que publicar una nueva versión de la extensión con otra clave pública.

## Privacidad del proyecto

- Sin telemetría, sin cuentas, sin identificadores. Las únicas peticiones de red de la extensión son
  `manifest.json` y `lists.json.gz` del release público (los mismos bytes para todos los usuarios).
- Puntuación de privacidad, heurísticas y estadísticas: 100 % locales.

## Sostenibilidad

- **Costo fijo cero:** GitHub Actions (repos públicos gratis) + GitHub Releases como CDN estático.
- **Financiación:** donaciones voluntarias (GitHub Sponsors / Open Collective). Nunca anuncios "aceptables", afiliados ni venta de datos.
- **Mantenimiento mínimo:** el CI valida manifests, sintaxis, rulesets, firma y pruebas en cada PR; las listas se recompilan solas.
- **Modularidad:** cada módulo = un archivo en `content/` o `background/` + una bandera en `FEATURE_FLAGS`.

## Módulos de la suite (v2.1)

- **Carga dinámica (`background/modules.js`)**: cada módulo (`defuser`, `fingerprint`, `clipboard`, `popunder`, `streaming`, `cookies`, `threats`, `phish-form`) se registra con `chrome.scripting.registerContentScripts` solo cuando está activo. Apagado = 0 KB inyectados.
- **Anti-fingerprinting (`content/fingerprint-main.js`)**: modos `standard` (Canvas/Audio con ruido determinista sobre copia, hardware agrupado, batería neutra) y `strict` (WebGL genérico, idiomas reducidos, `performance.now()` a 0.1 ms).
- **Detector de amenazas emergentes (`content/miner-guard-main.js` + `content/threat-scan.js`)**: bloquea WebSockets a pools de minado y Workers mineros, detecta ráfagas Workers+WASM y escanea scripts inline ofuscados en `requestIdleCallback`.
- **Anti-phishing heurístico de formularios (`content/phish-heuristics.js` + `content/phish-form.js`)**: puntúa formularios con `<input type="password">` (HTTP, IP cruda, TLD de riesgo, envío a dominio externo, imitación de marca) y muestra alerta en Shadow DOM.
- **Estadísticas en producción**: cuando `onRuleMatchedDebug` no existe (extensiones empaquetadas), el service worker sincroniza deltas por pestaña vía `getMatchedRules({ tabId, minTimeStamp })` con marca de agua para evitar duplicados.

## Pendiente / siguientes pasos

- Publicación automática en Chrome Web Store / AMO desde `release.yml` cuando haya credenciales.
- Pruebas E2E automatizadas con Puppeteer en CI contra un conjunto de sitios canario.
