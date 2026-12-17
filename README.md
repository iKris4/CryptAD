# CrystAD — Bloqueador Multicapa de Publicidad, Rastreadores y Malware (v2.0.0)

**CrystAD** es una extensión de navegador ultraligera construida sobre **Manifest V3** (con manifiesto paralelo generado para **Firefox MV3**), diseñada por capas para minimizar el uso de RAM y CPU manteniendo privacidad estricta (cero telemetría).

## Arquitectura por 4 capas

### Capa 1 — Bloqueo de red nativo (`declarativeNetRequest` / DNR)
- **`rules/ads.json` (45,021 reglas)**: Redes publicitarias, banners, streaming y pop-ups.
- **`rules/malware.json` (20,000 reglas)**: Dominios maliciosos, adware, phishing, URLHaus y criptomineros.
- **`rules/trackers.json` (15,000 reglas)**: Analítica invasiva, píxeles de seguimiento y telemetría.
- **`rules/url-cleaner.json`**: **Desintoxicador Nativo de URLs** que elimina `utm_*`, `fbclid`, `gclid`, `igshid`, `si`, `mc_eid`, `_gl` y similares en el motor C++ del navegador (0% JavaScript).
- **Compilador Python 3 (`scripts/compile-rules.py`)**: Convierte listas estándar (EasyList, EasyList Spanish, uBlock Filters, uBlock Quick Fixes, Peter Lowe, HaGeZi, EasyPrivacy, URLHaus y Phishing Army) junto con `rules/custom-*.json` en JSON DNR limpios y sin duplicados, respetando los límites de Manifest V3.
- **Sincronización automática**: Actualiza filtros comunitarios públicos cada 24 horas mediante `chrome.alarms` o manualmente desde Opciones (cero telemetría).

### Capa 2 — Filtrado cosmético eficiente (`content/cosmetic.js`)
- Inyección CSS estática y por dominio en `document_start`.
- **`DynamicCosmeticCleaner`**: `MutationObserver` acotado con *debounce* (180 ms) y `requestIdleCallback` para ocultar contenedores dinámicos y colapsar wrappers vacíos sin afectar los FPS ni la carga inicial.

### Capa 3 — Seguridad activa local (`content/shields.js`, `clipboard-guard-main.js`, `popunder-guard-main.js`)
- **Detector Homográfico Punycode/IDN + Typosquatting pre-carga**: Decodificador RFC 3492 100% local que detecta mezcla sospechosa de alfabetos o imitación de marcas protegidas y muestra un intersticial bloqueante antes de cargar la página.
- **Escudo Anti-ClickFix**: Intercepta en `MAIN` world la copia silenciosa de comandos ejecutables (`powershell`, `mshta`, `cmd`, `certutil`, `curl | sh`).
- **Detector de Botones Falsos y Capas Invisibles**: Análisis bajo demanda en `hover`.
- **Escudo Streaming**: Neutralización de anuncios SSAI/display en Twitch (`content/twitch-guard-main.js`) y YouTube (`content/youtube-guard-main.js`).

### Capa 4 — Defuser Anti-Adblock, Cryptojacking y Privacidad (`content/defuser-main.js`)
- Stubs seguros no bloqueantes (`canRunAds`, `fuckAdBlock`, `blockAdBlock`) y filtrado selectivo de timers de detección.
- Bloqueo de `CoinHive` / `Worker` de cryptomineros conocidos.
- Suavizado ligero de *fingerprinting* (`hardwareConcurrency`, `deviceMemory`, `getBattery` y ruido mínimo en canvas pequeños).

## Funciones de alto valor para el usuario
1. **Smart Safe-Pause ("Reparar página")**: Desactiva solo cosmética y scriptlets en un dominio problemático, manteniendo siempre activa la protección contra malware, phishing y ClickFix.
2. **Rechazo automático real de cookies (`content/cookie-rejector.js`)**: Detecta CMPs conocidos (OneTrust, Cookiebot, Didomi, Quantcast, Funding Choices, CookieYes, Complianz) y botones multilingües de rechazo, restaurando el scroll automáticamente.
3. **Element Zapper persistente con Deshacer en 1 clic**: Permite seleccionar y ocultar cualquier elemento molesto guardando la regla CSS por dominio, con toast inmediato y botón *Deshacer* en el popup.
4. **Monitor de impacto real por pestaña**: Estima localmente ancho de banda ahorrado (KB/MB), milisegundos ganados y muestra en el popup únicamente los dominios bloqueados en la pestaña activa bajo inspección.

## Compilación de reglas y Firefox MV3

```bash
# Validar reglas DNR existentes (offline)
python scripts/compile-rules.py --verify

# Generar manifest.firefox.json compatible con Firefox 128+ (MV3)
python scripts/compile-rules.py --firefox-manifest

# Compilar listas desde fuentes locales sin conexión
python scripts/compile-rules.py --offline --input-dir ./lists
```

## Validación integral

```powershell
powershell -ExecutionPolicy Bypass -File scripts/validate-extension.ps1
```
