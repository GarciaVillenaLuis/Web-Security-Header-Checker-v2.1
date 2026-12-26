# Web Security Header Checker v2.1

[![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
<!-- Añade más badges si es relevante (ej. build status, coverage) -->

Una herramienta avanzada de línea de comandos en Python para realizar un análisis exhaustivo de las cabeceras de seguridad HTTP y los atributos de las cookies (`Set-Cookie`) de una URL dada. Proporciona un informe detallado con niveles de severidad, recomendaciones y opciones de salida flexibles.

## Descripción General

Esta herramienta va más allá de la simple comprobación de presencia/ausencia de cabeceras. Realiza una petición HTTP GET, extrae cabeceras y cookies de la respuesta, y las analiza en busca de configuraciones de seguridad comunes y potenciales debilidades. Utiliza la librería `rich` para una presentación clara y coloreada en la consola, y ofrece una salida JSON para integración programática.

## ✨ Características Clave (v2.1)

*   **Análisis Detallado de Cabeceras:**
    *   **`Strict-Transport-Security` (HSTS):** Verifica `max-age` (recomendando >6 meses/1 año), `includeSubDomains` y `preload` (incluyendo sus requisitos).
    *   **`Content-Security-Policy` (CSP):** Detecta directivas peligrosas (`'unsafe-inline'`, `'unsafe-eval'`), ausencia de directivas clave (`default-src`, `script-src`, `object-src`, `base-uri`) y configuración de `frame-ancestors`.
    *   **`X-Frame-Options` (XFO):** Valida `DENY`, `SAMEORIGIN` y advierte sobre `ALLOW-FROM` obsoleto. Compara con `frame-ancestors` de CSP.
    *   **`X-Content-Type-Options`:** Verifica que el valor sea `nosniff`.
    *   **`Referrer-Policy`:** Clasifica las políticas según su nivel de seguridad/privacidad.
    *   **`Permissions-Policy` (y `Feature-Policy` obsoleto):** Comprueba si está presente y si restringe características sensibles comunes.
    *   **`Cross-Origin-*` Policies (COEP, COOP, CORP):** Valida los valores comunes para habilitar el aislamiento cross-origin.
    *   **`Clear-Site-Data`:** Verifica presencia y validez básica.
    *   **`X-XSS-Protection`:** Analiza la configuración y advierte sobre su obsolescencia.
*   **🍪 Análisis Exhaustivo de Cookies (`Set-Cookie`):**
    *   Parsea múltiples cabeceras `Set-Cookie`.
    *   Para cada cookie, analiza los atributos:
        *   **`HttpOnly`:** Ausencia es marcada como ALTA severidad.
        *   **`Secure`:** Ausencia en HTTPS es marcada como ALTA severidad.
        *   **`SameSite`:** Recomienda `Lax` o `Strict`. Valida `None` (requiere `Secure`). Advierte si no está especificado.
        *   **`Path`:** Advierte si es demasiado amplio (`/`).
        *   **`Domain`:** Advierte si está especificado (puede ser amplio).
        *   **`Max-Age`/`Expires`:** Distingue entre cookies de sesión y persistentes.
*   **ℹ️ Detección de Cabeceras Informativas:**
    *   **`Server`:** Advierte si revela versiones detalladas. Recomienda minimizarla.
    *   **`X-Powered-By`:** Advierte si está presente. Recomienda eliminarla.
*   **🌡️ Análisis Básico de Caché:**
    *   Revisa `Cache-Control` y `Pragma` en busca de directivas (`public`, ausencia de `no-store`/`no-cache`) que podrían ser inapropiadas para contenido sensible.
*   **📊 Niveles de Severidad y Recomendaciones:**
    *   Clasifica cada hallazgo (CRITICAL, HIGH, MEDIUM, LOW, INFO, GOOD).
    *   Proporciona **recomendaciones** concretas para solucionar o mejorar la configuración encontrada.
*   **💅 Salida Enriquecida con `rich`:**
    *   Informes claros y formateados usando tablas y paneles coloreados.
    *   Uso de Markdown para resaltar hallazgos y recomendaciones.
    *   Enlaces clickables a la documentación de MDN.
*   **💾 Salida JSON (`--json`):**
    *   Estructura JSON completa y organizada con todos los resultados del análisis (cabeceras, cookies, observaciones) para facilitar el procesamiento por otras herramientas.
*   **🗣️ Modo Verboso (`-v`):**
    *   Opción para mostrar *todas* las cabeceras HTTP recibidas en la respuesta.
*   ** robusta:** Manejo mejorado de errores de conexión, SSL, timeout y parseo.
*   **Fallback:** Funciona con salida de texto básica si `rich` no está instalado.

## 🔧 Instalación

Se requiere **Python 3.8+**. Se recomienda encarecidamente utilizar un entorno virtual.

1.  **Clona el repositorio:**
    ```bash
    git clone <URL_DEL_REPOSITORIO_GITHUB>
    cd <nombre-del-directorio>
    ```

2.  **Crea y activa un entorno virtual:**
    ```bash
    python -m venv venv
    # En Windows:
    .\venv\Scripts\activate
    # En macOS/Linux:
    source venv/bin/activate
    ```
    *(Verás `(venv)` al inicio del prompt)*

3.  **Instala las dependencias:**
    ```bash
    pip install -r requirements.txt
    ```
    *(Esto instalará `requests`, `colorama` y `rich`)*

## 🚀 Uso

Ejecuta el script desde tu terminal (con el entorno virtual activado), pasando la URL como argumento principal.

```bash
python header_checker.py <URL_COMPLETA> [OPCIONES]

## Limitaciones

- Herramienta CLI local: comprueba la URL que le des. No la uses contra
  sistemas que no tengas permiso de analizar; no incluye protección SSRF
  porque el operador elige el destino, así que no la expongas como servicio.
- Sigue redirecciones sin analizar cada salto de la cadena por separado.
- Analiza cabeceras y cookies de la respuesta; no sustituye a un escáner de
  vulnerabilidades ni a una revisión de configuración completa.

Licencia: Apache 2.0 (ver `LICENSE`).
