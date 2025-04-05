# ✨ Web Security Header Checker v2.1 ✨

[![Python Version](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)

Una herramienta avanzada de línea de comandos en Python para realizar un análisis exhaustivo de las cabeceras de seguridad HTTP y los atributos de las cookies (`Set-Cookie`) de una URL dada. Proporciona un informe detallado con niveles de severidad, recomendaciones prácticas y opciones de salida flexibles, incluyendo una interfaz enriquecida en la consola gracias a `rich`.

## 🚀 ¿Por qué usar esta herramienta?

En el panorama web actual, configurar correctamente las cabeceras HTTP es **crucial** para proteger tus aplicaciones y usuarios contra ataques comunes como Cross-Site Scripting (XSS), Clickjacking, filtración de información y más. Esta herramienta te ayuda a:

*   **Auditar Rápidamente:** Obtén una visión general rápida y detallada de la postura de seguridad de las cabeceras de un sitio web.
*   **Identificar Debilidades:** Detecta cabeceras faltantes, configuraciones inseguras o valores obsoletos.
*   **Analizar Cookies:** Verifica si las cookies se establecen con atributos seguros (`HttpOnly`, `Secure`, `SameSite`).
*   **Aprender y Mejorar:** Entiende la importancia de cada cabecera y obtén recomendaciones concretas para fortalecer tu configuración.
*   **Integrar en Flujos:** Usa la salida JSON para incorporar los análisis en tus scripts o procesos de CI/CD.

## 📊 Ejemplo de Salida (Interfaz `rich`)

La salida por defecto utiliza `rich` para presentar la información de forma clara y estructurada:

```text
 C:\> python header_checker.py https://example.com

 ██████╗ ███████╗███████╗ ██████╗ ██╗   ██╗███████╗████████╗███████╗███████╗ ██████╗ ███████╗███████╗███████╗██████╗
██╔════╝ ██╔════╝██╔════╝██╔════╝ ██║   ██║██╔════╝╚══██╔══╝██╔════╝██╔════╝██╔════╝ ██╔════╝██╔════╝██╔════╝██╔══██╗
██║  ███╗███████╗███████╗██║  ███╗██║   ██║███████╗   ██║   ███████╗███████╗██║  ███╗███████╗███████╗███████╗██████╔╝
██║   ██║╚════██║╚════██║██║   ██║██║   ██║╚════██║   ██║   ╚════██║╚════██║██║   ██║╚════██║╚════██║╚════██║██╔═══╝
╚██████╔╝███████║███████║╚██████╔╝╚██████╔╝███████║   ██║   ███████║███████║╚██████╔╝███████║███████║███████║██║
 ╚═════╝ ╚══════╝╚══════╝ ╚═════╝  ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝╚══════╝ ╚═════╝ ╚══════╝╚══════╝╚══════╝╚═╝   v2.1

─────────────────────────────────────────── Web Security Header Checker v2.1 ────────────────────────────────────────────
 INFO    Iniciando análisis para: https://example.com
 INFO    Realizando petición GET (Timeout: 15s)...
 SUCCESS Petición exitosa (Código: 200)
 INFO    Analizando cabeceras y cookies...
─────────────────────────────────────────── Análisis de Cabeceras de Seguridad ────────────────────────────────────────────
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━┓
┃ Cabecera                     ┃ Estado       ┃ Severidad ┃ Valor / Hallazgos                                 ┃ Docs  ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━┩
│ Strict-Transport-Security    │ 🟩 GOOD      │ GOOD      │ Valor: max-age=63072000; includeSubDomains; preload │ :link:│
│                              │              │           │ Hallazgos:                                        │       │
│                              │              │           │ - [🟩 GOOD    ] 'max-age' presente y largo (63072… │       │
│                              │              │           │ - [🟩 GOOD    ] 'includeSubDomains' presente.       │       │
│                              │              │           │ - [🟩 GOOD    ] 'preload' presente y cumple requi… │       │
│                              │              │           │ - [🟩 GOOD    ] Configuración HSTS robusta.         │       │
├──────────────────────────────┼──────────────┼───────────┼───────────────────────────────────────────────────┼───────┤
│ x-frame-options              │ 🟨 MEDIUM   │ MEDIUM    │ Valor: SAMEORIGIN                                 │ :link:│
│                              │              │           │ Hallazgos:                                        │       │
│                              │              │           │ - [🟨 MEDIUM  ] Falta 'frame-ancestors' en CSP.    │       │
│                              │              │           │   🔧 Usar 'frame-ancestors' para controlar el fra…│       │
│                              │              │           │ - [🟩 GOOD    ] Valor 'SAMEORIGIN'.                 │       │
├──────────────────────────────┼──────────────┼───────────┼───────────────────────────────────────────────────┼───────┤
│ x-content-type-options       │ 🟥 HIGH      │ HIGH      │ Valor: sniff                                      │ :link:│
│                              │              │           │ Hallazgos:                                        │       │
│                              │              │           │ - [🟥 HIGH    ] Valor 'sniff' inválido.             │       │
│                              │              │           │   🔧 Establecer el valor a 'nosniff'.             │       │
├──────────────────────────────┼──────────────┼───────────┼───────────────────────────────────────────────────┼───────┤
│ permissions-policy           │ 🟨 MEDIUM   │ MEDIUM    │ Valor: geolocation=(self), camera=()              │ :link:│
│                              │              │           │ Hallazgos:                                        │       │
│                              │              │           │ - [🟨 MEDIUM  ] Permiso para 'microphone' no rest… │       │
│                              │              │           │   🔧 Restringir 'microphone=()' si no es necesar…│       │
├──────────────────────────────┼──────────────┼───────────┼───────────────────────────────────────────────────┼───────┤
│ content-security-policy      │ 🟥 HIGH      │ HIGH      │ Valor: default-src 'self'; script-src 'unsafe-i…│ :link:│
│                              │              │           │ Hallazgos:                                        │       │
│                              │              │           │ - [🟥 HIGH    ] 'unsafe-inline' en script-src.    │       │
│                              │              │           │   🔧 Evitar 'unsafe-inline' y 'unsafe-eval'. Us…│       │
│                              │              │           │ - [🟨 MEDIUM  ] Falta 'object-src'.                 │       │
│                              │              │           │   🔧 Establecer 'object-src' a 'none' si no se u…│       │
└──────────────────────────────┴──────────────┴───────────┴───────────────────────────────────────────────────┴───────┘
──────────────────────────────────────────── Análisis de Cookies (Set-Cookie) ─────────────────────────────────────────────
┏━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Cookie Name              ┃ Severidad ┃ Atributos / Hallazgos                                                       ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ sessionid                │ 🟥 HIGH   │ Atributos: HttpOnly: [i]True[/i]; Secure: [i]False[/i]; SameSite:          │
│                          │           │ [i]Lax (default moderno)[/i]; Path: [i]/[/i]                              │
│                          │           │ Hallazgos:                                                                  │
│                          │           │ - [🟩 GOOD    ] 'HttpOnly' presente.                                        │
│                          │           │ - [🟥 HIGH    ] 'Secure' ausente en HTTPS.                                  │
│                          │           │   🔧 Añadir 'Secure' a 'sessionid'.                                       │
│                          │           │ - [🟨 MEDIUM  ] 'SameSite' no especificado.                                 │
│                          │           │   🔧 Establecer 'SameSite' explícitamente (Lax o Strict) para 'sessionid'…│
│                          │           │ - [🟦 INFO    ] 'Path' es amplio ('/').                                     │
│                          │           │   🔧 Restringir 'Path' de 'sessionid' si es posible.                      │
│                          │           │ - [🟩 GOOD    ] 'Domain' no especificado (restringido al host).             │
│                          │           │ - [🟩 GOOD    ] Cookie de sesión.                                           │
│                          │           │ - [⬜ LOW     ] No usa prefijos seguros (__Secure-/__Host-).                │
│                          │           │   🔧 Usar prefijos '__Secure-' o '__Host-' para 'sessionid' si es una coo…│
├──────────────────────────┼───────────┼─────────────────────────────────────────────────────────────────────────────┤
│ tracking_id              │ 🟨 MEDIUM  │ Atributos: Secure: [i]True[/i]; SameSite: [i]None[/i]; Path: [i]/[/i];    │
│                          │           │ Max-Age: [i]31536000[/i]                                                   │
│                          │           │ Hallazgos:                                                                  │
│                          │           │ - [🟥 HIGH    ] 'HttpOnly' ausente.                                         │
│                          │           │   🔧 Añadir 'HttpOnly' a 'tracking_id'.                                   │
│                          │           │ - [🟩 GOOD    ] 'Secure' presente y HTTPS.                                  │
│                          │           │ - [🟦 INFO    ] 'SameSite=None' presente.                                   │
│                          │           │   🔧 Asegurar que 'tracking_id' sea necesaria cross-site.                 │
│                          │           │ - [🟦 INFO    ] 'Path' es amplio ('/').                                     │
│                          │           │   🔧 Restringir 'Path' de 'tracking_id' si es posible.                    │
│                          │           │ - [🟩 GOOD    ] 'Domain' no especificado (restringido al host).             │
│                          │           │ - [🟩 GOOD    ] Cookie persistente.                                         │
│                          │           │ - [⬜ LOW     ] No usa prefijos seguros (__Secure-/__Host-).                │
│                          │           │   🔧 Usar prefijos '__Secure-' o '__Host-' para 'tracking_id' si es una c…│
└──────────────────────────┴───────────┴─────────────────────────────────────────────────────────────────────────────┘
─────────────────────────────────────────── Observaciones Adicionales ───────────────────────────────────────────────────
┏━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Tipo                     ┃ Severidad ┃ Mensaje / Recomendación                                                     ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Server Header            │ 🟨 MEDIUM  │ Cabecera 'Server' revela versión detallada: 'nginx/1.18.0'                  │
│                          │           │ 🔧 Ocultar o minimizar la información en la cabecera 'Server'.              │
├──────────────────────────┼───────────┼─────────────────────────────────────────────────────────────────────────────┤
│ X-Powered-By Header      │ 🟨 MEDIUM  │ Cabecera 'X-Powered-By' presente: 'PHP/7.4.3'                               │
│                          │           │ 🔧 Eliminar la cabecera 'X-Powered-By'.                                     │
├──────────────────────────┼───────────┼─────────────────────────────────────────────────────────────────────────────┤
│ Caching Headers          │ ⬜ LOW      │ Faltan 'no-store' o 'no-cache' en Cache-Control.                            │
│                          │           │ 🔧 Para contenido sensible, usar 'Cache-Control: no-store, no-cache, must-r…│
└──────────────────────────┴───────────┴─────────────────────────────────────────────────────────────────────────────┘
────────────────────────────────────────────────── Resumen Final ───────────────────────────────────────────────────────
 Recuento total de hallazgos por severidad:
 - [🟥 HIGH    ]: 4
 - [🟨 MEDIUM  ]: 6
 - [⬜ LOW     ]: 4
 - [🟦 INFO    ]: 5
 - [🟩 GOOD    ]: 10

✨ Características Clave Detalladas (v2.1)

Análisis Profundo de Cabeceras:

Strict-Transport-Security (HSTS): max-age (>6m/1y), includeSubDomains, preload + requisitos.

Content-Security-Policy (CSP): Detección de 'unsafe-inline', 'unsafe-eval'. Comprobación de ausencia de default-src, script-src, object-src, base-uri. Análisis de frame-ancestors.

X-Frame-Options (XFO): Valida DENY, SAMEORIGIN. Advierte sobre ALLOW-FROM. Compara con frame-ancestors.

X-Content-Type-Options: Requiere nosniff.

Referrer-Policy: Clasifica políticas comunes por seguridad.

Permissions-Policy (y Feature-Policy obsoleto): Presencia y restricción de features comunes.

Cross-Origin-* (COEP, COOP, CORP): Validación de valores para aislamiento cross-origin.

Clear-Site-Data: Presencia y validez básica.

X-XSS-Protection: Análisis y advertencia de obsolescencia.

🍪 Análisis Exhaustivo de Cookies (Set-Cookie):

HttpOnly: Previene acceso vía JavaScript (XSS).

Secure: Asegura transmisión solo sobre HTTPS.

SameSite (Strict/Lax/None): Mitiga ataques CSRF. Valida None+Secure.

Path: Controla el alcance de la cookie. Advierte si es demasiado amplio (/).

Domain: Controla a qué dominios se envía. Advierte si está presente (puede ser amplio).

Max-Age/Expires: Distingue cookies de sesión vs. persistentes.

Prefixes (__Secure-, __Host-): Verifica el uso correcto de prefijos para cookies sensibles.

ℹ️ Detección de Cabeceras Informativas:

Server, X-Powered-By: Advierte sobre la divulgación de tecnología/versiones.

🌡️ Análisis Básico de Caché:

Cache-Control, Pragma: Busca directivas (public, falta de no-store/no-cache) potencialmente inseguras para contenido sensible.

📊 Niveles de Severidad y Recomendaciones:

Clasificación clara: CRITICAL, HIGH, MEDIUM, LOW, INFO, GOOD.

Recomendaciones (🔧): Sugerencias prácticas para cada hallazgo significativo.

💅 Salida Enriquecida (rich): Tablas formateadas, paneles, colores, Markdown y emojis para máxima legibilidad.

💾 Salida JSON (--json): Estructura detallada para uso programático.

🗣️ Modo Verboso (-v): Muestra todas las cabeceras recibidas.

** robusta y Fallback:** Manejo de errores y funcionamiento básico sin rich.

🔧 Instalación

Se requiere Python 3.8+. ¡Usa un entorno virtual!

Clona:

git clone https://github.com/GarciaVillenaLuis/Web-Security-Header-Checker-v1.1.git # O tu URL
cd Web-Security-Header-Checker-v1.1
IGNORE_WHEN_COPYING_START
content_copy
download
Use code with caution.
Bash
IGNORE_WHEN_COPYING_END

Crea Entorno Virtual:

python -m venv venv
IGNORE_WHEN_COPYING_START
content_copy
download
Use code with caution.
Bash
IGNORE_WHEN_COPYING_END

Activa Entorno Virtual:

Windows: .\venv\Scripts\activate

macOS/Linux: source venv/bin/activate
(Verás (venv) al inicio del prompt)

Instala Dependencias:

pip install -r requirements.txt
IGNORE_WHEN_COPYING_START
content_copy
download
Use code with caution.
Bash
IGNORE_WHEN_COPYING_END
🚀 Uso
python header_checker.py <URL_COMPLETA> [OPCIONES]
IGNORE_WHEN_COPYING_START
content_copy
download
Use code with caution.
Bash
IGNORE_WHEN_COPYING_END

Argumentos:

url: (Obligatorio) URL a analizar (http:// o https://).

Opciones:

-t N, --timeout N: Timeout de petición en segundos (Default: 15).

-ua "AGENT", --user-agent "AGENT": User-Agent personalizado.

--json: Salida en formato JSON.

-v, --verbose: Muestra todas las cabeceras recibidas.

Ejemplos:

# Análisis estándar
python header_checker.py https://www.github.com

# Salida JSON
python header_checker.py https://developer.mozilla.org --json

# Modo verboso con timeout extendido
python header_checker.py https://owasp.org -t 25 -v
IGNORE_WHEN_COPYING_START
content_copy
download
Use code with caution.
Bash
IGNORE_WHEN_COPYING_END
📈 Interpretando la Salida (rich)

Panel Inicial: Muestra el título y la URL objetivo.

Panel de Cabeceras Detalladas (si -v): Lista todas las cabeceras recibidas.

Panel de Análisis de Cabeceras:

Tabla principal con el análisis de las cabeceras de seguridad clave.

Columnas: Cabecera, Estado (Presente/Ausente/Obsoleto), Severidad (General), Valor / Hallazgos (Valor real y lista de problemas/recomendaciones específicos), Docs (Link a MDN).

Panel de Análisis de Cookies:

Tabla con cada cookie analizada (Set-Cookie).

Columnas: Cookie Name, Severidad (General), Atributos / Hallazgos (Atributos clave y lista de problemas/recomendaciones).

Panel de Observaciones Adicionales:

Tabla para hallazgos generales (Server, X-Powered-By, Cache, conflictos).

Columnas: Tipo (del chequeo), Severidad, Mensaje / Recomendación.

Panel de Resumen Final:

Recuento total de hallazgos por cada nivel de severidad (CRITICAL a GOOD).

Niveles de Severidad:

CRITICAL: Requiere atención inmediata.

HIGH: Defecto de seguridad significativo.

MEDIUM: Configuración subóptima o riesgo moderado.

LOW: Problema menor o buena práctica no seguida.

INFO: Hallazgo informativo, no necesariamente un problema.

GOOD: Configuración segura detectada.

Recomendaciones (🔧): Busca el emoji de la llave inglesa (🔧) junto a los hallazgos para obtener sugerencias concretas de mejora.

💾 Salida JSON (--json)

Al usar la opción --json, la salida será un objeto JSON con la siguiente estructura principal:

{
  "target_url": "...",
  "final_url": "...",
  "status_code": ...,
  "is_https": ...,
  "headers_analysis": {
    "Header-Name": {
      "status": "...", "value": "...", "severity": "...", "doc_url": "...",
      "findings": [{"severity": "...", "message": "...", "recommendation": "..."}, ...]
    },
    ...
  },
  "cookies_analysis": [
    {
      "name": "...", "value": "...", "attributes": {...}, "severity": "...",
      "findings": [{"severity": "...", "message": "...", "recommendation": "..."}, ...]
    },
    ...
  ],
  "general_observations": [
    {"check": "...", "severity": "...", "message": "...", "recommendation": "..."},
    ...
  ]
}
IGNORE_WHEN_COPYING_START
content_copy
download
Use code with caution.
Json
IGNORE_WHEN_COPYING_END
⚠️ Limitaciones

Análisis Estático: Solo analiza cabeceras de una única petición GET. No simula interacciones de usuario ni detecta vulnerabilidades de lógica de aplicación.

Contexto Importa: La criticidad real depende del tipo de sitio y datos manejados.

Parsing Limitado: CSP y Permissions-Policy son complejos; el análisis se basa en patrones comunes, no en un parseo gramatical completo.

No es un Escáner Completo: Complementa, pero no reemplaza, escáneres de vulnerabilidades o pruebas de penetración.

🤝 Contribuciones

¡Las contribuciones son bienvenidas! Si tienes ideas, mejoras o encuentras un bug:

Revisa los Issues existentes.

Abre un nuevo Issue para discutir tu idea o reportar un problema.

Crea un Pull Request con tus cambios (preferiblemente vinculado a un Issue).

📄 Licencia

Distribuido bajo la Licencia MIT. Ver LICENSE para más información (si existe en el repo).

IGNORE_WHEN_COPYING_START
content_copy
download
Use code with caution.
IGNORE_WHEN_COPYING_END