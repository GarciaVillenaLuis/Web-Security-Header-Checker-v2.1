# Web Security Header Checker v2.0

Una herramienta de línea de comandos en Python avanzada para analizar la implementación de cabeceras de seguridad HTTP en una URL, proporcionando un informe detallado con niveles de severidad, análisis de valores y salida enriquecida.

## Descripción

Esta versión mejorada realiza una petición HTTP GET a la URL especificada, extrae las cabeceras de respuesta y realiza un análisis exhaustivo de las cabeceras de seguridad clave.

**Características Principales (v2.0):**

*   **Análisis Profundo:** Comprueba la presencia y valida valores/directivas comunes para cabeceras como HSTS, CSP, X-Frame-Options, Referrer-Policy, etc.
*   **Nuevas Cabeceras:** Incluye comprobaciones para `Clear-Site-Data`, `Cross-Origin-Embedder-Policy` (COEP), `Cross-Origin-Opener-Policy` (COOP), y `Cross-Origin-Resource-Policy` (CORP).
*   **Análisis Básico de CSP:** Detecta directivas peligrosas como `'unsafe-inline'` y `'unsafe-eval'`, y la ausencia de directivas importantes como `script-src` u `object-src`.
*   **Niveles de Severidad:** Clasifica los hallazgos (cabeceras ausentes o mal configuradas) como CRITICAL, HIGH, MEDIUM, LOW, INFO, o GOOD.
*   **Salida Enriquecida:** Utiliza la librería `rich` para presentar los resultados en una tabla clara, coloreada y fácil de leer en la consola.
*   **Salida JSON:** Opción (`--json`) para obtener los resultados en formato JSON, ideal para scripting o integración con otras herramientas.
*   **Modo Verboso:** Opción (`-v`, `--verbose`) para mostrar todas las cabeceras de respuesta recibidas.
*   **Enlaces a Documentación:** Proporciona enlaces directos a la documentación de MDN para cada cabecera analizada.

## Instalación

Se requiere Python 3. Se recomienda encarecidamente utilizar un entorno virtual.

1.  **Clona el repositorio:**
    ```bash
    git clone <URL_DEL_REPOSITORIO_GITHUB>
    cd web-security-header-checker-v2.0 # O el nombre de tu carpeta
    ```

2.  **Crea y activa un entorno virtual:**
    ```bash
    python -m venv venv
    # Windows: .\venv\Scripts\activate
    # macOS/Linux: source venv/bin/activate
    ```

3.  **Instala las dependencias:**
    ```bash
    pip install -r requirements.txt
    ```
    *(Instalará `requests`, `colorama`, y `rich`)*

## Uso

Ejecuta el script desde tu terminal (con el entorno virtual activado):

```bash
python header_checker.py <URL_COMPLETA> [OPCIONES]