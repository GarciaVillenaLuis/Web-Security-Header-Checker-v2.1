# Web Security Header Checker v1.1

Una herramienta de línea de comandos en Python mejorada para verificar la presencia y analizar los valores de cabeceras de seguridad HTTP clave en una URL dada, con salida coloreada para mayor claridad.

## Descripción

Esta herramienta realiza una petición HTTP GET a la URL especificada y analiza las cabeceras de respuesta. Comprueba si se han implementado cabeceras de seguridad importantes (Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, etc.) y, para algunas de ellas, verifica si sus valores siguen las buenas prácticas recomendadas.

El informe en la consola utiliza colores para distinguir fácilmente:
*   Verde (`[+]`): Cabecera presente y/o valor recomendado.
*   Rojo (`[-]`): Cabecera ausente o valor crítico/erróneo.
*   Amarillo (`[!]`): Advertencia sobre valor no ideal, obsoleto o potencialmente inseguro.
*   Azul (`[*]`): Información general y pasos del proceso.

## Instalación

Se recomienda encarecidamente utilizar un entorno virtual.

1.  **Clona el repositorio (o descarga los archivos):**
    ```bash
    git clone <URL_DEL_REPOSITORIO_GITHUB>
    cd nombre-del-directorio-del-proyecto
    ```

2.  **Crea un entorno virtual:**
    ```bash
    python -m venv venv
    ```

3.  **Activa el entorno virtual:**
    *   Windows: `.\venv\Scripts\activate`
    *   macOS/Linux: `source venv/bin/activate`
    *   *Verás `(venv)` al inicio del prompt.*

4.  **Instala las dependencias:**
    ```bash
    pip install -r requirements.txt
    ```
    *(Esto instalará `requests` y `colorama`)*

## Uso

Ejecuta el script desde tu terminal (con el entorno virtual activado):

```bash
python header_checker.py <URL_COMPLETA> [OPCIONES]