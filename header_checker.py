#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Web Security Header Checker v2.0

Herramienta mejorada para analizar cabeceras de seguridad HTTP.
Incluye análisis de valores más profundos, niveles de severidad,
nuevas cabeceras, salida enriquecida con 'rich', opción JSON y modo verboso.
"""

import argparse
import sys
import json
import requests
import warnings
from urllib.parse import urlparse

# --- Dependencias Externas ---
try:
    from rich.console import Console
    from rich.table import Table
    from rich.markdown import Markdown
    # colorama ya no es estrictamente necesaria si usamos rich, pero la dejamos
    # por si rich falla o para posibles usos futuros.
    import colorama
    colorama.init(autoreset=True)
    RICH_AVAILABLE = True
except ImportError:
    # Fallback si rich no está instalado
    RICH_AVAILABLE = False
    # Mock Console and Table for basic printing
    class MockConsole:
        def print(self, *args, **kwargs):
            # Ignorar estilos si rich no está
            new_args = []
            for arg in args:
                if isinstance(arg, (Table, Markdown)):
                     # Imprimir una representación simple de la tabla/markdown
                     new_args.append(str(arg))
                else:
                     new_args.append(arg)
            print(*new_args)

    class MockTable:
        def __init__(self, title="", show_header=True, header_style="bold magenta", **kwargs):
            self.title = title
            self.columns = []
            self.rows = []
            self._show_header = show_header
            print(f"\n--- {title} ---") # Imprimir título simple

        def add_column(self, header, **kwargs):
            self.columns.append(header)

        def add_row(self, *items):
            if len(items) != len(self.columns):
                 raise ValueError("Número de items no coincide con el número de columnas")
            self.rows.append(items)

        def __str__(self):
             # Representación simple en texto plano
             header_str = "\t".join(self.columns) if self._show_header else ""
             rows_str = "\n".join(["\t".join(map(str, row)) for row in self.rows])
             output = ""
             if header_str:
                 output += header_str + "\n" + "-" * (len(header_str.expandtabs())) + "\n"
             output += rows_str
             return output

    Console = MockConsole
    Table = MockTable
    Markdown = lambda text: text # Simplemente devuelve el texto para Markdown
    print("ADVERTENCIA: La librería 'rich' no está instalada. La salida será básica.")
    print("Instálala con: pip install rich colorama")
    print("-" * 30)


# --- Constantes ---
SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"
SEVERITY_INFO = "INFO"
SEVERITY_GOOD = "GOOD"

# Mapeo de severidad a colores de rich (si está disponible)
SEVERITY_STYLES = {
    SEVERITY_CRITICAL: "bold red",
    SEVERITY_HIGH: "red",
    SEVERITY_MEDIUM: "yellow",
    SEVERITY_LOW: "cyan",
    SEVERITY_INFO: "blue",
    SEVERITY_GOOD: "green",
} if RICH_AVAILABLE else {}

DEFAULT_USER_AGENT = 'WebSecurityHeaderChecker/2.0'
REQUEST_TIMEOUT = 15 # Aumentamos un poco el timeout por defecto

# Definición de cabeceras a verificar
# Incluye nombre (minúsculas), severidad si ausente, y URL de documentación
HEADERS_TO_CHECK = {
    "strict-transport-security": {
        "severity_absent": SEVERITY_HIGH, # Alto si el sitio es HTTPS
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"
    },
    "content-security-policy": {
        "severity_absent": SEVERITY_MEDIUM,
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy"
    },
    "x-frame-options": {
        "severity_absent": SEVERITY_MEDIUM,
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"
    },
    "x-content-type-options": {
        "severity_absent": SEVERITY_MEDIUM,
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"
    },
    "referrer-policy": {
        "severity_absent": SEVERITY_LOW, # No siempre es estrictamente necesario definirla
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"
    },
    "permissions-policy": {
        "severity_absent": SEVERITY_LOW, # Menos crítico si no se usan features sensibles
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"
    },
    # Nuevas Cabeceras
     "clear-site-data": {
        "severity_absent": SEVERITY_INFO, # Útil en casos específicos (logout, etc.)
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Clear-Site-Data"
    },
    "cross-origin-embedder-policy": { # COEP
        "severity_absent": SEVERITY_MEDIUM, # Importante para aislamiento cross-origin
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy"
    },
    "cross-origin-opener-policy": { # COOP
        "severity_absent": SEVERITY_MEDIUM, # Importante para aislamiento cross-origin
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy"
    },
     "cross-origin-resource-policy": { # CORP
        "severity_absent": SEVERITY_MEDIUM, # Importante para controlar incrustación de recursos
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy"
    },
    # Obsoleta pero aún relevante para comprobación
    "x-xss-protection": {
        "severity_absent": SEVERITY_INFO, # Obsoleta, CSP es preferible
        "doc_url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-XSS-Protection"
    },
}

# --- Funciones de Análisis de Valores ---
# Devuelven una lista de tuplas: [(SEVERITY, "Mensaje"), ...]

def analyze_hsts_value(value: str) -> list:
    findings = []
    directives = {d.split('=')[0].strip().lower(): d.split('=')[1].strip() if '=' in d else True
                  for d in value.split(';') if d.strip()}
    min_max_age = 31536000 # 1 año

    if 'max-age' not in directives:
        findings.append((SEVERITY_CRITICAL, "Falta la directiva 'max-age'. HSTS inefectivo."))
    else:
        try:
            age = int(directives['max-age'])
            if age == 0:
                 findings.append((SEVERITY_HIGH, "'max-age' es 0. HSTS está desactivado."))
            elif age < min_max_age:
                 findings.append((SEVERITY_MEDIUM, f"'max-age' ({age}s) es menor al recomendado ({min_max_age}s - 1 año)."))
            else:
                 findings.append((SEVERITY_GOOD, f"'max-age' presente y suficientemente largo ({age}s)."))
        except ValueError:
            findings.append((SEVERITY_CRITICAL, "Valor de 'max-age' no es un número entero válido."))

    if 'includesubdomains' not in directives:
        findings.append((SEVERITY_MEDIUM, "Falta 'includeSubDomains'. No protege subdominios."))
    else:
         findings.append((SEVERITY_GOOD, "'includeSubDomains' presente (recomendado)."))

    if 'preload' in directives:
        findings.append((SEVERITY_INFO, "'preload' presente (permite inclusión en listas de precarga HSTS)."))

    # Si no hay hallazgos críticos o altos, y max-age > 0, consideramos la configuración básica como buena.
    if not any(f[0] in [SEVERITY_CRITICAL, SEVERITY_HIGH] for f in findings) and \
       directives.get('max-age', '0') != '0':
         if not findings: # Si todo estaba perfecto
              findings.append((SEVERITY_GOOD, "Configuración HSTS robusta detectada."))
    elif not findings: # Si hubo un error antes pero no se detectó (ej. max-age inválido sin entrar al try)
         findings.append((SEVERITY_MEDIUM, "Configuración HSTS parece tener problemas o estar incompleta."))


    return findings


def analyze_csp_value(value: str) -> list:
    findings = []
    policy = value.lower() # Análisis simple basado en strings

    # Directivas peligrosas
    unsafe_inline = "'unsafe-inline'"
    unsafe_eval = "'unsafe-eval'"
    if unsafe_inline in policy:
        # Es común en style-src, menos grave que en script-src
        if f"script-src" in policy and unsafe_inline in policy.split('script-src')[1].split(';')[0]:
             findings.append((SEVERITY_HIGH, "'unsafe-inline' encontrado en 'script-src'. Riesgo alto de XSS."))
        else:
             findings.append((SEVERITY_MEDIUM, "'unsafe-inline' encontrado. Debilita la protección contra XSS (especialmente en script-src)."))

    if unsafe_eval in policy:
        if f"script-src" in policy and unsafe_eval in policy.split('script-src')[1].split(';')[0]:
             findings.append((SEVERITY_HIGH, "'unsafe-eval' encontrado en 'script-src'. Permite ejecución de strings como código."))
        else:
             findings.append((SEVERITY_MEDIUM, "'unsafe-eval' encontrado. Puede ser necesario pero aumenta la superficie de ataque."))

    # Ausencia de directivas clave (simplificado)
    if 'default-src' not in policy:
         findings.append((SEVERITY_MEDIUM, "Falta 'default-src'. Considera añadirla como fallback."))
    if 'script-src' not in policy and 'default-src' not in policy:
         findings.append((SEVERITY_HIGH, "Falta 'script-src' y 'default-src'. No hay control sobre la ejecución de scripts."))
    if 'object-src' not in policy and 'default-src' not in policy:
         findings.append((SEVERITY_MEDIUM, "Falta 'object-src' (o 'default-src'). Considera establecerla a 'none' si no usas plugins."))
    elif "object-src 'none'" not in policy.replace("object-src", "object-src ") and \
         (policy.find("object-src") > policy.find("default-src") if "default-src" in policy else True):
         # Verifica si object-src no está explícitamente como 'none' y no hereda de default-src 'none' (simplificado)
         findings.append((SEVERITY_INFO, "Considera establecer 'object-src' a 'none' si no usas plugins (Flash, etc.)."))


    # frame-ancestors para clickjacking
    if 'frame-ancestors' not in policy:
         findings.append((SEVERITY_MEDIUM, "Falta 'frame-ancestors'. Usa X-Frame-Options o esta directiva para prevenir clickjacking."))
    elif "'none'" in policy.split('frame-ancestors')[1].split(';')[0] or \
         "'self'" in policy.split('frame-ancestors')[1].split(';')[0]:
         findings.append((SEVERITY_GOOD, "'frame-ancestors' presente con valor restrictivo ('none' o 'self')."))
    else:
         findings.append((SEVERITY_INFO, "'frame-ancestors' presente, verifica que los orígenes permitidos sean correctos."))


    if not value.strip():
         findings = [(SEVERITY_HIGH, "La cabecera CSP está presente pero vacía.")]
    elif not findings:
         findings.append((SEVERITY_GOOD, "CSP presente. Revisa manualmente su efectividad."))

    return findings

def analyze_xfo_value(value: str) -> list:
    val_lower = value.strip().lower()
    if val_lower == "deny":
        return [(SEVERITY_GOOD, "Valor 'DENY' bloquea completamente el framing (recomendado).")]
    elif val_lower == "sameorigin":
        return [(SEVERITY_GOOD, "Valor 'SAMEORIGIN' permite el framing solo desde el mismo origen.")]
    elif val_lower.startswith("allow-from"):
        return [(SEVERITY_LOW, f"Valor 'ALLOW-FROM' está obsoleto y no es soportado universalmente.")]
    else:
        return [(SEVERITY_HIGH, f"Valor '{value}' no es válido para X-Frame-Options.")]

def analyze_xcto_value(value: str) -> list:
    if value.strip().lower() == "nosniff":
        return [(SEVERITY_GOOD, "Valor 'nosniff' es correcto y previene MIME sniffing.")]
    else:
        return [(SEVERITY_HIGH, f"Valor '{value}' es inválido. Debería ser 'nosniff'.")]

def analyze_referrer_policy_value(value: str) -> list:
    secure_policies = [
        "no-referrer", "no-referrer-when-downgrade", "same-origin",
        "strict-origin", "strict-origin-when-cross-origin"
    ]
    less_secure = ["origin", "origin-when-cross-origin", "unsafe-url"]
    val_lower = value.strip().lower()

    if val_lower in secure_policies:
        return [(SEVERITY_GOOD, f"Política '{value}' es considerada segura.")]
    elif val_lower in less_secure:
        severity = SEVERITY_MEDIUM if val_lower != "unsafe-url" else SEVERITY_HIGH
        return [(severity, f"Política '{value}' podría filtrar más información de la deseada.")]
    else:
        return [(SEVERITY_LOW, f"Política '{value}' no reconocida o potencialmente inválida.")]

def analyze_permissions_policy_value(value: str) -> list:
    if not value.strip():
         return [(SEVERITY_MEDIUM, "Cabecera presente pero vacía.")]
    # Un análisis profundo requeriría parsear la sintaxis compleja.
    # Por ahora, solo confirmamos que no esté vacía.
    return [(SEVERITY_GOOD, "Política presente. Revisa manualmente su configuración.")]

# Nuevas funciones de análisis (básicas por ahora)
def analyze_coep_value(value: str) -> list:
     val_lower = value.strip().lower()
     if val_lower == "require-corp":
          return [(SEVERITY_GOOD, "Valor 'require-corp' habilita el aislamiento (recomendado).")]
     elif val_lower == "credentialless":
          return [(SEVERITY_INFO, "Valor 'credentialless' ofrece un aislamiento parcial.")]
     else:
         return [(SEVERITY_MEDIUM, f"Valor '{value}' no reconocido o inseguro.")]

def analyze_coop_value(value: str) -> list:
     val_lower = value.strip().lower()
     secure = ["same-origin", "same-origin-allow-popups"]
     unsafe = ["unsafe-none"]
     if val_lower in secure:
          return [(SEVERITY_GOOD, f"Valor '{value}' habilita aislamiento (recomendado).")]
     elif val_lower in unsafe:
         return [(SEVERITY_HIGH, f"Valor '{value}' deshabilita protección contra ataques cross-window.")]
     else:
          return [(SEVERITY_MEDIUM, f"Valor '{value}' no reconocido.")]

def analyze_corp_value(value: str) -> list:
     val_lower = value.strip().lower()
     valid = ["same-origin", "same-site", "cross-origin"]
     if val_lower in valid:
          return [(SEVERITY_GOOD, f"Valor '{value}' es válido.")]
     else:
          return [(SEVERITY_MEDIUM, f"Valor '{value}' no reconocido.")]

def analyze_clear_site_data_value(value: str) -> list:
     directives = [d.strip().lower() for d in value.split(',')]
     valid_directives = ["cache", "cookies", "storage", "executioncontexts", "*"]
     has_valid = any(d in valid_directives for d in directives)
     if not value.strip():
         return [(SEVERITY_MEDIUM, "Cabecera presente pero vacía.")]
     elif has_valid:
          return [(SEVERITY_INFO, f"Directivas presentes: {', '.join(directives)}.")]
     else:
          return [(SEVERITY_LOW, "Valor no contiene directivas válidas conocidas.")]


def analyze_xss_protection_value(value: str) -> list:
    val_lower = value.strip().lower()
    findings = [(SEVERITY_LOW, "Cabecera obsoleta (ignorado por navegadores modernos si hay CSP).")]
    if val_lower == "0":
        findings.append((SEVERITY_INFO, "Protección desactivada ('0'). Aceptable con CSP fuerte."))
    elif val_lower == "1":
        findings.append((SEVERITY_LOW, "'1' (modo filtro) es inseguro y puede ser evadido."))
    elif val_lower == "1; mode=block":
        findings.append((SEVERITY_INFO, "'1; mode=block' es la opción menos mala si se usa."))
    else:
         findings.append((SEVERITY_LOW, f"Valor '{value}' no estándar."))
    return findings

# Mapeo de nombres de cabecera a funciones de análisis
ANALYSIS_FUNCTIONS = {
    "strict-transport-security": analyze_hsts_value,
    "content-security-policy": analyze_csp_value,
    "x-frame-options": analyze_xfo_value,
    "x-content-type-options": analyze_xcto_value,
    "referrer-policy": analyze_referrer_policy_value,
    "permissions-policy": analyze_permissions_policy_value,
    "cross-origin-embedder-policy": analyze_coep_value,
    "cross-origin-opener-policy": analyze_coop_value,
    "cross-origin-resource-policy": analyze_corp_value,
     "clear-site-data": analyze_clear_site_data_value,
    "x-xss-protection": analyze_xss_protection_value,
}

# --- Función Principal ---

def check_security_headers(url: str, timeout: int, user_agent: str, output_json: bool, verbose: bool):
    """
    Realiza la petición, analiza las cabeceras y muestra el informe.
    """
    console = Console(stderr=True) # Usar stderr para mensajes de estado/errores

    console.print(f"[bold blue][*] Analizando cabeceras de seguridad para:[/bold blue] {url}")

    # Validación de URL
    parsed_url = urlparse(url)
    if not parsed_url.scheme or not parsed_url.netloc:
        console.print(f"[bold red][!] Error: URL inválida. Incluye http:// o https://.[/bold red]")
        sys.exit(1)
    if parsed_url.scheme not in ['http', 'https']:
         console.print(f"[bold red][!] Error: Esquema no soportado: '{parsed_url.scheme}'. Usa http o https.[/bold red]")
         sys.exit(1)

    is_https = parsed_url.scheme == 'https'

    try:
        console.print(f"[blue][*] Realizando petición GET (Timeout: {timeout}s)...[/blue]")
        req_headers = {'User-Agent': user_agent}
        response = requests.get(
            url,
            headers=req_headers,
            timeout=timeout,
            allow_redirects=True,
            verify=True # ¡Importante! No desactivar en producción.
        )
        response.raise_for_status()

    except requests.exceptions.Timeout:
        console.print(f"[bold red][!] Error: Timeout ({timeout}s) excedido para {url}[/bold red]")
        sys.exit(1)
    except requests.exceptions.SSLError as e:
         console.print(f"[bold red][!] Error SSL:[/bold red] {e}")
         console.print("[yellow]    Asegúrate de que el certificado del servidor sea válido y confiable.[/yellow]")
         sys.exit(1)
    except requests.exceptions.ConnectionError as e:
         console.print(f"[bold red][!] Error de Conexión:[/bold red] {e}")
         sys.exit(1)
    except requests.exceptions.RequestException as e:
        console.print(f"[bold red][!] Error de Petición:[/bold red] {e}")
        sys.exit(1)
    except Exception as e:
         console.print(f"[bold red][!] Error Inesperado:[/bold red] {e}")
         sys.exit(1)

    # --- Procesamiento de Respuesta ---
    final_url = response.url
    status_code = response.status_code
    response_headers = response.headers # Mantiene mayúsculas/minúsculas originales para mostrar
    response_headers_lower = {k.lower(): v for k, v in response_headers.items()}

    console.print(f"[green][*] Petición exitosa (Código: {status_code})[/green]")
    if final_url != url:
        console.print(f"[blue][*] Redireccionado a:[/blue] {final_url}")
        # Actualizar si la redirección cambió de HTTP a HTTPS o viceversa
        is_https = urlparse(final_url).scheme == 'https'


    if verbose:
         console.print("\n[bold magenta]--- Todas las Cabeceras de Respuesta ---[/bold magenta]")
         v_table = Table(title="Cabeceras Recibidas", show_header=True, header_style="bold cyan")
         v_table.add_column("Cabecera", style="dim")
         v_table.add_column("Valor")
         for name, value in response_headers.items():
              v_table.add_row(name, value)
         console.print(v_table)


    # --- Análisis de Cabeceras ---
    results = {}
    console.print("[blue][*] Analizando cabeceras de seguridad...[/blue]")

    # Añadir Feature-Policy como caso especial si Permissions-Policy falta
    headers_to_evaluate = list(HEADERS_TO_CHECK.keys())
    if "permissions-policy" not in response_headers_lower and "feature-policy" in response_headers_lower:
         # Añadir temporalmente para análisis, pero marcar como obsoleto
         headers_to_evaluate.append("feature-policy")


    for header_lower in headers_to_evaluate:
        present = header_lower in response_headers_lower
        header_config = HEADERS_TO_CHECK.get(header_lower, {}) # Config base
        findings = [] # Lista de (SEVERITY, message)
        value = response_headers_lower.get(header_lower)
        overall_severity = SEVERITY_INFO # Default
        status = "Presente" if present else "Ausente"
        doc_url = header_config.get("doc_url", "")

        if header_lower == "feature-policy": # Caso especial
             doc_url = HEADERS_TO_CHECK.get("permissions-policy", {}).get("doc_url", "") # Usar doc de Permissions-Policy
             findings.append((SEVERITY_LOW, "Cabecera 'Feature-Policy' es obsoleta. Usar 'Permissions-Policy'."))
             if not value.strip():
                 findings.append((SEVERITY_MEDIUM, "Cabecera (obsoleta) presente pero vacía."))
             else:
                  findings.append((SEVERITY_GOOD, "Política (obsoleta) presente. Revisar manualmente."))
             overall_severity = SEVERITY_LOW # Marcar como baja severidad por obsoleta

        elif present:
            # Llamar a la función de análisis si existe
            if header_lower in ANALYSIS_FUNCTIONS:
                analysis_findings = ANALYSIS_FUNCTIONS[header_lower](value)
                findings.extend(analysis_findings)
            elif not value.strip(): # Cabecera presente pero vacía sin análisis específico
                 findings.append((SEVERITY_MEDIUM, "Cabecera presente pero vacía."))
            else: # Presente, con valor, sin análisis específico
                 findings.append((SEVERITY_GOOD, "Cabecera presente."))

            # Determinar severidad general basada en los hallazgos del análisis
            severities_found = [f[0] for f in findings]
            if SEVERITY_CRITICAL in severities_found: overall_severity = SEVERITY_CRITICAL
            elif SEVERITY_HIGH in severities_found: overall_severity = SEVERITY_HIGH
            elif SEVERITY_MEDIUM in severities_found: overall_severity = SEVERITY_MEDIUM
            elif SEVERITY_LOW in severities_found: overall_severity = SEVERITY_LOW
            elif SEVERITY_GOOD in severities_found: overall_severity = SEVERITY_GOOD
            else: overall_severity = SEVERITY_INFO # Si solo hay INFO o nada

        else: # Cabecera Ausente
            status = "Ausente"
            overall_severity = header_config.get("severity_absent", SEVERITY_INFO)
            # Ajustar severidad de HSTS si es HTTP
            if header_lower == "strict-transport-security" and not is_https:
                 overall_severity = SEVERITY_INFO
                 findings.append((SEVERITY_INFO, "HSTS no aplica a conexiones HTTP."))
            else:
                 findings.append((overall_severity, "Cabecera de seguridad recomendada ausente."))

        # Guardar resultado (usar nombre original para mostrar si existe)
        header_original_case = header_lower
        for h_orig in response_headers.keys():
             if h_orig.lower() == header_lower:
                  header_original_case = h_orig
                  break

        # Si se encontró Feature-Policy, no añadir resultado ausente para Permissions-Policy
        if header_lower == "permissions-policy" and "feature-policy" in results:
             continue


        results[header_original_case] = {
            "status": status,
            "value": value if present else None,
            "severity": overall_severity,
            "findings": [{"severity": s, "message": m} for s, m in findings],
            "doc_url": doc_url
        }

    # --- Salida ---
    if output_json:
        # Usar stdout para JSON
        print(json.dumps(results, indent=2))
    else:
        # Usar rich para tabla bonita (stdout)
        report_console = Console() # Usar stdout para el informe
        report_console.print(f"\n[bold magenta]--- Informe de Cabeceras de Seguridad ({final_url}) ---[/bold magenta]")

        table = Table(title="Resultados del Análisis", show_header=True, header_style="bold blue")
        table.add_column("Cabecera", style="dim", width=30)
        table.add_column("Estado", width=10)
        table.add_column("Severidad", width=10)
        table.add_column("Valor / Hallazgos")
        table.add_column("Docs", width=5)

        severity_counts = {s: 0 for s in SEVERITY_STYLES.keys()}

        # Ordenar por severidad (más crítico primero) y luego alfabéticamente
        severity_order = {SEVERITY_CRITICAL: 0, SEVERITY_HIGH: 1, SEVERITY_MEDIUM: 2, SEVERITY_LOW: 3, SEVERITY_INFO: 4, SEVERITY_GOOD: 5}
        sorted_headers = sorted(results.keys(), key=lambda h: (severity_order.get(results[h]['severity'], 99), h.lower()))


        for header in sorted_headers:
            result = results[header]
            severity = result['severity']
            status = result['status']
            style = SEVERITY_STYLES.get(severity, "")

            # Formatear hallazgos para la tabla
            details_str = ""
            if result['status'] == "Presente":
                 details_str += f"[bold]Valor:[/bold] {result['value']}\n" if result['value'] else "[italic]Valor Vacío[/italic]\n"
            if result['findings']:
                 details_str += "[bold]Hallazgos:[/bold]\n"
                 for find in result['findings']:
                      find_style = SEVERITY_STYLES.get(find['severity'], "")
                      details_str += f"- [[{find_style}]{find['severity']}[]] {find['message']}\n"

            doc_link = f"[link={result['doc_url']}]Link[/link]" if result['doc_url'] else ""

            table.add_row(
                header,
                f"[{style}]{status}[]",
                f"[{style}]{severity}[]",
                details_str.strip(),
                doc_link
            )

            if severity in severity_counts:
                 severity_counts[severity] += 1

        report_console.print(table)

        # Imprimir Resumen de Severidad
        report_console.print("\n[bold magenta]--- Resumen de Severidad ---[/bold magenta]")
        summary_table = Table(show_header=False, box=None, padding=(0, 1))
        summary_table.add_column()
        summary_table.add_column()
        for sev, count in severity_counts.items():
             if count > 0:
                  summary_table.add_row(f"[[{SEVERITY_STYLES.get(sev, '')}]{sev}[]]:", str(count))
        report_console.print(summary_table)
        report_console.print("-" * 40)


def main():
    """
    Punto de entrada y manejo de argumentos.
    """
    parser = argparse.ArgumentParser(
        description="Web Security Header Checker v2.0 - Analiza cabeceras de seguridad HTTP.",
        epilog="Ejemplo: python header_checker.py https://www.github.com",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "url",
        help="La URL completa (http:// o https://) a verificar."
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=REQUEST_TIMEOUT,
        help=f"Timeout para la petición HTTP en segundos (default: {REQUEST_TIMEOUT})."
    )
    parser.add_argument(
        "-ua", "--user-agent",
        type=str,
        default=DEFAULT_USER_AGENT,
        help=f"User-Agent a enviar.\nDefault: {DEFAULT_USER_AGENT}"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Mostrar la salida en formato JSON."
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Mostrar todas las cabeceras de respuesta recibidas (además del análisis)."
    )
    # Podríamos añadir --insecure/-k, pero es mejor evitarlo por defecto.

    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    args = parser.parse_args()

    # Verificar si rich está disponible si no se pide JSON
    if not args.json and not RICH_AVAILABLE:
         print("\nADVERTENCIA: 'rich' no está instalado. El formato de tabla será básico.")
         print("Se recomienda instalarlo: pip install rich colorama\n")


    check_security_headers(
        url=args.url,
        timeout=args.timeout,
        user_agent=args.user_agent,
        output_json=args.json,
        verbose=args.verbose
    )

if __name__ == "__main__":
    main()