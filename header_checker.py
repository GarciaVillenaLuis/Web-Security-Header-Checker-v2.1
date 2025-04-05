#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Web Security Header Checker v1.1

Este script toma una URL como entrada, verifica la presencia de cabeceras
de seguridad HTTP clave en la respuesta del servidor y analiza
algunos de sus valores según las buenas prácticas.
Utiliza colores para una mejor legibilidad del informe.
"""

import argparse
import sys
import requests
import warnings
from urllib.parse import urlparse

# Ignorar advertencias de certificados SSL autofirmados o inválidos si se usa verify=False (no recomendado en producción)
# from requests.packages.urllib3.exceptions import InsecureRequestWarning
# warnings.simplefilter('ignore', InsecureRequestWarning)

try:
    import colorama
    colorama.init(autoreset=True) # Inicializa colorama para que funcione en Windows y resetea colores automáticamente
    COLOR_GREEN = colorama.Fore.GREEN
    COLOR_RED = colorama.Fore.RED
    COLOR_YELLOW = colorama.Fore.YELLOW
    COLOR_BLUE = colorama.Fore.BLUE
    COLOR_RESET = colorama.Style.RESET_ALL
except ImportError:
    print("Advertencia: La librería 'colorama' no está instalada. La salida no tendrá colores.")
    print("Instálala con: pip install colorama")
    # Define colores vacíos si colorama no está disponible
    COLOR_GREEN = COLOR_RED = COLOR_YELLOW = COLOR_BLUE = COLOR_RESET = ""


# Cabeceras de seguridad a verificar (en minúsculas) y sus descripciones.
# Añadimos X-XSS-Protection.
SECURITY_HEADERS = {
    "strict-transport-security": "Fuerza el uso de HTTPS, protegiendo contra ataques de downgrade.",
    "content-security-policy": "Ayuda a prevenir ataques XSS controlando qué recursos puede cargar el navegador.",
    "x-frame-options": "Protege contra clickjacking impidiendo que la página se cargue en iframes/frames.",
    "x-content-type-options": "Previene ataques de 'MIME sniffing' forzando al navegador a usar el Content-Type declarado.",
    "referrer-policy": "Controla cuánta información de referencia (referrer) se incluye con las solicitudes.",
    "permissions-policy": "Controla qué características y APIs del navegador pueden ser usadas (reemplaza a Feature-Policy).",
    "x-xss-protection": "Filtro legacy para XSS (Obsoleto en navegadores modernos si se usa CSP, pero puede ofrecer cierta protección en navegadores antiguos)."
}

# --- Funciones de Análisis de Valores ---

def check_hsts_value(value: str):
    """Analiza el valor de Strict-Transport-Security."""
    recommendations = []
    directives = [d.strip() for d in value.split(';')]
    max_age_found = False
    includesubdomains_found = False
    preload_found = False
    min_max_age = 31536000 # 1 año en segundos

    for directive in directives:
        if directive.lower().startswith("max-age="):
            max_age_found = True
            try:
                age = int(directive.split('=')[1])
                if age < min_max_age:
                    recommendations.append(f"{COLOR_YELLOW}Advertencia: 'max-age' ({age}s) es menor al recomendado ({min_max_age}s - 1 año).{COLOR_RESET}")
                else:
                     recommendations.append(f"{COLOR_GREEN}Info: 'max-age' encontrado y es suficientemente largo ({age}s).{COLOR_RESET}")
            except (ValueError, IndexError):
                recommendations.append(f"{COLOR_YELLOW}Advertencia: 'max-age' tiene un valor inválido.{COLOR_RESET}")
        elif directive.lower() == "includesubdomains":
            includesubdomains_found = True
            recommendations.append(f"{COLOR_GREEN}Info: 'includeSubDomains' presente (recomendado).{COLOR_RESET}")
        elif directive.lower() == "preload":
             preload_found = True
             recommendations.append(f"{COLOR_BLUE}Info: 'preload' presente (permite inclusión en listas de precarga HSTS).{COLOR_RESET}")


    if not max_age_found:
        recommendations.append(f"{COLOR_RED}Crítico: Falta la directiva 'max-age'. HSTS no será efectivo.{COLOR_RESET}")
    if not includesubdomains_found:
        recommendations.append(f"{COLOR_YELLOW}Advertencia: Falta 'includeSubDomains'. La protección no se extenderá a subdominios.{COLOR_RESET}")

    return recommendations

def check_xfo_value(value: str):
    """Analiza el valor de X-Frame-Options."""
    val_lower = value.strip().lower()
    if val_lower in ["deny", "sameorigin"]:
        return [f"{COLOR_GREEN}Info: Valor '{value}' es seguro ({'Bloquea' if val_lower == 'deny' else 'Permite mismo origen'}).{COLOR_RESET}"]
    elif val_lower.startswith("allow-from"):
         return [f"{COLOR_YELLOW}Advertencia: 'ALLOW-FROM' está obsoleto y puede no ser soportado por todos los navegadores.{COLOR_RESET}"]
    else:
        return [f"{COLOR_RED}Error: Valor '{value}' no es válido para X-Frame-Options.{COLOR_RESET}"]

def check_xcto_value(value: str):
    """Analiza el valor de X-Content-Type-Options."""
    if value.strip().lower() == "nosniff":
        return [f"{COLOR_GREEN}Info: Valor 'nosniff' es correcto.{COLOR_RESET}"]
    else:
        return [f"{COLOR_RED}Error: Valor '{value}' es inválido. Debería ser 'nosniff'.{COLOR_RESET}"]

def check_referrer_policy_value(value: str):
    """Analiza el valor de Referrer-Policy."""
    # Políticas consideradas generalmente seguras
    secure_policies = [
        "no-referrer",
        "no-referrer-when-downgrade", # Default moderno
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin" # Buena combinación seguridad/utilidad
    ]
    # Políticas con posibles fugas de información
    less_secure_policies = [
        "origin",
        "origin-when-cross-origin",
        "unsafe-url" # La menos segura
    ]
    val_lower = value.strip().lower()
    if val_lower in secure_policies:
        return [f"{COLOR_GREEN}Info: Política '{value}' es considerada segura.{COLOR_RESET}"]
    elif val_lower in less_secure_policies:
         return [f"{COLOR_YELLOW}Advertencia: Política '{value}' podría filtrar más información de la deseada ('unsafe-url' es la menos segura).{COLOR_RESET}"]
    else:
        return [f"{COLOR_YELLOW}Advertencia: Política '{value}' no reconocida o potencialmente inválida.{COLOR_RESET}"]

def check_xss_protection_value(value: str):
    """Analiza el valor de X-XSS-Protection."""
    val_lower = value.strip().lower()
    if val_lower == "0":
        return [f"{COLOR_YELLOW}Info: Protección XSS desactivada ('0'). Esto es aceptable si se tiene una CSP fuerte.{COLOR_RESET}"]
    elif val_lower == "1":
        return [f"{COLOR_YELLOW}Advertencia: '1' (activado, modo filtro) es menos seguro que '1; mode=block'.{COLOR_RESET}"]
    elif val_lower == "1; mode=block":
        return [f"{COLOR_GREEN}Info: '1; mode=block' presente (mejor opción si no se desactiva).{COLOR_RESET} {COLOR_YELLOW}(Nota: Obsoleta){COLOR_RESET}"]
    else:
         return [f"{COLOR_YELLOW}Advertencia: Valor '{value}' no estándar.{COLOR_RESET} {COLOR_YELLOW}(Nota: Obsoleta){COLOR_RESET}"]


# --- Función Principal de Verificación ---

def check_security_headers(url: str, timeout: int = 10, user_agent: str = 'WebSecurityHeaderChecker/1.1'):
    """
    Realiza una petición GET a la URL, analiza las cabeceras de seguridad
    y sus valores, imprimiendo un informe coloreado.
    """
    print(f"\n{COLOR_BLUE}[*] Analizando cabeceras de seguridad para: {url}{COLOR_RESET}")

    # Validación básica de formato de URL antes de la petición
    parsed_url = urlparse(url)
    if not parsed_url.scheme or not parsed_url.netloc:
        print(f"{COLOR_RED}[!] Error: URL inválida. Asegúrate de incluir el esquema (http:// o https://).{COLOR_RESET}")
        sys.exit(1)
    if parsed_url.scheme not in ['http', 'https']:
         print(f"{COLOR_RED}[!] Error: Esquema de URL no soportado: '{parsed_url.scheme}'. Usa http o https.{COLOR_RESET}")
         sys.exit(1)

    try:
        print(f"{COLOR_BLUE}[*] Realizando petición GET...{COLOR_RESET}")
        headers = {'User-Agent': user_agent}
        response = requests.get(
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=True,
            verify=True # Habilitar verificación SSL (importante!)
            # Si necesitas ignorar errores SSL (NO RECOMENDADO): verify=False
        )
        response.raise_for_status() # Lanza excepción para 4xx/5xx

    except requests.exceptions.Timeout:
        print(f"{COLOR_RED}[!] Error: La petición a {url} ha expirado (timeout={timeout}s).{COLOR_RESET}")
        sys.exit(1)
    except requests.exceptions.SSLError as e:
         print(f"{COLOR_RED}[!] Error de SSL al conectar con {url}: {e}{COLOR_RESET}")
         print(f"{COLOR_YELLOW}    Esto puede deberse a un certificado inválido, expirado o autofirmado.{COLOR_RESET}")
         print(f"{COLOR_YELLOW}    Si confías en el sitio, podrías reintentar con una opción para ignorar errores SSL (no implementado por seguridad).{COLOR_RESET}")
         sys.exit(1)
    except requests.exceptions.ConnectionError as e:
         print(f"{COLOR_RED}[!] Error de conexión con {url}. ¿Está el dominio correcto y accesible?{COLOR_RESET}")
         print(f"    Detalles: {e}")
         sys.exit(1)
    except requests.exceptions.RequestException as e:
        print(f"{COLOR_RED}[!] Error durante la petición a {url}: {e}{COLOR_RESET}")
        sys.exit(1)
    except Exception as e:
         print(f"{COLOR_RED}[!] Ocurrió un error inesperado: {e}{COLOR_RESET}")
         sys.exit(1)

    response_headers_lower = {k.lower(): v for k, v in response.headers.items()}
    final_url = response.url
    status_code = response.status_code

    print(f"{COLOR_GREEN}[*] Petición exitosa (Código: {status_code}){COLOR_RESET}")
    if final_url != url:
        print(f"{COLOR_BLUE}[*] Nota: Hubo una redirección a: {final_url}{COLOR_RESET}")

    print(f"\n{COLOR_BLUE}--- Informe de Cabeceras de Seguridad ---{COLOR_RESET}")

    found_headers_count = 0
    analysis_results = {} # Guardar resultados para mostrarlos agrupados

    # Analizar cada cabecera
    for header_name, description in SECURITY_HEADERS.items():
        header_present = False
        value = None
        analysis = []

        if header_name in response_headers_lower:
            header_present = True
            found_headers_count += 1
            value = response_headers_lower[header_name]
            # Realizar análisis específico del valor si existe la función
            check_func_name = f"check_{header_name.replace('-', '_')}_value"
            if check_func_name in globals():
                 analysis = globals()[check_func_name](value)
            else:
                 # Análisis genérico para CSP y Permissions-Policy (solo mostrar si no está vacío)
                 if header_name in ["content-security-policy", "permissions-policy"] and value.strip():
                      analysis.append(f"{COLOR_GREEN}Info: La política está definida.{COLOR_RESET}")
                 elif header_name in ["content-security-policy", "permissions-policy"] and not value.strip():
                      analysis.append(f"{COLOR_YELLOW}Advertencia: La cabecera está presente pero vacía.{COLOR_RESET}")

        # Comprobación especial para Feature-Policy si Permissions-Policy no está
        elif header_name == "permissions-policy" and "feature-policy" in response_headers_lower:
            header_present = True
            header_name = "feature-policy" # Mostrar el nombre real encontrado
            found_headers_count += 1
            value = response_headers_lower[header_name]
            analysis.append(f"{COLOR_YELLOW}Advertencia: Se encontró 'Feature-Policy' (obsoleto), usar 'Permissions-Policy' en su lugar.{COLOR_RESET}")
            if value.strip():
                 analysis.append(f"{COLOR_GREEN}Info: La política (obsoleta) está definida.{COLOR_RESET}")
            else:
                 analysis.append(f"{COLOR_YELLOW}Advertencia: La cabecera (obsoleta) está presente pero vacía.{COLOR_RESET}")

        analysis_results[header_name] = {
            "present": header_present,
            "value": value,
            "description": SECURITY_HEADERS.get(header_name, "Cabecera (obsoleta) relacionada con la seguridad."), # Desc si es feature-policy
            "analysis": analysis
        }

    # Imprimir resultados
    print(f"\n{COLOR_GREEN}--- Cabeceras Presentes ---{COLOR_RESET}")
    present_found = False
    for header, result in analysis_results.items():
         if result["present"]:
            present_found = True
            print(f"{COLOR_GREEN}[+] {header.title()}{COLOR_RESET}")
            print(f"    Valor: {result['value']}")
            if result["analysis"]:
                for line in result["analysis"]:
                    print(f"    {line}")
            else:
                 print(f"    {COLOR_BLUE}Importancia: {result['description']}{COLOR_RESET}")
    if not present_found:
        print("    Ninguna de las cabeceras buscadas fue encontrada.")

    print(f"\n{COLOR_RED}--- Cabeceras Ausentes ---{COLOR_RESET}")
    absent_found = False
    for header, result in analysis_results.items():
         # Solo mostrar ausente si no es el caso especial de feature-policy encontrado en lugar de permissions-policy
         if not result["present"] and not (header == "permissions-policy" and analysis_results.get("feature-policy", {}).get("present")):
            absent_found = True
            print(f"{COLOR_RED}[-] {header.title()}{COLOR_RESET}")
            print(f"    Importancia: {result['description']}")
    if not absent_found:
         print("    ¡Todas las cabeceras buscadas estaban presentes (o su alternativa obsoleta)! ")


    print(f"\n{COLOR_BLUE}--- Resumen ---{COLOR_RESET}")
    total_headers = len(SECURITY_HEADERS)
    # Ajustar cuenta si se encontró feature-policy en lugar de permissions-policy
    effective_found = found_headers_count

    print(f"Se encontraron {effective_found} de {total_headers} cabeceras de seguridad clave analizadas.")
    missing_count = total_headers - effective_found
    if missing_count > 0:
        print(f"{COLOR_YELLOW}Faltan {missing_count} cabeceras importantes.{COLOR_RESET}")
    else:
         print(f"{COLOR_GREEN}¡Buen trabajo en la configuración de cabeceras!{COLOR_RESET}")
    print("--------------------------------------")


def main():
    """
    Punto de entrada principal y manejo de argumentos de línea de comandos.
    """
    parser = argparse.ArgumentParser(
        description="Web Security Header Checker v1.1 - Verifica cabeceras de seguridad HTTP y analiza sus valores.",
        epilog="Ejemplo: python header_checker.py https://www.github.com",
        formatter_class=argparse.RawTextHelpFormatter # Preserva saltos de línea en la ayuda
    )
    parser.add_argument(
        "url",
        help="La URL completa (incluyendo http:// o https://) a verificar."
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int,
        default=10,
        help="Timeout para la petición HTTP en segundos (default: 10)."
    )
    parser.add_argument(
        "-ua", "--user-agent",
        type=str,
        default='WebSecurityHeaderChecker/1.1',
        help="User-Agent a enviar en la petición.\nDefault: WebSecurityHeaderChecker/1.1"
    )
    # Podríamos añadir opción para ignorar SSL, pero es mejor no fomentarlo
    # parser.add_argument(
    #     "-k", "--insecure",
    #     action="store_true",
    #     help="Ignorar errores de verificación de certificado SSL (NO RECOMENDADO)."
    # )

    # Imprimir ayuda si no se proporcionan argumentos
    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)

    args = parser.parse_args()

    # La validación básica de URL ahora está dentro de check_security_headers
    check_security_headers(args.url, args.timeout, args.user_agent)


if __name__ == "__main__":
    main()