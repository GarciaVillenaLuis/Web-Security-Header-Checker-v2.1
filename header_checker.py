#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Web Security Header Checker v2.1

Herramienta avanzada para analizar cabeceras de seguridad HTTP y cookies.
Incluye análisis detallado de valores, niveles de severidad, detección
de cabeceras informativas, análisis de cookies, salida enriquecida con 'rich',
opción JSON y modo verboso.
"""

import argparse
import sys
import json
import requests
import warnings
import re
from urllib.parse import urlparse
from http.cookies import SimpleCookie # Para parsear Set-Cookie

# --- Dependencias Externas y Fallback ---
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.markdown import Markdown
    from rich.text import Text
    import colorama
    colorama.init(autoreset=True)
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    # Clases Mock simplificadas para funcionalidad básica sin rich
    class MockConsole:
        def print(self, *args, **kwargs):
            plain_args = []
            for arg in args:
                if hasattr(arg, '__rich__') or hasattr(arg, '__rich_console__'):
                     try: plain_args.append(str(arg.renderable))
                     except: plain_args.append(f"[{type(arg).__name__}]")
                else:
                    plain_args.append(arg)
            print(*plain_args)
    class MockTable:
        def __init__(self, title="", **kwargs):
            self.title = title; self.columns = []; self.rows = []
            print(f"\n--- {title} ---")
        def add_column(self, header, **kwargs): self.columns.append(header)
        def add_row(self, *items): self.rows.append(items)
        def __rich_console__(self, console, options): yield self.__str__()
        def __str__(self):
            header = "\t".join(self.columns)
            lines = [header, "-" * len(header.expandtabs())]
            for row in self.rows: lines.append("\t".join(map(str, row)))
            return "\n".join(lines)
    class MockPanel:
         def __init__(self, renderable, title="", **kwargs):
             self.renderable = renderable; self.title = title
         def __rich_console__(self, console, options): yield self.__str__()
         def __str__(self): return f"--- {self.title} ---\n{self.renderable}"
    class MockMarkdown:
        def __init__(self, markup, **kwargs): self.markup = markup
        def __rich_console__(self, console, options): yield self.__str__()
        def __str__(self): return self.markup
    class MockText:
        def __init__(self, text, **kwargs): self.text = text
        def __rich_console__(self, console, options): yield self.__str__()
        def __str__(self): return self.text

    Console, Table, Panel, Markdown, Text = MockConsole, MockTable, MockPanel, MockMarkdown, MockText
    print("ADVERTENCIA: La librería 'rich' no está instalada. La salida será básica.")
    print("Instálala con: pip install rich colorama")
    print("-" * 30)

# --- Constantes ---
# Severidades y Estilos
SEVERITY_CRITICAL = "CRITICAL"; SEVERITY_HIGH = "HIGH"; SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"; SEVERITY_INFO = "INFO"; SEVERITY_GOOD = "GOOD"
SEVERITY_STYLES = {
    SEVERITY_CRITICAL: "bold red", SEVERITY_HIGH: "red", SEVERITY_MEDIUM: "yellow",
    SEVERITY_LOW: "cyan", SEVERITY_INFO: "blue", SEVERITY_GOOD: "green",
} if RICH_AVAILABLE else {}

# Nombres de Cabeceras (lowercase)
H_HSTS = "strict-transport-security"; H_CSP = "content-security-policy"; H_XFO = "x-frame-options"
H_XCTO = "x-content-type-options"; H_RP = "referrer-policy"; H_PP = "permissions-policy"
H_FP = "feature-policy"; H_CSD = "clear-site-data"; H_COEP = "cross-origin-embedder-policy"
H_COOP = "cross-origin-opener-policy"; H_CORP = "cross-origin-resource-policy"
H_XSS = "x-xss-protection"; H_SERVER = "server"; H_XPB = "x-powered-by"
H_CACHE = "cache-control"; H_PRAGMA = "pragma"; H_SET_COOKIE = "set-cookie"

DEFAULT_USER_AGENT = 'WebSecurityHeaderChecker/2.1'
REQUEST_TIMEOUT = 15

# Definición de cabeceras a verificar (con severidad si ausente y docs)
HEADERS_TO_CHECK = {
    H_HSTS: {"severity_absent": SEVERITY_HIGH, "doc": "https://mdn.io/HSTS"},
    H_CSP: {"severity_absent": SEVERITY_MEDIUM, "doc": "https://mdn.io/CSP"},
    H_XFO: {"severity_absent": SEVERITY_MEDIUM, "doc": "https://mdn.io/X-Frame-Options"},
    H_XCTO: {"severity_absent": SEVERITY_MEDIUM, "doc": "https://mdn.io/X-Content-Type-Options"},
    H_RP: {"severity_absent": SEVERITY_LOW, "doc": "https://mdn.io/Referrer-Policy"},
    H_PP: {"severity_absent": SEVERITY_LOW, "doc": "https://mdn.io/Permissions-Policy"},
    H_CSD: {"severity_absent": SEVERITY_INFO, "doc": "https://mdn.io/Clear-Site-Data"},
    H_COEP: {"severity_absent": SEVERITY_MEDIUM, "doc": "https://mdn.io/Cross-Origin-Embedder-Policy"},
    H_COOP: {"severity_absent": SEVERITY_MEDIUM, "doc": "https://mdn.io/Cross-Origin-Opener-Policy"},
    H_CORP: {"severity_absent": SEVERITY_MEDIUM, "doc": "https://mdn.io/Cross-Origin-Resource-Policy"},
    H_XSS: {"severity_absent": SEVERITY_INFO, "doc": "https://mdn.io/X-XSS-Protection"},
    # Cabeceras informativas (analizadas por separado, no por ausencia)
    H_SERVER: {"severity_absent": SEVERITY_GOOD, "doc": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Server"},
    H_XPB: {"severity_absent": SEVERITY_GOOD, "doc": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Powered-By"},
    # Cabeceras de caché (analizadas por separado)
    H_CACHE: {"severity_absent": SEVERITY_INFO, "doc": "https://mdn.io/Cache-Control"},
    H_PRAGMA: {"severity_absent": SEVERITY_INFO, "doc": "https://mdn.io/Pragma"},
    # Set-Cookie es especial, se analiza por separado
}

# --- Funciones de Análisis de Valores ---
# Devuelven lista de tuplas: [(SEVERITY, "Mensaje", "Recomendación (opcional)"), ...]

def analyze_hsts_value(value: str) -> list:
    findings = []; rec = ""
    directives = {d.split('=')[0].strip().lower(): d.split('=')[1].strip() if '=' in d else True
                  for d in value.split(';') if d.strip()}
    min_max_age_1y = 31536000; min_max_age_6m = 15552000

    if 'max-age' not in directives:
        findings.append((SEVERITY_CRITICAL, "Falta la directiva 'max-age'. HSTS inefectivo.", "Añadir 'max-age' con un valor largo (e.g., 31536000)."))
    else:
        try:
            age = int(directives['max-age'])
            rec_age = f"Establecer 'max-age' a un valor largo (>= {min_max_age_1y} para 'preload')."
            if age == 0: findings.append((SEVERITY_HIGH, "'max-age' es 0. HSTS está desactivado.", rec_age))
            elif age < min_max_age_6m: findings.append((SEVERITY_MEDIUM, f"'max-age' ({age}s) es corto (< 6 meses).", rec_age))
            elif age < min_max_age_1y: findings.append((SEVERITY_LOW, f"'max-age' ({age}s) es menor a 1 año.", rec_age))
            else: findings.append((SEVERITY_GOOD, f"'max-age' presente y largo ({age}s).", ""))
        except ValueError: findings.append((SEVERITY_CRITICAL, "Valor de 'max-age' no es un número.", "Corregir el valor de 'max-age'."))

    has_subdomains = 'includesubdomains' in directives
    if not has_subdomains:
        findings.append((SEVERITY_MEDIUM, "Falta 'includeSubDomains'.", "Añadir 'includeSubdomains' para proteger todos los subdominios."))
    else:
        findings.append((SEVERITY_GOOD, "'includeSubDomains' presente.", ""))

    if 'preload' in directives:
        rec_preload = "Asegurar que 'max-age' >= 31536000 y 'includeSubDomains' esté presente para la precarga."
        # Corrección: obtener el valor de max-age correctamente para la comparación
        max_age_value = 0
        try:
             if 'max-age' in directives:
                  max_age_value = int(directives['max-age'])
        except ValueError:
             pass # El error ya se reportó antes

        if has_subdomains and max_age_value >= min_max_age_1y:
             findings.append((SEVERITY_GOOD, "'preload' presente y cumple requisitos.", ""))
        else:
             findings.append((SEVERITY_MEDIUM, "'preload' presente pero NO cumple requisitos.", rec_preload))

    # Resumen general si no hay problemas graves
    is_critical = any(f[0] == SEVERITY_CRITICAL for f in findings)
    max_age_value_summary = 0 # Re-obtener para el resumen
    try:
        if 'max-age' in directives:
             max_age_value_summary = int(directives['max-age'])
    except ValueError:
        pass
    if not is_critical and max_age_value_summary > 0:
        if all(f[0] == SEVERITY_GOOD for f in findings):
            findings.append((SEVERITY_GOOD, "Configuración HSTS robusta.", ""))
    elif not findings: # Fallback si algo falló silenciosamente
        findings.append((SEVERITY_MEDIUM, "Configuración HSTS incompleta o con errores.", "Revisar la sintaxis y directivas HSTS."))
    return findings

def analyze_csp_value(value: str) -> list:
    findings = []; rec = ""
    policy_raw = value.strip()
    if not policy_raw: return [(SEVERITY_HIGH, "La cabecera CSP está presente pero vacía.", "Definir una política CSP restrictiva.")]

    # Simplificado: Buscar directivas peligrosas o ausentes (un parser real sería complejo)
    policy_lower = policy_raw.lower()
    # Mejor parseo de directivas (maneja valores con espacios)
    directives = {}
    for part in policy_lower.split(';'):
        part = part.strip()
        if not part: continue
        split_part = part.split(' ', 1)
        directive_name = split_part[0]
        directive_value = split_part[1] if len(split_part) > 1 else ''
        directives[directive_name] = directive_value

    # Peligros
    rec_unsafe = "Evitar 'unsafe-inline' y 'unsafe-eval'. Usar nonces, hashes o políticas estrictas."
    script_src = directives.get('script-src', directives.get('default-src', ''))
    style_src = directives.get('style-src', directives.get('default-src', ''))
    if "'unsafe-inline'" in script_src.split(' '): findings.append((SEVERITY_HIGH, "'unsafe-inline' en script-src.", rec_unsafe))
    if "'unsafe-eval'" in script_src.split(' '): findings.append((SEVERITY_HIGH, "'unsafe-eval' en script-src.", rec_unsafe))
    if "'unsafe-inline'" in style_src.split(' '): findings.append((SEVERITY_MEDIUM, "'unsafe-inline' en style-src.", "Usar nonces o hashes para estilos inline."))

    # Ausencias importantes
    rec_default = "Definir 'default-src' como fallback restrictivo (e.g., 'self')."
    if 'default-src' not in directives: findings.append((SEVERITY_MEDIUM, "Falta 'default-src'.", rec_default))
    if 'script-src' not in directives and 'default-src' not in directives: findings.append((SEVERITY_HIGH, "Falta 'script-src' (y 'default-src').", "Definir 'script-src' para controlar fuentes de scripts."))
    object_src_val = directives.get('object-src', directives.get('default-src', 'not_set'))
    if object_src_val == 'not_set': findings.append((SEVERITY_MEDIUM, "Falta 'object-src' (y 'default-src').", "Establecer 'object-src' a 'none' si no se usan plugins."))
    elif object_src_val not in ("'none'", "none"): findings.append((SEVERITY_MEDIUM, "'object-src' no es 'none'.", "Establecer 'object-src' a 'none' para prevenir ejecución de plugins."))

    # Clickjacking
    rec_frame = "Usar 'frame-ancestors' para controlar el framing (e.g., 'self' o 'none'). Es preferible a X-Frame-Options."
    frame_ancestors_val = directives.get('frame-ancestors', 'not_set')
    if frame_ancestors_val == 'not_set':
         findings.append((SEVERITY_LOW, "Falta 'frame-ancestors' en CSP.", rec_frame + " (Alternativamente, usar X-Frame-Options restrictivo)."))
    elif "'none'" in frame_ancestors_val.split(' ') or "'self'" in frame_ancestors_val.split(' '):
        findings.append((SEVERITY_GOOD, "'frame-ancestors' restrictivo presente.", ""))
    else:
         findings.append((SEVERITY_INFO, "'frame-ancestors' presente.", "Verificar que los orígenes permitidos sean correctos."))

    # base-uri
    rec_base = "Definir 'base-uri' (e.g., 'self' o 'none') para prevenir ataques de 'base tag hijacking'."
    base_uri_val = directives.get('base-uri', 'not_set')
    if base_uri_val == 'not_set': findings.append((SEVERITY_MEDIUM, "Falta 'base-uri'.", rec_base))
    elif "'none'" in base_uri_val.split(' ') or "'self'" in base_uri_val.split(' '): findings.append((SEVERITY_GOOD, "'base-uri' restrictivo presente.", ""))

    if not findings: findings.append((SEVERITY_GOOD, "CSP presente.", "Revisar manualmente la efectividad de la política."))
    return findings

def analyze_xfo_value(value: str) -> list:
    val_lower = value.strip().lower()
    rec = "Usar 'DENY' o 'SAMEORIGIN'. Considerar migrar a 'frame-ancestors' en CSP."
    if val_lower == "deny": return [(SEVERITY_GOOD, "Valor 'DENY' (recomendado).", "")]
    elif val_lower == "sameorigin": return [(SEVERITY_GOOD, "Valor 'SAMEORIGIN'.", "")]
    elif val_lower.startswith("allow-from"): return [(SEVERITY_LOW, "'ALLOW-FROM' obsoleto.", rec)]
    else: return [(SEVERITY_HIGH, f"Valor '{value}' inválido.", rec)]

def analyze_xcto_value(value: str) -> list:
    rec = "Establecer el valor a 'nosniff'."
    if value.strip().lower() == "nosniff": return [(SEVERITY_GOOD, "Valor 'nosniff' (correcto).", "")]
    else: return [(SEVERITY_HIGH, f"Valor '{value}' inválido.", rec)]

def analyze_referrer_policy_value(value: str) -> list:
    secure = ["no-referrer", "no-referrer-when-downgrade", "same-origin", "strict-origin", "strict-origin-when-cross-origin"]
    less_secure = ["origin", "origin-when-cross-origin", "unsafe-url"]
    val_lower = value.strip().lower()
    rec = "Usar una política restrictiva como 'strict-origin-when-cross-origin' o 'no-referrer'."
    if val_lower in secure: return [(SEVERITY_GOOD, f"Política segura: '{value}'.", "")]
    elif val_lower in less_secure:
        severity = SEVERITY_MEDIUM if val_lower != "unsafe-url" else SEVERITY_HIGH
        return [(severity, f"Política permisiva: '{value}'.", rec)]
    else: return [(SEVERITY_LOW, f"Política '{value}' no reconocida.", rec)]

def analyze_permissions_policy_value(value: str) -> list:
    policy = value.strip()
    if not policy: return [(SEVERITY_MEDIUM, "Política presente pero vacía.", "Definir explícitamente las características permitidas/denegadas.")]
    findings = []
    rec = "Definir explícitamente permisos para características sensibles (e.g., geolocation=(), camera=(), microphone=())."
    # Chequeo básico para características sensibles comunes (sin parseo completo)
    sensitive_features = ["geolocation", "camera", "microphone", "payment", "usb", "serial", "accelerometer", "gyroscope", "magnetometer"]
    policy_lower = policy.lower()
    # Parseo simple de directivas
    directives_pp = {}
    for part in policy_lower.split(','):
        part = part.strip()
        if not part: continue
        match = re.match(r"(\w+)=?\((.*?)\)|\'?(none)\'?", part) # Simplificado
        if match:
            feature = match.group(1) or match.group(3) # Nombre de la feature o 'none'
            allowed_origins = match.group(2) if match.group(2) else "" # Orígenes permitidos
            if feature:
                directives_pp[feature] = allowed_origins.replace("'", "").replace('"', '').strip() # Limpiar origins

    for feature in sensitive_features:
         allowed = directives_pp.get(feature, '*') # '*' como default si no está (permisivo por defecto en la especificación)
         if allowed == '*': # Si no está definida, es potencialmente permisiva
              findings.append((SEVERITY_MEDIUM, f"Permiso para '{feature}' no restringido explícitamente (implícitamente permitido).", f"Restringir '{feature}=()' si no es necesaria."))
         elif allowed not in ('', 'self'): # Si está definida pero no es '()' (none) o 'self'
              findings.append((SEVERITY_LOW, f"Permiso para '{feature}' definido como '{allowed}'.", f"Asegurar que '{allowed}' sea el origen correcto. Considerar 'self' o '()'."))

    if not findings: findings.append((SEVERITY_GOOD, "Política presente.", rec))
    return findings

# *** FUNCIÓN CORREGIDA/AÑADIDA ***
def analyze_xss_protection_value(value: str) -> list:
    """Analiza el valor de X-XSS-Protection (obsoleto)."""
    val_lower = value.strip().lower()
    rec = "Eliminar X-XSS-Protection y confiar en una política CSP robusta."
    findings = [(SEVERITY_LOW, "Cabecera obsoleta (ignorado por navegadores modernos si hay CSP).", rec)]
    if val_lower == "0":
        findings.append((SEVERITY_INFO, "Protección desactivada ('0').", "Aceptable con CSP fuerte, pero la cabecera puede eliminarse."))
    elif val_lower == "1":
        findings.append((SEVERITY_LOW, "'1' (modo filtro) es inseguro y puede ser evadido.", rec))
    elif val_lower == "1; mode=block":
        findings.append((SEVERITY_INFO, "'1; mode=block' presente.", rec))
    else:
         findings.append((SEVERITY_LOW, f"Valor '{value}' no estándar.", rec))
    return findings
# *** FIN FUNCIÓN CORREGIDA/AÑADIDA ***

# Nuevas funciones v2.1
def analyze_server_header(value: str) -> list:
    rec = "Ocultar o minimizar la información en la cabecera 'Server'."
    if not value or len(value) < 3: # Considerar vacío o muy corto como bueno
        return [(SEVERITY_GOOD, "Cabecera 'Server' ausente o mínima.", "")]
    # Detectar versiones detalladas (simplificado)
    if re.search(r'[/\s]([\d]+\.[\d]+(\.[\d]+)*)', value): # Busca patrones como X.Y, X.Y.Z después de / o espacio
        return [(SEVERITY_MEDIUM, f"Cabecera 'Server' revela versión detallada: '{value}'.", rec)]
    else:
        return [(SEVERITY_LOW, f"Cabecera 'Server' presente: '{value}'.", rec)]

def analyze_x_powered_by(value: str) -> list:
    rec = "Eliminar la cabecera 'X-Powered-By'."
    if value:
        return [(SEVERITY_MEDIUM, f"Cabecera 'X-Powered-By' presente: '{value}'.", rec)]
    # Si no hay valor (o la cabecera no existe), no hay hallazgo negativo
    return []

def analyze_cache_headers(cache_control: str | None, pragma: str | None) -> list:
    findings = []
    rec = "Para contenido sensible, usar 'Cache-Control: no-store, no-cache, must-revalidate, private' y 'Pragma: no-cache'."
    cc_lower = cache_control.lower() if cache_control else ""
    pragma_lower = pragma.lower() if pragma else ""

    # Dividir Cache-Control en directivas
    cc_directives = [d.strip() for d in cc_lower.split(',')] if cc_lower else []

    is_no_store = "no-store" in cc_directives
    is_no_cache_cc = "no-cache" in cc_directives
    is_no_cache_pragma = "no-cache" in pragma_lower
    is_private = "private" in cc_directives
    is_public = "public" in cc_directives
    is_must_revalidate = "must-revalidate" in cc_directives

    if is_public:
        findings.append((SEVERITY_MEDIUM, "'Cache-Control: public' presente.", "Evitar 'public' para contenido autenticado o sensible."))
    if not is_no_store and not is_no_cache_cc:
         findings.append((SEVERITY_LOW, "Faltan 'no-store' o 'no-cache' en Cache-Control.", rec))
    elif is_no_cache_cc and not is_must_revalidate:
         findings.append((SEVERITY_LOW, "'no-cache' sin 'must-revalidate'.", "Añadir 'must-revalidate' junto a 'no-cache' para forzar revalidación."))

    if not is_no_cache_pragma and pragma: # Solo advertir si Pragma existe y no es no-cache
        findings.append((SEVERITY_LOW, "'Pragma' presente pero no es 'no-cache'.", rec + " (Aunque 'Pragma' es legacy para HTTP/1.0)."))

    # Comprobación positiva
    if is_no_store or (is_no_cache_cc and is_private and is_must_revalidate):
         findings.append((SEVERITY_GOOD, "Directivas de caché restrictivas detectadas.", ""))
    elif not findings: # Si no hubo problemas ni aciertos específicos
         findings.append((SEVERITY_INFO, "Directivas de caché estándar.", "Revisar si son adecuadas para el tipo de contenido."))

    return findings

def analyze_cookies(set_cookie_headers: list[str], is_https: bool) -> list:
    """Analiza una lista de valores de cabecera Set-Cookie."""
    all_cookie_findings = []
    if not set_cookie_headers:
        return []

    for header_value in set_cookie_headers:
        try:
            cookie = SimpleCookie()
            cookie.load(header_value)
        except Exception as e:
            all_cookie_findings.append({
                "name": "[Error al Parsear]", "value": header_value, "attributes": {}, "severity": SEVERITY_HIGH,
                "findings": [{"severity": SEVERITY_HIGH, "message": f"Error al parsear Set-Cookie: {e}", "recommendation":"Verificar la sintaxis."}]
            })
            continue

        for name, morsel in cookie.items():
            cookie_findings = []
            attributes = {}
            rec_base = f"Revisar atributos de la cookie '{name}'."

            # 1. HttpOnly
            is_httponly = 'httponly' in morsel and morsel['httponly']
            attributes['HttpOnly'] = is_httponly
            if not is_httponly:
                cookie_findings.append((SEVERITY_HIGH, "'HttpOnly' ausente.", f"Añadir 'HttpOnly' a '{name}'."))
            else:
                cookie_findings.append((SEVERITY_GOOD, "'HttpOnly' presente.", ""))

            # 2. Secure
            is_secure = 'secure' in morsel and morsel['secure']
            attributes['Secure'] = is_secure
            if is_https and not is_secure:
                cookie_findings.append((SEVERITY_HIGH, "'Secure' ausente en HTTPS.", f"Añadir 'Secure' a '{name}'."))
            elif not is_https and is_secure:
                 cookie_findings.append((SEVERITY_INFO, "'Secure' presente en HTTP.", f"Cookie '{name}' no será enviada."))
            elif is_https and is_secure:
                 cookie_findings.append((SEVERITY_GOOD, "'Secure' presente y HTTPS.", ""))
            else: # HTTP y no Secure
                 cookie_findings.append((SEVERITY_LOW, "'Secure' ausente en HTTP.", f"Migrar a HTTPS y usar 'Secure' para '{name}'."))

            # 3. SameSite
            samesite_val = str(morsel.get('samesite', '')).lower() # Asegurar que sea string
            attributes['SameSite'] = samesite_val if samesite_val else 'Lax (default moderno)'
            rec_samesite = f"Establecer 'SameSite' explícitamente (Lax o Strict) para '{name}'. 'None' requiere 'Secure'."
            if not samesite_val:
                cookie_findings.append((SEVERITY_MEDIUM, "'SameSite' no especificado.", rec_samesite))
            elif samesite_val == 'strict':
                cookie_findings.append((SEVERITY_GOOD, "'SameSite=Strict' presente.", ""))
            elif samesite_val == 'lax':
                cookie_findings.append((SEVERITY_GOOD, "'SameSite=Lax' presente.", ""))
            elif samesite_val == 'none':
                if is_secure:
                     cookie_findings.append((SEVERITY_INFO, "'SameSite=None' presente.", f"Asegurar que '{name}' sea necesaria cross-site."))
                else:
                     cookie_findings.append((SEVERITY_HIGH, "'SameSite=None' sin 'Secure'.", f"Añadir 'Secure' a '{name}'."))
            else:
                cookie_findings.append((SEVERITY_MEDIUM, f"'SameSite' valor inválido: '{morsel['samesite']}'.", rec_samesite))

            # 4. Path
            path_val = morsel.get('path')
            attributes['Path'] = path_val if path_val else '/'
            if not path_val or path_val == '/':
                 cookie_findings.append((SEVERITY_INFO, f"'Path' es amplio ('{attributes['Path']}').", f"Restringir 'Path' de '{name}' si es posible."))
            else:
                 cookie_findings.append((SEVERITY_GOOD, f"'Path' específico: '{path_val}'.", ""))

            # 5. Domain
            domain_val = morsel.get('domain')
            attributes['Domain'] = domain_val
            if domain_val:
                 cookie_findings.append((SEVERITY_INFO, f"'Domain' especificado: '{domain_val}'.", f"Evitar 'Domain' para restringir al host actual, o asegurar que no sea demasiado amplio para '{name}'."))
            else:
                 cookie_findings.append((SEVERITY_GOOD, "'Domain' no especificado (restringido al host).", ""))

            # 6. Max-Age / Expires
            max_age_val = morsel.get('max-age')
            expires_val = morsel.get('expires')
            attributes['Max-Age'] = max_age_val
            attributes['Expires'] = expires_val
            is_session_cookie = not max_age_val and not expires_val
            if is_session_cookie:
                 cookie_findings.append((SEVERITY_GOOD, "Cookie de sesión.", f"Asegurar que '{name}' deba ser de sesión."))
            else:
                 # Convertir max-age a int si existe
                 try: max_age_int = int(max_age_val) if max_age_val else None
                 except ValueError: max_age_int = None

                 if max_age_int is not None and max_age_int <= 0:
                      cookie_findings.append((SEVERITY_INFO, f"Cookie expirada inmediatamente (Max-Age={max_age_int}).", ""))
                 else:
                      cookie_findings.append((SEVERITY_GOOD, f"Cookie persistente.", f"Asegurar que la persistencia de '{name}' sea necesaria y razonable."))


            # 7. Prefixes (__Secure- / __Host-)
            rec_prefix = f"Usar prefijos '__Secure-' o '__Host-' para '{name}' si es una cookie sensible."
            has_secure_prefix = name.startswith("__Secure-")
            has_host_prefix = name.startswith("__Host-")
            attributes['Prefix'] = "__Host-" if has_host_prefix else ("__Secure-" if has_secure_prefix else None)

            prefix_findings_ok = True
            if has_secure_prefix:
                 if not is_secure:
                      cookie_findings.append((SEVERITY_HIGH, f"Prefijo '__Secure-' pero falta atributo 'Secure'.", f"Añadir 'Secure' a la cookie '{name}'."))
                      prefix_findings_ok = False
                 else:
                      cookie_findings.append((SEVERITY_GOOD, "Prefijo '__Secure-' usado correctamente.", ""))
            if has_host_prefix:
                 if not is_secure:
                      cookie_findings.append((SEVERITY_HIGH, f"Prefijo '__Host-' pero falta atributo 'Secure'.", f"Añadir 'Secure' a la cookie '{name}'."))
                      prefix_findings_ok = False
                 if path_val != '/':
                     cookie_findings.append((SEVERITY_HIGH, f"Prefijo '__Host-' pero 'Path' no es '/'.", f"Establecer 'Path=/' para la cookie '{name}'."))
                     prefix_findings_ok = False
                 if domain_val:
                      cookie_findings.append((SEVERITY_HIGH, f"Prefijo '__Host-' pero 'Domain' está especificado.", f"Eliminar el atributo 'Domain' de la cookie '{name}'."))
                      prefix_findings_ok = False
                 if prefix_findings_ok:
                      cookie_findings.append((SEVERITY_GOOD, "Prefijo '__Host-' usado correctamente.", ""))

            if not has_secure_prefix and not has_host_prefix:
                 cookie_findings.append((SEVERITY_LOW, "No usa prefijos seguros (__Secure-/__Host-).", rec_prefix))


            # Determinar severidad general para esta cookie
            severities = [f[0] for f in cookie_findings]
            cookie_severity = SEVERITY_GOOD
            if SEVERITY_CRITICAL in severities: cookie_severity = SEVERITY_CRITICAL
            elif SEVERITY_HIGH in severities: cookie_severity = SEVERITY_HIGH
            elif SEVERITY_MEDIUM in severities: cookie_severity = SEVERITY_MEDIUM
            elif SEVERITY_LOW in severities: cookie_severity = SEVERITY_LOW
            elif SEVERITY_INFO in severities: cookie_severity = SEVERITY_INFO

            all_cookie_findings.append({
                "name": name, "value": morsel.value, "attributes": attributes, "severity": cookie_severity,
                "findings": [{"severity": s, "message": m, "recommendation": r} for s, m, r in cookie_findings]
            })
    return all_cookie_findings

# Mapeo de análisis específicos (excluye cookies y cabeceras informativas manejadas por separado)
HEADER_ANALYSIS_FUNCTIONS = {
    H_HSTS: analyze_hsts_value, H_CSP: analyze_csp_value, H_XFO: analyze_xfo_value,
    H_XCTO: analyze_xcto_value, H_RP: analyze_referrer_policy_value, H_PP: analyze_permissions_policy_value,
    H_COEP: lambda v: [(SEVERITY_GOOD, f"Valor: {v}", "Usar 'require-corp' para aislamiento máximo.") if v.strip().lower() == "require-corp" else (SEVERITY_MEDIUM, f"Valor '{v}'.", "Usar 'require-corp'.")],
    H_COOP: lambda v: [(SEVERITY_GOOD, f"Valor: {v}", "") if v.strip().lower() in ["same-origin", "same-origin-allow-popups"] else (SEVERITY_MEDIUM, f"Valor '{v}'.", "Usar 'same-origin' o 'same-origin-allow-popups'.")],
    H_CORP: lambda v: [(SEVERITY_GOOD, f"Valor: {v}", "") if v.strip().lower() in ["same-origin", "same-site", "cross-origin"] else (SEVERITY_MEDIUM, f"Valor '{v}'.", "Usar 'same-origin', 'same-site' o 'cross-origin'.")],
    H_CSD: lambda v: [(SEVERITY_INFO, f"Valor: {v}", "Usar con precaución, define qué datos borrar.") if v.strip() else (SEVERITY_MEDIUM, "Presente pero vacía.", "Especificar tipos de datos a borrar.")],
    H_XSS: analyze_xss_protection_value,
    # Feature-Policy se maneja como caso especial
}

# --- Función Principal ---

def check_security_headers(url: str, timeout: int, user_agent: str, output_json: bool, verbose: bool):
    """Realiza petición, análisis y muestra informe."""
    console = Console(stderr=True) # Mensajes de estado/errores a stderr

    console.print(Panel(f"[bold blue]Iniciando análisis para:[/bold blue] {url}", title="Web Security Header Checker v2.1", expand=False, border_style="magenta"))

    parsed_url = urlparse(url)
    if not parsed_url.scheme or not parsed_url.netloc:
        console.print(f"[bold red][!] Error: URL inválida. Incluye http:// o https://.[/bold red]"); sys.exit(1)
    if parsed_url.scheme not in ['http', 'https']:
         console.print(f"[bold red][!] Error: Esquema no soportado: '{parsed_url.scheme}'.[/bold red]"); sys.exit(1)

    initial_scheme = parsed_url.scheme
    is_https = initial_scheme == 'https'

    try:
        console.print(f"[blue][*] Realizando petición GET (Timeout: {timeout}s)...[/blue]")
        req_headers = {'User-Agent': user_agent}
        # Usar stream=True y response.close() para manejo explícito si fuera necesario,
        # pero para GET simple no suele ser crucial. Dejar como estaba.
        response = requests.get(url, headers=req_headers, timeout=timeout, allow_redirects=True, verify=True)
        response.raise_for_status()
    except requests.exceptions.Timeout: console.print(f"[bold red][!] Error: Timeout ({timeout}s)[/bold red]"); sys.exit(1)
    except requests.exceptions.SSLError as e: console.print(f"[bold red][!] Error SSL:[/bold red] {e}\n[yellow]    Certificado inválido o no confiable.[/yellow]"); sys.exit(1)
    except requests.exceptions.ConnectionError as e: console.print(f"[bold red][!] Error de Conexión:[/bold red] {e}"); sys.exit(1)
    except requests.exceptions.RequestException as e: console.print(f"[bold red][!] Error de Petición:[/bold red] {e}"); sys.exit(1)
    except Exception as e: console.print(f"[bold red][!] Error Inesperado:[/bold red] {e}"); sys.exit(1)

    # --- Procesamiento de Respuesta ---
    final_url = response.url
    status_code = response.status_code
    final_scheme = urlparse(final_url).scheme
    is_https = final_scheme == 'https' # Actualizar basado en URL final
    response_headers = response.headers # Conserva mayúsculas/minúsculas originales
    response_headers_lower = {k.lower(): v for k, v in response_headers.items()}

    console.print(f"[green][*] Petición exitosa (Código: {status_code})[/green]")
    if final_url != url:
        console.print(f"[blue][*] Redireccionado a:[/blue] {final_url} ({initial_scheme} -> {final_scheme})")

    if verbose:
        v_table = Table(title="Todas las Cabeceras de Respuesta Recibidas", show_header=True, header_style="bold cyan", expand=True, border_style="dim")
        v_table.add_column("Cabecera", style="dim")
        v_table.add_column("Valor")
        # Ordenar cabeceras alfabéticamente para el modo verboso
        for name in sorted(response_headers.keys()):
             v_table.add_row(name, response_headers[name])
        console.print(Panel(v_table, title="Cabeceras Detalladas", border_style="blue"))

    # --- Análisis ---
    headers_analysis = {}
    general_observations = []
    console.print("[blue][*] Analizando cabeceras y cookies...[/blue]")

    # 1. Análisis de Cabeceras Estándar
    headers_to_evaluate = list(HEADERS_TO_CHECK.keys())
    found_pp = H_PP in response_headers_lower
    found_fp = H_FP in response_headers_lower
    if found_fp and not found_pp: headers_to_evaluate.append(H_FP)
    if found_fp and found_pp:
         general_observations.append({
             "check": "Redundant Policy Headers", "severity": SEVERITY_LOW,
             "message": f"Se encontraron '{H_PP}' y la obsoleta '{H_FP}'.",
             "recommendation": f"Eliminar '{H_FP}' y usar solo '{H_PP}'."
         })
         if H_FP in headers_to_evaluate: headers_to_evaluate.remove(H_FP)

    for header_lower in headers_to_evaluate:
        if header_lower in [H_SERVER, H_XPB, H_CACHE, H_PRAGMA, H_SET_COOKIE]: continue

        present = header_lower in response_headers_lower
        header_config = HEADERS_TO_CHECK.get(header_lower, {})
        value = response_headers_lower.get(header_lower)
        doc_url = header_config.get("doc", "")
        findings = [] # (SEVERITY, message, recommendation)
        overall_severity = SEVERITY_INFO
        status = "Presente" if present else "Ausente"

        if header_lower == H_FP:
            status = "Presente (Obsoleto)"
            doc_url = HEADERS_TO_CHECK.get(H_PP, {}).get("doc", "")
            findings.append((SEVERITY_LOW, f"Cabecera '{H_FP}' es obsoleta.", f"Usar '{H_PP}'."))
            if not value or not value.strip(): findings.append((SEVERITY_MEDIUM, "Política obsoleta vacía.", ""))
            overall_severity = SEVERITY_LOW
        elif present:
            analyze_func = HEADER_ANALYSIS_FUNCTIONS.get(header_lower)
            if analyze_func:
                findings.extend(analyze_func(value))
            elif not value or not value.strip():
                 findings.append((SEVERITY_MEDIUM, "Cabecera presente pero vacía.", "Definir un valor apropiado."))
            else:
                 findings.append((SEVERITY_GOOD, "Cabecera presente.", ""))

            severities_found = [f[0] for f in findings]
            if SEVERITY_CRITICAL in severities_found: overall_severity = SEVERITY_CRITICAL
            elif SEVERITY_HIGH in severities_found: overall_severity = SEVERITY_HIGH
            elif SEVERITY_MEDIUM in severities_found: overall_severity = SEVERITY_MEDIUM
            elif SEVERITY_LOW in severities_found: overall_severity = SEVERITY_LOW
            elif SEVERITY_GOOD in severities_found: overall_severity = SEVERITY_GOOD
        else: # Cabecera Ausente
             status = "Ausente"
             overall_severity = header_config.get("severity_absent", SEVERITY_INFO)
             rec_absent = f"Implementar la cabecera '{header_lower}'."
             if header_lower == H_HSTS and not is_https:
                  overall_severity = SEVERITY_INFO; rec_absent = "HSTS no aplica a HTTP."
             elif header_lower == H_XFO and H_CSP in response_headers_lower and 'frame-ancestors' in response_headers_lower[H_CSP].lower():
                  overall_severity = SEVERITY_GOOD; rec_absent = "'frame-ancestors' en CSP proporciona protección."
                  status = "Ausente (Cubierto por CSP)"
             elif header_lower == H_PP and found_fp:
                 continue # No marcar PP ausente si FP está presente

             findings.append((overall_severity, "Cabecera recomendada ausente.", rec_absent))

        header_original_case = header_lower
        for h_orig in response_headers.keys():
             if h_orig.lower() == header_lower: header_original_case = h_orig; break

        headers_analysis[header_original_case] = {
            "status": status, "value": value if present else None,
            "severity": overall_severity, "doc_url": doc_url,
            "findings": [{"severity": s, "message": m, "recommendation": r} for s, m, r in findings]
        }

    # 2. Análisis de Cabeceras Informativas
    server_val = response_headers_lower.get(H_SERVER)
    xpb_val = response_headers_lower.get(H_XPB)
    if server_val: general_observations.extend([{"check":"Server Header", "severity":s, "message":m, "recommendation":r} for s,m,r in analyze_server_header(server_val)])
    if xpb_val: general_observations.extend([{"check":"X-Powered-By Header", "severity":s, "message":m, "recommendation":r} for s,m,r in analyze_x_powered_by(xpb_val)])

    # 3. Análisis de Cabeceras de Caché
    cache_val = response_headers_lower.get(H_CACHE)
    pragma_val = response_headers_lower.get(H_PRAGMA)
    general_observations.extend([{"check":"Caching Headers", "severity":s, "message":m, "recommendation":r} for s,m,r in analyze_cache_headers(cache_val, pragma_val)])

    # 4. Análisis de Cookies
    set_cookie_values = response.raw.headers.getlist(H_SET_COOKIE) # Usar getlist para obtener todas
    cookies_analysis = analyze_cookies(set_cookie_values, is_https)

    # --- Salida ---
    final_results = {
        "target_url": url, "final_url": final_url, "status_code": status_code, "is_https": is_https,
        "headers_analysis": headers_analysis, "cookies_analysis": cookies_analysis,
        "general_observations": general_observations
    }

    if output_json:
        print(json.dumps(final_results, indent=2, default=str))
    else:
        output_rich_report(console, final_results) # Pasar console (stderr) para estado, no para informe


def output_rich_report(console: Console, results: dict):
    """Genera el informe formateado con Rich."""
    report_console = Console() # Usar stdout para el informe final

    # -- Sección de Cabeceras --
    if results['headers_analysis']:
        header_table = Table(show_header=True, header_style="bold blue", expand=True, border_style="dim", title_style="")
        header_table.add_column("Cabecera", style="bold cyan", width=28)
        header_table.add_column("Estado", width=12)
        header_table.add_column("Severidad", width=10)
        header_table.add_column("Valor / Hallazgos")
        header_table.add_column("Docs", width=5, justify="center")

        severity_order = {SEVERITY_CRITICAL: 0, SEVERITY_HIGH: 1, SEVERITY_MEDIUM: 2, SEVERITY_LOW: 3, SEVERITY_INFO: 4, SEVERITY_GOOD: 5}
        sorted_headers = sorted(results['headers_analysis'].keys(), key=lambda h: (severity_order.get(results['headers_analysis'][h]['severity'], 99), h.lower()))

        for header in sorted_headers:
            res = results['headers_analysis'][header]
            severity = res['severity']
            status = res['status']
            style = SEVERITY_STYLES.get(severity, "")
            doc_link = f"[link={res['doc_url']}]:link:[/link]" if res['doc_url'] else "" # Usar emoji :link:

            details = Text()
            if res['status'] != "Ausente" and res['value'] is not None:
                # Limitar longitud del valor mostrado en tabla
                display_value = res['value']
                if len(display_value) > 200: display_value = display_value[:200] + "..."
                details.append("Valor: ", style="bold")
                details.append(display_value if display_value.strip() else "[italic]Vacío[/italic]")
                details.append("\n")

            if res['findings']:
                details.append("Hallazgos:\n", style="bold")
                for find in res['findings']:
                    find_style = SEVERITY_STYLES.get(find['severity'], "")
                    details.append(f"- [[{find_style}]{find['severity']:<8}[]] {find['message']}\n", style="") # Alineación severidad
                    if find.get('recommendation'):
                         details.append(f"  [dim]:wrench: {find['recommendation']}[/dim]\n", style="") # Emoji :wrench:

            header_table.add_row(header, f"[{style}]{status}[]", f"[{style}]{severity}[]", details, doc_link)

        report_console.print(Panel(header_table, title="[bold]Análisis de Cabeceras de Seguridad[/bold]", border_style="blue", expand=True))
    else:
         report_console.print(Panel("[yellow]No se analizaron cabeceras de seguridad estándar.[/yellow]", title="Análisis de Cabeceras", border_style="blue"))


    # -- Sección de Cookies --
    if results['cookies_analysis']:
        cookie_table = Table(show_header=True, header_style="bold blue", expand=True, border_style="dim", title_style="")
        cookie_table.add_column("Cookie Name", style="bold cyan", width=25)
        cookie_table.add_column("Severidad", width=10)
        cookie_table.add_column("Atributos / Hallazgos")

        severity_order = {SEVERITY_CRITICAL: 0, SEVERITY_HIGH: 1, SEVERITY_MEDIUM: 2, SEVERITY_LOW: 3, SEVERITY_INFO: 4, SEVERITY_GOOD: 5}
        sorted_cookies = sorted(results['cookies_analysis'], key=lambda c: severity_order.get(c['severity'], 99))

        for cookie in sorted_cookies:
            severity = cookie['severity']
            style = SEVERITY_STYLES.get(severity, "")
            details = Text()
            attrs = cookie['attributes']
            attr_parts = []
            # Mostrar atributos importantes primero
            for k in ['Prefix', 'HttpOnly', 'Secure', 'SameSite', 'Path', 'Domain', 'Max-Age', 'Expires']:
                 v = attrs.get(k)
                 if v is not None and v is not False : # Mostrar si no es None o False
                      attr_parts.append(f"{k}=[i]{v}[/i]")
            attr_str = "; ".join(attr_parts)
            details.append(f"Atributos: {attr_str}\n", style="dim")

            if cookie['findings']:
                 details.append("Hallazgos:\n", style="bold")
                 for find in cookie['findings']:
                      find_style = SEVERITY_STYLES.get(find['severity'], "")
                      details.append(f"- [[{find_style}]{find['severity']:<8}[]] {find['message']}\n", style="")
                      if find.get('recommendation'):
                           details.append(f"  [dim]:wrench: {find['recommendation']}[/dim]\n", style="")

            cookie_table.add_row(cookie['name'], f"[{style}]{severity}[]", details)
        report_console.print(Panel(cookie_table, title="[bold]Análisis de Cookies (Set-Cookie)[/bold]", border_style="blue", expand=True))
    else:
        report_console.print(Panel("[dim]No se encontraron cabeceras Set-Cookie para analizar.[/dim]", title="Análisis de Cookies", border_style="blue", expand=True))


    # -- Sección de Observaciones Generales --
    if results['general_observations']:
         obs_table = Table(show_header=True, header_style="bold blue", expand=True, border_style="dim", title_style="")
         obs_table.add_column("Tipo", style="bold cyan", width=25)
         obs_table.add_column("Severidad", width=10)
         obs_table.add_column("Mensaje / Recomendación")

         severity_order = {SEVERITY_CRITICAL: 0, SEVERITY_HIGH: 1, SEVERITY_MEDIUM: 2, SEVERITY_LOW: 3, SEVERITY_INFO: 4, SEVERITY_GOOD: 5}
         sorted_obs = sorted(results['general_observations'], key=lambda o: severity_order.get(o['severity'], 99))

         for obs in sorted_obs:
              severity = obs['severity']
              style = SEVERITY_STYLES.get(severity, "")
              details = Text(obs['message'])
              if obs.get('recommendation'):
                  details.append("\n")
                  details.append(f"[dim]:wrench: {obs['recommendation']}[/dim]", style="")
              obs_table.add_row(obs['check'], f"[{style}]{severity}[]", details)
         report_console.print(Panel(obs_table, title="[bold]Observaciones Adicionales[/bold]", border_style="blue", expand=True))


    # -- Resumen Final --
    all_severities = [h['severity'] for h in results['headers_analysis'].values()] + \
                     [c['severity'] for c in results['cookies_analysis']] + \
                     [o['severity'] for o in results['general_observations']]
    severity_counts = {s: all_severities.count(s) for s in severity_order.keys() if all_severities.count(s) > 0}

    summary_text = Text()
    if severity_counts:
        summary_text.append("Recuento total de hallazgos por severidad:\n")
        for sev, count in sorted(severity_counts.items(), key=lambda item: severity_order.get(item[0], 99)):
             summary_text.append(f"- [{SEVERITY_STYLES.get(sev, '')}]{sev}[]: {count}\n")
    else:
         summary_text.append("¡Excelente! No se encontraron problemas de seguridad significativos en las categorías analizadas.\n", style="bold green")

    report_console.print(Panel(summary_text, title="[bold]Resumen Final[/bold]", expand=False, border_style="magenta", padding=(1,2)))


def main():
    """Punto de entrada y manejo de argumentos."""
    parser = argparse.ArgumentParser(
        description="Web Security Header Checker v2.1 - Analiza cabeceras de seguridad HTTP y cookies.",
        epilog="Ejemplo: python header_checker.py https://www.github.com -v",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("url", help="La URL completa (http:// o https://) a verificar.")
    parser.add_argument("-t", "--timeout", type=int, default=REQUEST_TIMEOUT, help=f"Timeout (s) (default: {REQUEST_TIMEOUT}).")
    parser.add_argument("-ua", "--user-agent", type=str, default=DEFAULT_USER_AGENT, help="User-Agent. Default: %(default)s")
    parser.add_argument("--json", action="store_true", help="Mostrar salida en formato JSON.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mostrar todas las cabeceras de respuesta (además del análisis).")

    if len(sys.argv) == 1: parser.print_help(sys.stderr); sys.exit(1)
    args = parser.parse_args()

    if not args.json and not RICH_AVAILABLE:
         # Usar print estándar ya que Console puede ser el Mock
         print("\nADVERTENCIA: 'rich' no instalado. El formato será básico.\n>> pip install rich colorama\n")

    check_security_headers(
        url=args.url, timeout=args.timeout, user_agent=args.user_agent,
        output_json=args.json, verbose=args.verbose
    )

if __name__ == "__main__":
    main()