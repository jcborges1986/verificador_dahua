"""actualizaciones.py - ¿Hay una versión más nueva del verificador en GitHub?

Al abrir, el verificador pregunta a la API pública de GitHub por la última Release
(pedido 11/12/2026). Si es de un commit más nuevo que el suyo, avisa, enseña las
novedades (las notas de la Release) y ofrece abrir la página de descarga.

- No descarga ni instala nada solo: quien quiera la versión nueva la baja de la
  página de la Release y comprueba su SHA-256.
- Solo se manda una petición GET a api.github.com, sin datos del PC ni de los equipos.
- Sin Internet, o si GitHub no contesta en pocos segundos, no pasa nada.
- Se desactiva con "buscar_actualizaciones": false en config.json o con la variable
  de entorno DAHUA_SIN_ACTUALIZACIONES=1.

La versión propia sale de version.txt («<commit> <AAAA-MM-DD HH:MM> (compilado …)»,
lo escribe build.bat). La de la Release, del commit de su etiqueta: como la etiqueta
v1.0.0 se mueve al sobrescribir la Release, se compara commit y fecha, no el número.
"""
import json
import re
import urllib.request
from datetime import datetime, timezone

REPO = "jcborges1986/verificador_dahua"
API = "https://api.github.com/repos/" + REPO
PAGINA_RELEASES = f"https://github.com/{REPO}/releases/latest"
ESPERA = 6.0
_AGENTE = "VerificadorDahua (comprobar actualizaciones)"

# Encabezados de las notas de la Release donde van las novedades (si los hay).
_NOVEDADES_ES = ("novedades", "mejoras", "cambios", "qué hay de nuevo")
_NOVEDADES_EN = ("what's new", "whats new", "changes", "improvements", "changelog")
_MAX_LINEAS = 25


def version_propia(texto):
    """(commit, fecha) de un texto de versión como el de version.txt o el de
    netsd._version_programa(); (None, None) si no se entiende."""
    m = re.match(r"\s*([0-9a-f]{7,40})\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2})", texto or "")
    if not m:
        return None, None
    try:
        fecha = datetime.strptime(m.group(2), "%Y-%m-%d %H:%M")
    except ValueError:
        return m.group(1), None
    return m.group(1), fecha


def _pedir_json(url, abrir=None, espera=ESPERA):
    abrir = abrir or urllib.request.urlopen
    req = urllib.request.Request(url, headers={"User-Agent": _AGENTE,
                                               "Accept": "application/vnd.github+json"})
    with abrir(req, timeout=espera) as r:
        return json.loads(r.read().decode("utf-8"))


def ultima_release(abrir=None, espera=ESPERA):
    """La última Release de GitHub: dict con etiqueta, nombre, url, notas, commit
    (SHA completo) y fecha del commit (datetime en hora local, sin zona). Lanza
    excepción si GitHub no contesta o la respuesta no es la esperada."""
    rel = _pedir_json(API + "/releases/latest", abrir, espera)
    etiqueta = rel["tag_name"]
    commit = _pedir_json(f"{API}/commits/{etiqueta}", abrir, espera)
    fecha = datetime.strptime(commit["commit"]["committer"]["date"], "%Y-%m-%dT%H:%M:%SZ")
    fecha = fecha.replace(tzinfo=timezone.utc).astimezone().replace(tzinfo=None)
    return {"etiqueta": etiqueta, "nombre": rel.get("name") or etiqueta,
            "url": rel.get("html_url") or PAGINA_RELEASES, "notas": rel.get("body") or "",
            "commit": commit["sha"], "fecha": fecha}


def es_mas_nueva(release, version):
    """¿La Release es más nueva que esta versión? Mismo commit: no. Commit distinto:
    sí, si su fecha es posterior (con margen de un minuto: version.txt va sin
    segundos). Sin versión propia entendible (desde .py sin git, etc.): no se avisa."""
    commit, fecha = version_propia(version)
    if not commit or not fecha:
        return False
    if release["commit"].startswith(commit):
        return False
    return (release["fecha"] - fecha).total_seconds() > 60


def novedades(notas, ingles=False, max_lineas=_MAX_LINEAS):
    """Lo que hay que enseñar de las notas de la Release: la sección «Novedades»
    (o «What's new» en inglés) si la hay; si no, el principio de las notas (en
    inglés, el de «## English»), hasta el siguiente encabezado. Sin tablas, bloques
    de código ni marcas de Markdown."""
    lineas = (notas or "").replace("\r\n", "\n").split("\n")
    claves = (_NOVEDADES_EN + _NOVEDADES_ES) if ingles else (_NOVEDADES_ES + _NOVEDADES_EN)
    inicio = None
    for clave in claves:
        for i, linea in enumerate(lineas):
            if linea.lstrip().startswith("#") and clave in linea.lower():
                inicio = i + 1
                break
        if inicio is not None:
            break
    if inicio is None and ingles:
        # Notas bilingües sin «What's new»: la parte en inglés («## English»).
        for i, linea in enumerate(lineas):
            if linea.lstrip().startswith("#") and "english" in linea.lower():
                inicio = i + 1
                break
    trozo = []
    en_codigo = False
    for linea in lineas[inicio or 0:]:
        s = linea.strip()
        if s.startswith("```"):
            en_codigo = not en_codigo
            continue
        if en_codigo or s.startswith("|"):
            continue
        if s.startswith("#"):
            if trozo or inicio is not None:
                break
            continue
        if inicio is None and s.lower().startswith("*english below"):
            continue
        s = re.sub(r"[*_`]", "", s)
        if not s and (not trozo or not trozo[-1]):
            continue
        trozo.append(s)
        if len(trozo) >= max_lineas:
            trozo.append("…")
            break
    while trozo and not trozo[-1]:
        trozo.pop()
    return "\n".join(trozo)


def activado(config=None):
    """¿Se pregunta a GitHub? No en las pruebas (ni en GitHub Actions: nada de red),
    ni con DAHUA_SIN_ACTUALIZACIONES=1, ni con "buscar_actualizaciones": false."""
    import os
    import sys
    if os.environ.get("DAHUA_SIN_ACTUALIZACIONES") == "1":
        return False
    if ("unittest" in sys.modules or "pytest" in sys.modules) \
            and not os.environ.get("DAHUA_PROBAR_ACTUALIZACIONES"):
        return False
    return (config or {}).get("buscar_actualizaciones", True) is not False


def comprobar(version, abrir=None, espera=ESPERA, ingles=False):
    """Lo que usan la ventana y la consola: None si no hay nada que avisar (al día,
    sin Internet, desactivado...); si hay una Release más nueva, un dict con
    nombre, url, fecha (texto) y novedades."""
    try:
        rel = ultima_release(abrir, espera)
    except Exception:
        return None
    if not es_mas_nueva(rel, version):
        return None
    return {"nombre": rel["nombre"], "url": rel["url"],
            "fecha": f"{rel['fecha']:%d/%m/%Y %H:%M}", "commit": rel["commit"][:7],
            "novedades": novedades(rel["notas"], ingles)}
