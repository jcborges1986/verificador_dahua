"""licencias_terceros.py - Créditos y licencias de lo que lleva dentro el Verificador Dahua:
TERCEROS.txt y el texto de la licencia de cada componente.

Uso (lo llama build.bat):  python tools\\licencias_terceros.py <carpeta destino>

Las licencias MIT, BSD, Apache, MPL y PSF piden repartir su aviso de copyright y su
texto junto al programa. Se copian de los paquetes instalados (los mismos que mete
PyInstaller), de Python, de PyInstaller y de lo que va aparte (dh-p2p, dh-fwd, NetSDK).
La lista de componentes es la del verificador compilado (revisada el 25/11/2026 con lo
que PyInstaller metió de verdad); si se añade una librería, hay que añadirla aquí.
"""
import importlib.metadata as md
import os
import re
import shutil
import sys
from datetime import date

AQUI = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (distribución instalada, para qué, licencia si los metadatos no la dicen bien)
PAQUETES = (
    ("python-docx", "informe Word de la auditoría completa", None),
    ("lxml", "lectura y escritura de XML (informe Word)", None),
    ("pillow", "imágenes del informe", "MIT-CMU (HPND)"),
    ("fpdf2", "PDF de los informes de personas y del recorrido", "LGPL-3.0-only"),
    ("fonttools", "fuentes (lo usan fpdf2 y Pillow)", None),
    ("requests", "consultas web (equipos, NVD, CISA)", None),
    ("urllib3", "conexiones HTTP (lo usa requests)", None),
    ("idna", "nombres de dominio (lo usa requests)", None),
    ("charset-normalizer", "codificación de texto (lo usa requests)", None),
    ("certifi", "certificados raíz para HTTPS", None),
    ("cryptography", "cifrado del túnel P2P y del login", "Apache-2.0 o BSD-3-Clause"),
    ("cffi", "lo usa cryptography", None),
    ("psutil", "procesos del túnel P2P", None),
    ("maxminddb", "ubicación aproximada por IP", None),
    ("xmltodict", "respuestas XML de los equipos", None),
    ("pypdf", "lectura de PDF", None),
    ("openpyxl", "listas de equipos en Excel", None),
    ("et_xmlfile", "lo usa openpyxl", None),
    ("segno", "códigos QR del informe", "BSD-3-Clause"),
    ("packaging", "versiones (lo usan otras librerías)", "Apache-2.0 o BSD-2-Clause"),
    ("setuptools", "lo usan otras librerías al cargarse", None),
    ("typing_extensions", "lo usan otras librerías", None),
)
# Dependencias opcionales: PyInstaller solo las mete si están instaladas en el Python que
# compila. Si no están, no van dentro y no hace falta su licencia (no es un aviso).
# fonttools: Pillow lo usa si está, pero no lo instala (con Python 3.14 no vino, 04/12/2026).
# Desde el 05/12/2026 lo instala fpdf2, así que va dentro y con su licencia.
OPCIONALES = {"fonttools"}
PATRON_LICENCIA = re.compile(r"(?i)(^|/)(licen[cs]e|copying|notice|authors)[^/]*$")


def _seguro(nombre):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", nombre)


def _copiar(origen, destino):
    os.makedirs(os.path.dirname(destino), exist_ok=True)
    shutil.copyfile(origen, destino)


def licencias_de(dist, destino):
    """Copia los archivos de licencia de un paquete instalado a destino/<dist>/.
    Devuelve (versión, licencia según metadatos, [rutas relativas copiadas])."""
    meta = md.metadata(dist)
    version = md.version(dist)
    lic = meta.get("License-Expression") or ""
    if not lic or lic == "UNKNOWN":
        lic = (meta.get("License") or "").splitlines()[0][:60] if meta.get("License") else ""
    copiados = []
    for f in md.files(dist) or []:
        rel = str(f).replace("\\", "/")
        # solo los de la propia distribución (no los de sus vendored)
        if not PATRON_LICENCIA.search(rel) or "/_vendor/" in rel or rel.endswith(".py"):
            continue
        origen = f.locate()
        if os.path.isfile(origen):
            nombre = os.path.join(_seguro(dist), os.path.basename(rel))
            _copiar(origen, os.path.join(destino, nombre))
            copiados.append(nombre.replace(os.sep, "/"))
    return version, lic, copiados


def armar(destino, aqui=AQUI, avisar=print):
    """Crea destino (la vacía antes) con TERCEROS.txt y las licencias. Devuelve la
    lista de lo que no se encontró."""
    if os.path.isdir(destino):
        shutil.rmtree(destino)
    os.makedirs(destino)
    faltan, filas = [], []

    def extra(nombre, para, lic, origen, dest_rel, web):
        if origen and os.path.isfile(origen):
            _copiar(origen, os.path.join(destino, dest_rel))
            filas.append((nombre, "", lic, para, [dest_rel], web))
        else:
            faltan.append(nombre)

    py = sys.base_prefix
    extra(f"Python {sys.version.split()[0]}", "el intérprete (va dentro del programa); "
          "incluye OpenSSL, libffi, bzip2, zlib, Tcl/Tk y otros (ver su licencia)",
          "PSF-2.0 y las de sus componentes", os.path.join(py, "LICENSE.txt"),
          "Python/LICENSE.txt", "https://www.python.org")
    try:
        import PyInstaller
        pyi = md.version("pyinstaller")
        copying = [f.locate() for f in md.files("pyinstaller") or []
                   if str(f).replace("\\", "/").endswith("COPYING.txt")]
        extra(f"PyInstaller {pyi} (cargador del .exe)", "arranque del programa",
              "GPL-2.0 con excepción: permite repartir el programa con cualquier licencia",
              copying[0] if copying else None, "PyInstaller/COPYING.txt",
              "https://pyinstaller.org")
    except Exception:
        faltan.append("PyInstaller")
    extra("dh-p2p (khoanguyen-3fc)", "protocolo P2P de Dahua (túnel por número de serie)",
          "MIT", os.path.join(aqui, "terceros", "dh_p2p", "LICENSE"), "dh-p2p/LICENSE.txt",
          "https://github.com/khoanguyen-3fc/dh-p2p")
    # dh-fwd no viene en este repositorio: cada uno lo compila desde su código (ver
    # terceros/dh-fwd/LEEME.md) y deja su archivo LICENSE en terceros/dh-fwd/.
    extra("dh-fwd (undervolter)", "bin\\dh-fwd.exe: túnel P2P; programa aparte que solo "
          "se ejecuta", "la de su repositorio (ver dh-fwd/LICENSE.txt)",
          os.path.join(aqui, "terceros", "dh-fwd", "LICENSE"), "dh-fwd/LICENSE.txt",
          "https://github.com/undervolter/dh-fwd")
    extra("NetSDK de Dahua (Zhejiang Dahua Technology Co., Ltd.)",
          "dll\\: comunicación con los equipos Dahua. Software propietario de Dahua; "
          "estos son los avisos del software libre que lleva dentro", "propietario (Dahua); "
          "avisos: OpenSSL, zlib, boost, cryptopp, opus...",
          os.path.join(aqui, "docs", "licencias", "NetSDK-software-libre.txt"),
          "NetSDK/avisos-software-libre.txt", "https://www.dahuasecurity.com")
    for dist, para, lic_fija in PAQUETES:
        try:
            version, lic, copiados = licencias_de(dist, destino)
        except md.PackageNotFoundError:
            if dist not in OPCIONALES:
                faltan.append(dist)
            continue
        if not copiados:
            faltan.append(f"{dist} (sin archivo de licencia)")
        filas.append((dist, version, lic_fija or lic or "ver archivo", para, copiados,
                      md.metadata(dist).get("Home-page") or ""))

    try:
        sys.path.insert(0, aqui)
        from autor import CREDITO
    except Exception:
        CREDITO = ""
    lineas = [
        "VERIFICADOR DAHUA - CRÉDITOS Y LICENCIAS DE TERCEROS",
        "=" * 52,
        f"Generado el {date.today():%d/%m/%Y}.",
        "",
    ] + ([CREDITO, ""] if CREDITO else []) + [
        "El Verificador Dahua funciona gracias a estos programas y librerías. Cada uno",
        "conserva su licencia; su texto completo está en esta carpeta (columna «Texto»).",
        "",
    ]
    for nombre, version, lic, para, copiados, web in filas:
        lineas.append(f"* {nombre}{(' ' + version) if version else ''}")
        lineas.append(f"    Para qué:  {para}")
        lineas.append(f"    Licencia:  {lic}")
        if copiados:
            lineas.append(f"    Texto:     {', '.join(copiados)}")
        if web:
            lineas.append(f"    Web:       {web}")
        lineas.append("")
    lineas += [
        "* Microsoft Visual C++ Redistributable (dll\\msvcp140.dll, vcruntime140*.dll)",
        "    Para qué:  los necesitan algunas DLL del NetSDK de Dahua",
        "    Licencia:  redistribuibles de Microsoft (Visual Studio), © Microsoft Corporation",
        "",
        "DATOS",
        "-----",
        "* Lista de vulnerabilidades (cve_dahua.json): datos de la National Vulnerability",
        "  Database (NVD, NIST) y del catálogo Known Exploited Vulnerabilities (CISA).",
        "  This product uses data from the NVD API but is not endorsed or certified by the NVD.",
        "* Ubicación aproximada por IP, si se usa la base DB-IP Lite: IP Geolocation by DB-IP",
        "  (https://db-ip.com), con licencia Creative Commons Attribution 4.0.",
        "",
        "Dahua, DMSS, SmartPSS y Easy4ip son marcas de Zhejiang Dahua Technology Co., Ltd.",
        "El Verificador Dahua no está hecho ni respaldado por Dahua.",
    ]
    with open(os.path.join(destino, "TERCEROS.txt"), "w", encoding="utf-8-sig",
              newline="\r\n") as f:
        f.write("\n".join(lineas) + "\n")
    if faltan:
        avisar(f"[AVISO] Sin licencia en TERCEROS.txt: {', '.join(faltan)}")
    return faltan


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    faltan = armar(argv[1])
    print(f"[i] Créditos y licencias del verificador: {argv[1]}"
          + (f" (faltan {len(faltan)})" if faltan else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
