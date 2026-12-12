"""portable.py - Portable de verificación de vulnerabilidades (opción 24 del menú).

Dos partes:

1. generar_portable(): copia del auditor ya compilado (dist\\DahuaAuditor, o la
   carpeta del .exe que está corriendo) SOLO lo que hace falta para verificar: el
   Verificador Dahua (verificador\\VerificadorDahua.exe y su _internal, compilado
   aparte de verificador.py, sin el resto del Auditor; y verificador\\dll, solo con las
   DLL del NetSDK oficial, tools\\dll_verificador.py), bin\\dh-fwd.exe, cve_dahua.json,
   licencias y version.txt. Escribe portable.json (la marca del modo) y LEEME.txt y,
   si se pide, un .zip. No copia los análisis de video ni el forense, ni informes, logs,
   descargas ni la configuración del usuario: en el USB no viajan datos de
   clientes ni contraseñas.

2. menu_verificacion(): el menú de texto del verificador (--consola; con doble clic,
   su ventana, ventana_portable.py):
     1. por número de serie (nubes P2P: en línea, P2P sin contraseña / p2pwn,
        video sin contraseña, Telnet), lo mismo que la opción 18;
     2. por IP o dominio (pública o de la red local), sin contraseña: qué puertos
        responden y quién contesta, si es un Dahua, video sin clave, Telnet y, con la
        serie que da su web, P2P sin contraseña; en la red local también modelo,
        firmware y CVE por el broadcast. Pide AUTORIZO antes;
     3. los equipos de esta red local (broadcast y, si se quiere, la web de todo
        el segmento): modelo, firmware, CVE de cve_dahua.json, si está sin
        inicializar y, por su serie, P2P sin contraseña. Pide AUTORIZO antes;
     4. auditoría completa con usuario y contraseña (la opción 11), sin ofrecer
        correcciones: el portable solo mira;
     5. actualizar la lista de CVE.
   Los resultados se guardan en reportes\\ junto al portable (netsd._carpeta_reportes).

El verificador no lleva el Auditor: ni su menú, ni su ventana, ni el visor (build.bat
los deja fuera al compilarlo). El Auditor completo con portable.json al lado también abre
solo la verificación (para probar), pero eso no es lo que se entrega.
"""
import concurrent.futures
import csv
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime

import idioma

NOMBRE_EXE = "VerificadorDahua.exe"
# El verificador compilado va en esta subcarpeta del auditor (build.bat).
CARPETA_VERIFICADOR = "verificador"
# Del verificador: su .exe, su _internal y su dll (solo el NetSDK oficial de Dahua, sin
# las DLL de ConfigTool que lleva la dll del Auditor; la arma tools\dll_verificador.py).
# Y sus licencias (TERCEROS.txt, tools\licencias_terceros.py): las del Auditor llevan
# también las de los modelos de video, que el verificador no usa.
DEL_VERIFICADOR = (NOMBRE_EXE, "_internal", "dll", "licencias")
# Lo que se copia del auditor compilado (el resto, nunca).
# El manual en PDF, en español y en inglés: docs\ en el proyecto; build.bat lo copia a dist.
MANUAL = "Manual_Verificador_Portable.pdf"
MANUAL_EN = "Manual_Verificador_Portable_en.pdf"
MANUALES = (MANUAL, MANUAL_EN)
ENTRADAS = (NOMBRE_EXE, "_internal", "dll", "bin", "cve_dahua.json", "licencias", "version.txt",
            MANUAL, MANUAL_EN)
OBLIGATORIAS = (os.path.join(CARPETA_VERIFICADOR, NOMBRE_EXE),
                os.path.join(CARPETA_VERIFICADOR, "_internal"),
                os.path.join(CARPETA_VERIFICADOR, "dll"))
# De bin\ solo el túnel P2P (no dh-fwd.viejo.exe ni notas).
SOLO_EN_BIN = {"dh-fwd.exe"}
# Dentro de lo que se copia: registros que el SDK deja al usarse.
IGNORAR_NOMBRES = {"sdk_log", "playsdk_log", "logs", "__pycache__"}
IGNORAR_EXT = (".log",)
PREFIJO_CARPETA = "DahuaVerificador"
# Un solo .exe: el lanzador (tools\lanzador_portable.cs; build.bat lo deja compilado en
# bin\ del auditor), el portable en .zip pegado detrás y al final MARCA_EXE + la posición
# donde empieza el .zip (int64). Ver el lanzador para lo que hace al abrirse.
# build.bat lo deja como .bin (LANZADOR_BIN), no como .exe: solo, sin el portable pegado,
# no sirve para nada y se abría por error. LANZADOR es el nombre al compilarlo aquí.
LANZADOR = "lanzador_portable.exe"
LANZADOR_BIN = "lanzador_portable.bin"
MARCA_EXE = b"DHVERIF1"
# build.bat la deja en verificador\ si se compiló con la clave pública de los informes
# (tools\fuente_verificador.py): entonces el portable puede cifrarlos (opción 30).
MARCA_CIFRA = "cifra_informes.txt"


def verificador_cifra(origen):
    """¿El verificador compilado en 'origen' lleva la clave para cifrar los informes?"""
    return os.path.isfile(os.path.join(origen, CARPETA_VERIFICADOR, MARCA_CIFRA))


def _ns():
    import netsd
    return netsd


def _preguntar(prompt=""):
    return input(prompt)


# ---------------------------------------------------------------------------
# 1. Generar el portable
# ---------------------------------------------------------------------------
def origen_por_defecto():
    """De dónde se copia: la carpeta del .exe que corre, o dist\\VerificadorDahua
    del proyecto (lo deja build.bat) si se corre desde el código fuente."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist", "VerificadorDahua")


def ruta_manual_proyecto(nombre=MANUAL):
    """El manual en docs\\ del proyecto (corriendo desde netsd.py)."""
    if getattr(sys, "frozen", False):
        return None
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs", nombre)


def _fuente(origen, nombre):
    """De dónde sale cada entrada: el .exe, su _internal y su dll, del verificador
    compilado aparte (verificador\\); el resto (bin, CVE, licencias...), del auditor."""
    if nombre in DEL_VERIFICADOR:
        return os.path.join(origen, CARPETA_VERIFICADOR, nombre)
    return os.path.join(origen, nombre)


def faltan_en_origen(origen, sin_sdk=False):
    """Lo imprescindible que no está en origen (lista vacía si está todo). Con
    'sin_sdk' la carpeta dll no hace falta (el portable no la lleva)."""
    return [n for n in OBLIGATORIAS if not os.path.exists(os.path.join(origen, n))
            and not (sin_sdk and os.path.basename(n) == "dll")]


def carpeta_libre(ruta):
    """ruta si no existe o está vacía; si no, ruta_2, ruta_3... (nunca pisa nada)."""
    candidata, n = ruta, 1
    while os.path.exists(candidata) and (not os.path.isdir(candidata) or os.listdir(candidata)):
        n += 1
        candidata = f"{ruta}_{n}"
    return candidata


def _dentro_de(ruta, carpeta):
    ruta, carpeta = os.path.normcase(os.path.realpath(ruta)), os.path.normcase(
        os.path.realpath(carpeta))
    try:
        return os.path.commonpath([ruta, carpeta]) == carpeta
    except ValueError:  # otra unidad
        return False


def _ignorar(_carpeta, nombres):
    return [n for n in nombres if n in IGNORAR_NOMBRES or n.lower().endswith(IGNORAR_EXT)]


def _tamano(ruta):
    if os.path.isfile(ruta):
        return os.path.getsize(ruta)
    total = 0
    for base, _dirs, archivos in os.walk(ruta):
        for a in archivos:
            try:
                total += os.path.getsize(os.path.join(base, a))
            except OSError:
                pass
    return total


TEXTO_SIN_SDK = """
Este paquete NO lleva las DLL del NetSDK de Dahua (son de Dahua Technology y no se
pueden repartir aquí). La primera vez que se abre, el verificador avisa, pide aceptar la
licencia de Dahua y descarga el NetSDK oficial de su web (hace falta Internet esa vez);
comprueba su huella SHA-256 y deja las DLL en la carpeta dll. Desde ahí funciona sin
Internet. A mano: VerificadorDahua.exe --instalar-sdk
"""


def _texto_leeme(version, fecha, sin_sdk=False):
    return _texto_leeme_base(version, fecha) + (TEXTO_SIN_SDK if sin_sdk else "")


def _texto_leeme_base(version, fecha):
    return f"""VERIFICADOR DE VULNERABILIDADES DAHUA (portable)
Versión {version}, preparado el {fecha:%d/%m/%Y %H:%M}.

Uso: doble clic en {NOMBRE_EXE}. No hace falta instalar nada (Windows 10/11 de 64 bits).
Abre una ventana con:
  - Por número de serie: si está en línea, si abre el P2P sin contraseña (p2pwn),
    si da el video sin contraseña y si tiene Telnet. Necesita Internet (UDP 8800).
  - Mi red local: modelo, firmware, vulnerabilidades conocidas (CVE), si está sin
    inicializar y, por su número de serie, el P2P sin contraseña. Solo los equipos
    con IP dentro de la red autorizada.
  - En los dos casos hay que escribir el técnico y AUTORIZO (permiso del dueño de
    los equipos); queda en el registro y en el CSV.
  - Cada equipo sale con un semáforo: rojo (se entra o se ve sin contraseña, o tiene
    una vulnerabilidad explotada activamente), ámbar (otras vulnerabilidades o
    firmware desconocido), verde (nada que avisar), gris (no respondió).
  - Auditoría completa con usuario y contraseña (usuarios de fábrica, contraseñas
    débiles, puertos, CVE...). Solo mira: no cambia nada en el equipo.
  - Actualizar CVE: baja la lista de vulnerabilidades al día (con Internet).
Lo mismo en modo texto: {NOMBRE_EXE} --consola
Manual completo, con imágenes de cada botón: {MANUAL} (en inglés, {MANUAL_EN}; el
botón Ayuda de la ventana abre el de su idioma).

Los resultados se guardan en la carpeta "reportes" de este portable (no en el PC donde
se ejecuta); el registro, en "logs". Copia la carpeta entera: el .exe necesita al lado
_internal, dll y bin.

Para comprobar que nadie ha cambiado el programa: «Acerca de» calcula su huella SHA-256
y dice si coincide con la que se dio al generarlo (HUELLAS.sha256 en la carpeta, o el
.sha256 junto al .exe). A mano, en PowerShell: Get-FileHash {NOMBRE_EXE}

Créditos y licencias de los programas y librerías que lleva dentro: licencias\\TERCEROS.txt
(también desde «Acerca de»).

Si Windows o el antivirus lo bloquean: el programa no está firmado y bin\\dh-fwd.exe
abre túneles P2P; puede hacer falta permitirlo. Si el cortafuegos pregunta, permite
el acceso a la red (sin eso no ve los equipos de la red local).
"""


def generar_portable(origen, destino, comprimir=False, ahora=None, avisar=print, cifrar=True,
                     sin_sdk=False):
    """Crea el portable en 'destino' (una carpeta nueva o vacía) con lo de 'origen'.
    Devuelve (destino, ruta_zip o None, bytes de la carpeta). ValueError si el
    origen no sirve o el destino está dentro del origen. 'cifrar': si el verificador
    cifra los informes al cerrarse (cuando se compiló con la clave; portable.json).
    'sin_sdk': sin la carpeta dll (las DLL de Dahua no se reparten; el verificador
    baja el NetSDK oficial la primera vez, sdk_dahua.py). Para la Release de GitHub."""
    faltan = faltan_en_origen(origen, sin_sdk)
    if faltan:
        raise ValueError(f"en {origen} falta: {', '.join(faltan)} (compila con build.bat)")
    if _dentro_de(destino, origen):
        raise ValueError("el portable no puede ir dentro de la carpeta del propio auditor")
    if os.path.exists(destino) and (not os.path.isdir(destino) or os.listdir(destino)):
        raise ValueError(f"{destino} ya existe y no está vacía")
    ahora = ahora or datetime.now()
    os.makedirs(destino, exist_ok=True)
    for nombre in ENTRADAS:
        if sin_sdk and nombre == "dll":
            avisar("[i] Sin la carpeta dll: el NetSDK de Dahua se descarga al abrirlo.")
            continue
        o, d = _fuente(origen, nombre), os.path.join(destino, nombre)
        if nombre in MANUALES and not os.path.exists(o):
            o = ruta_manual_proyecto(nombre)   # compilado antes de que build.bat lo copiara
        if not o or not os.path.exists(o):
            if nombre in MANUALES:
                avisar(f"[!] No encuentro el manual {nombre}: el portable va sin él (está en "
                       "docs\\ del proyecto; build.bat lo copia).")
            if nombre in ("bin", "cve_dahua.json"):
                avisar(f"[!] No está {nombre} en el auditor: "
                       + ("sin bin\\dh-fwd.exe no se puede comprobar el P2P por número de serie."
                          if nombre == "bin" else "sin la lista de CVE no se ven las vulnerabilidades."))
            continue
        avisar(f"[i] Copiando {nombre}...")
        if nombre == "bin":
            os.makedirs(d, exist_ok=True)
            for a in os.listdir(o):
                if a.lower() in SOLO_EN_BIN:
                    shutil.copy2(os.path.join(o, a), os.path.join(d, a))
        elif os.path.isdir(o):
            shutil.copytree(o, d, ignore=_ignorar)
        else:
            shutil.copy2(o, d)
    version = "desconocida"
    try:
        with open(os.path.join(origen, "version.txt"), encoding="utf-8") as f:
            version = f.read().strip() or version
    except OSError:
        pass
    with open(os.path.join(destino, _ns().ARCHIVO_PORTABLE), "w", encoding="utf-8") as f:
        json.dump({"modo": "verificacion", "generado": f"{ahora:%Y-%m-%d %H:%M:%S}",
                   "version": version, "cifrar_informes": bool(cifrar)}, f,
                  ensure_ascii=False, indent=1)
    with open(os.path.join(destino, "LEEME.txt"), "w", encoding="utf-8-sig") as f:
        f.write(_texto_leeme(version, ahora, sin_sdk))
    avisar("[i] Calculando las huellas SHA-256 (HUELLAS.sha256)...")
    escribir_huellas_carpeta(destino)
    zip_ruta = None
    if comprimir:
        avisar("[i] Comprimiendo en .zip (unos minutos)...")
        padre, base = os.path.split(os.path.abspath(destino))
        nombre_zip, n = os.path.join(padre, base), 1
        while os.path.exists(nombre_zip + ".zip"):  # no pisar un .zip anterior
            n += 1
            nombre_zip = os.path.join(padre, f"{base}_{n}")
        zip_ruta = shutil.make_archive(nombre_zip, "zip", root_dir=padre, base_dir=base)
    return destino, zip_ruta, _tamano(destino)


def sha256_de(ruta, trozo=1 << 20):
    """Huella SHA-256 (hexadecimal, minúsculas) de un archivo."""
    import hashlib
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(trozo), b""):
            h.update(bloque)
    return h.hexdigest()


def escribir_huella(ruta):
    """Escribe ruta + '.sha256' («huella *nombre», el formato de sha256sum) para
    comprobar que nadie ha cambiado el archivo. Devuelve la huella."""
    huella = sha256_de(ruta)
    with open(ruta + ".sha256", "w", encoding="ascii", newline="\n") as f:
        f.write(f"{huella} *{os.path.basename(ruta)}\n")
    return huella


def leer_huella(archivo_sha256, nombre=None):
    """La huella de un .sha256 (la primera línea, o la del archivo 'nombre'); '' si no
    se puede leer."""
    try:
        with open(archivo_sha256, encoding="utf-8") as f:
            for linea in f:
                partes = linea.strip().split(" *", 1)
                if len(partes) == 2 and (nombre is None or partes[1] == nombre):
                    return partes[0]
    except OSError:
        pass
    return ""


ARCHIVO_HUELLAS = "HUELLAS.sha256"


def programa_a_verificar():
    """(ruta del programa cuya huella se enseña, huella esperada o ''):
    - .exe de un solo archivo: el .exe que abrió el lanzador (DAHUA_PORTABLE_EXE) y
      su .sha256 al lado, si lo hay;
    - en carpeta (o instalado): VerificadorDahua.exe y su línea de HUELLAS.sha256.
    None si no corre compilado."""
    exe = os.environ.get("DAHUA_PORTABLE_EXE")
    if exe and os.path.isfile(exe):
        return exe, leer_huella(exe + ".sha256")
    if not getattr(sys, "frozen", False):
        return None
    exe = os.path.abspath(sys.executable)
    return exe, leer_huella(os.path.join(os.path.dirname(exe), ARCHIVO_HUELLAS),
                            os.path.basename(exe))


def escribir_huellas_carpeta(carpeta):
    """HUELLAS.sha256 dentro de la carpeta del portable: la huella de cada archivo
    (rutas relativas). Devuelve la huella del .exe."""
    lineas, del_exe = [], ""
    for base, dirs, archivos in os.walk(carpeta):
        dirs.sort()
        for a in sorted(archivos):
            ruta = os.path.join(base, a)
            rel = os.path.relpath(ruta, carpeta).replace(os.sep, "/")
            # portable.json cambia al instalar: es la marca del modo, no el programa.
            if rel in (ARCHIVO_HUELLAS, "portable.json"):
                continue
            huella = sha256_de(ruta)
            if rel == NOMBRE_EXE:
                del_exe = huella
            lineas.append(f"{huella} *{rel}\n")
    with open(os.path.join(carpeta, ARCHIVO_HUELLAS), "w", encoding="utf-8",
              newline="\n") as f:
        f.writelines(lineas)
    return del_exe


def ruta_csc():
    """El compilador de C# que trae Windows (.NET Framework 4.x), o None."""
    windir = os.environ.get("WINDIR") or r"C:\Windows"
    for marco in ("Framework64", "Framework"):
        ruta = os.path.join(windir, "Microsoft.NET", marco, "v4.0.30319", "csc.exe")
        if os.path.exists(ruta):
            return ruta
    return None


def compilar_lanzador(fuente, salida):
    """Compila tools\\lanzador_portable.cs. Devuelve 'salida' o lanza OSError."""
    csc = ruta_csc()
    if not csc:
        raise OSError("no encuentro csc.exe (.NET Framework 4) para compilar el lanzador")
    r = subprocess.run([csc, "-nologo", "-codepage:65001", "-target:winexe", "-optimize+",
                        f"-out:{salida}", "-r:System.IO.Compression.dll",
                        "-r:System.IO.Compression.FileSystem.dll",
                        "-r:System.Windows.Forms.dll", "-r:System.Drawing.dll", fuente],
                       capture_output=True, text=True, errors="replace",
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode != 0 or not os.path.exists(salida):
        raise OSError("no se pudo compilar el lanzador: " + (r.stdout or r.stderr).strip()[-400:])
    return salida


def ruta_lanzador(origen, carpeta_temporal=None):
    """El lanzador ya compilado (bin\\ del auditor, lo deja build.bat) o, corriendo
    desde netsd.py, compilado ahora en carpeta_temporal. None si no hay forma."""
    for nombre in (LANZADOR_BIN, LANZADOR):   # .exe: compilaciones de antes
        compilado = os.path.join(origen, "bin", nombre)
        if os.path.exists(compilado):
            return compilado
    fuente = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools",
                          "lanzador_portable.cs")
    if getattr(sys, "frozen", False) or not os.path.exists(fuente) or not carpeta_temporal:
        return None
    return compilar_lanzador(fuente, os.path.join(carpeta_temporal, LANZADOR))


def _directorio_firma(datos):
    """(posición en la cabecera de la entrada del directorio de seguridad, posición de la
    tabla de certificados, su tamaño) de un PE; (None, 0, 0) si no es un PE. La tabla
    de certificados es donde signtool deja la firma Authenticode, al final del archivo."""
    if len(datos) < 0x40 or datos[:2] != b"MZ":
        return None, 0, 0
    pe = struct.unpack_from("<I", datos, 0x3C)[0]
    if pe + 26 > len(datos) or datos[pe:pe + 4] != b"PE\0\0":
        return None, 0, 0
    opcional = pe + 24
    magia = struct.unpack_from("<H", datos, opcional)[0]
    entrada = opcional + (112 if magia == 0x20B else 96) + 4 * 8
    if entrada + 8 > len(datos):
        return None, 0, 0
    posicion, tamano = struct.unpack_from("<II", datos, entrada)
    return entrada, posicion, tamano


def _fin_del_paquete(cabecera, f, total):
    """Dónde acaba el portable pegado (detrás de su cola de 16 bytes): al final del
    archivo o, si está firmado, donde empieza la firma (con hasta 7 ceros de relleno
    antes). -1 si no está la marca. Lo mismo que FinDelPaquete del lanzador."""
    _e, posicion, tamano = _directorio_firma(cabecera)
    fin = total
    if posicion and tamano and posicion + tamano <= total and posicion < fin:
        fin = posicion
    for relleno in range(8):
        cola = fin - relleno - 16
        if cola < 0:
            break
        f.seek(cola)
        trozo = f.read(16 + relleno)
        if trozo[:8] == MARCA_EXE and trozo[16:] == b"\0" * relleno:
            return fin - relleno
    return -1


def pegar_exe(lanzador, carpeta, destino_exe, avisar=print):
    """destino_exe = lanzador + carpeta en .zip + MARCA_EXE + posición del .zip.
    Si el lanzador viniera firmado, se le quita la firma antes de pegar (una firma en
    medio del archivo confundiría al lanzador); el .exe final se firma entero después."""
    avisar("[i] Comprimiendo el portable dentro del .exe (unos minutos)...")
    with open(lanzador, "rb") as f:
        binario = bytearray(f.read())
    entrada, posicion, tamano = _directorio_firma(bytes(binario))
    if entrada is not None and posicion and tamano:
        del binario[posicion:]
        binario[entrada:entrada + 8] = b"\0" * 8
    with open(destino_exe, "wb") as salida:
        salida.write(binario)
        inicio = salida.tell()
        # zipfile guarda las posiciones contadas desde el principio del archivo (como un
        # autoextraíble): el lanzador abre el .exe entero, menos la cola, como un .zip.
        with zipfile.ZipFile(salida, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for base, dirs, archivos in os.walk(carpeta):
                dirs.sort()
                for a in sorted(archivos):
                    ruta = os.path.join(base, a)
                    z.write(ruta, os.path.relpath(ruta, carpeta).replace(os.sep, "/"))
        salida.seek(0, os.SEEK_END)
        salida.write(MARCA_EXE + struct.pack("<q", inicio))
    return destino_exe


def leer_cola_exe(ruta):
    """(posición del .zip, largo del .zip) de un .exe de un solo archivo, o None."""
    with open(ruta, "rb") as f:
        f.seek(0, os.SEEK_END)
        total = f.tell()
        if total < 16:
            return None
        f.seek(0)
        cabecera = f.read(4096)
        fin = _fin_del_paquete(cabecera, f, total)
        if fin < 16:
            return None
        f.seek(fin - 16)
        cola = f.read(16)
    inicio = struct.unpack("<q", cola[8:])[0]
    return inicio, fin - 16 - inicio


def ruta_signtool():
    """signtool.exe (variable SIGNTOOL o el último Windows SDK instalado), o None."""
    propia = os.environ.get("SIGNTOOL")
    if propia and os.path.isfile(propia):
        return propia
    import glob
    base = os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)"
    candidatas = sorted(glob.glob(os.path.join(base, "Windows Kits", "10", "bin", "*", "x64",
                                               "signtool.exe")))
    return candidatas[-1] if candidatas else None


def firmar_exe(ruta, avisar=print):
    """Firma 'ruta' con el certificado de FIRMA_CERT (su huella SHA-1, como en build.bat)
    y sello de tiempo. True si quedó firmado; False si no hay certificado (sin error:
    el .exe sigue sirviendo, sin firmar). OSError si la firma falla."""
    huella = (os.environ.get("FIRMA_CERT") or "").strip()
    if not huella:
        avisar("[!] Sin FIRMA_CERT: el .exe queda SIN FIRMAR (Windows SmartScreen avisará).")
        return False
    signtool = ruta_signtool()
    if not signtool:
        raise OSError("FIRMA_CERT está puesto pero no encuentro signtool.exe (Windows SDK)")
    r = subprocess.run([signtool, "sign", "/sha1", huella, "/fd", "sha256",
                        "/tr", "http://timestamp.digicert.com", "/td", "sha256", "/q", ruta],
                       capture_output=True, text=True, errors="replace",
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode != 0:
        raise OSError("no se pudo firmar el .exe: " + (r.stderr or r.stdout).strip()[-300:])
    if leer_cola_exe(ruta) is None:   # la firma no debe romper el paquete
        raise OSError("tras firmarlo, el .exe no encuentra el portable dentro")
    avisar("[✔] .exe firmado digitalmente.")
    return True


def archivo_libre(ruta):
    """ruta si no existe; si no, nombre_2.exe, nombre_3.exe... (nunca pisa nada)."""
    base, ext = os.path.splitext(ruta)
    candidata, n = ruta, 1
    while os.path.exists(candidata):
        n += 1
        candidata = f"{base}_{n}{ext}"
    return candidata


def generar_exe(origen, destino_exe, ahora=None, avisar=print, cifrar=True, sin_sdk=False):
    """El portable en un solo .exe. Devuelve (ruta del .exe, bytes). 'sin_sdk': sin las
    DLL de Dahua (Release de GitHub); al abrirlo las descarga a la dll junto al .exe."""
    if _dentro_de(destino_exe, origen):
        raise ValueError("el .exe no puede ir dentro de la carpeta del propio auditor")
    if os.path.exists(destino_exe):
        raise ValueError(f"{destino_exe} ya existe")
    temporal = tempfile.mkdtemp(prefix="dahua_portable_")
    try:
        lanzador = ruta_lanzador(origen, temporal)
        if not lanzador:
            raise ValueError("falta el lanzador (bin\\lanzador_portable.bin): recompila con "
                             "build.bat")
        carpeta = os.path.join(temporal, PREFIJO_CARPETA)
        generar_portable(origen, carpeta, False, ahora, avisar, cifrar=cifrar, sin_sdk=sin_sdk)
        os.makedirs(os.path.dirname(os.path.abspath(destino_exe)), exist_ok=True)
        try:
            pegar_exe(lanzador, carpeta, destino_exe, avisar)
            # Antes de la huella: la firma cambia el archivo.
            firmar_exe(destino_exe, avisar)
        except BaseException:
            if os.path.exists(destino_exe):
                os.remove(destino_exe)   # nada a medias
            raise
        # Junto al .exe, su huella (.sha256): para comprobar que nadie lo ha cambiado.
        escribir_huella(destino_exe)
        return destino_exe, os.path.getsize(destino_exe)
    finally:
        shutil.rmtree(temporal, ignore_errors=True)


def destino_exe_elegido(respuesta, ahora=None, escritorio=None):
    """Dónde va el .exe: vacío = Escritorio; una carpeta (p. ej. E:\\ del USB) = dentro
    de ella; una ruta acabada en .exe = esa. Nunca pisa un archivo."""
    ahora = ahora or datetime.now()
    nombre = f"{PREFIJO_CARPETA}_{ahora:%Y%m%d}.exe"
    respuesta = (respuesta or "").strip().strip('"')
    if not respuesta:
        return archivo_libre(os.path.join(escritorio or _escritorio(), nombre))
    if respuesta.lower().endswith(".exe"):
        return archivo_libre(respuesta)
    return archivo_libre(os.path.join(respuesta, nombre))


def _escritorio():
    if os.name == "nt":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(260)
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buf) == 0 \
                    and buf.value:
                return buf.value  # 0x10 = CSIDL_DESKTOPDIRECTORY
        except Exception:
            pass
    return os.path.join(os.path.expanduser("~"), "Desktop")


def destino_elegido(respuesta, ahora=None, escritorio=None):
    """Carpeta del portable según lo que se escribió: vacío = Escritorio; una
    carpeta que ya existe (p. ej. E:\\ del USB) = una subcarpeta nueva dentro;
    otra ruta = esa misma. Nunca una carpeta con cosas dentro."""
    ahora = ahora or datetime.now()
    nombre = f"{PREFIJO_CARPETA}_{ahora:%Y%m%d}"
    respuesta = (respuesta or "").strip().strip('"')
    if not respuesta:
        return carpeta_libre(os.path.join(escritorio or _escritorio(), nombre))
    if os.path.isdir(respuesta) and os.listdir(respuesta):
        return carpeta_libre(os.path.join(respuesta, nombre))
    return carpeta_libre(respuesta)


NOMBRE_PLANTILLA_SERIES = "plantilla_numeros_de_serie.xlsx"
HOJA_INSTRUCCIONES = "Instrucciones"  # _seriales_de_texto no lee esta hoja


def escribir_plantilla_series(ruta):
    """Plantilla Excel para el botón «Plantilla Excel» del portable (pedido
    26/11/2026): una columna «Serial», un equipo por fila. Solo números de
    serie: el portable no usa IPs ni contraseñas. Devuelve la ruta."""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill
    libro = Workbook()
    hoja = libro.active
    hoja.title = "Números de serie"
    hoja.append(["Serial"])
    hoja["A1"].font = Font(bold=True, color="FFFFFF")
    hoja["A1"].fill = PatternFill("solid", fgColor="1F3864")
    hoja.column_dimensions["A"].width = 26
    for fila in range(2, 502):  # como texto: Excel no convierte los números de serie
        hoja.cell(row=fila, column=1).number_format = "@"
    hoja.freeze_panes = "A2"
    ayuda = libro.create_sheet(HOJA_INSTRUCCIONES)
    for texto in (
            "Plantilla de números de serie para el Verificador Dahua (portable)",
            "",
            "En la hoja «Números de serie», escribe un número de serie por fila, desde la fila 2, "
            "en la columna A.",
            "Un número de serie tiene de 8 a 24 letras y números, sin espacios ni guiones "
            "(viene en la etiqueta del equipo y en DMSS).",
            "Después, en el Verificador: «Por número de serie» > «Cargar lista» y elige este "
            "archivo.",
            "Esta hoja de instrucciones no se lee: lo que escribas aquí no se toma como equipo.",
            "Solo con permiso del dueño de los equipos (hay que escribir AUTORIZO).",
    ):
        ayuda.append([texto])
    ayuda["A1"].font = Font(bold=True)
    ayuda.column_dimensions["A"].width = 110
    libro.active = 0
    libro.save(ruta)
    return ruta


_CANCELADO = object()


def elegir_carpeta_con_explorador(titulo, inicial=None):
    """Abre el explorador de Windows para elegir una carpeta (pedido del usuario
    26/11/2026). Devuelve la ruta, _CANCELADO si se cerró sin elegir, o None si
    no se pudo abrir (sin tkinter): entonces se pregunta por texto como antes."""
    ns = _ns()
    if not getattr(ns, "TKINTER_DISPONIBLE", False):
        return None
    try:
        raiz = ns._crear_raiz_tk_oculta()
        try:
            ruta = ns.filedialog.askdirectory(parent=raiz, title=titulo, mustexist=True,
                                              initialdir=inicial or _escritorio())
        finally:
            raiz.destroy()
    except Exception as e:
        ns.log.debug("No se pudo abrir el explorador de carpetas", exc_info=True)
        print(f"[!] No se pudo abrir el explorador de archivos ({e}); escribe la carpeta a mano.")
        return None
    return os.path.normpath(ruta) if ruta else _CANCELADO


def opcion_generar_portable(preguntar=None, elegir_carpeta=None):
    """Opción 24 del menú. La carpeta de destino se elige con el explorador; si no
    se puede abrir (o en pruebas, con 'preguntar'), se pregunta por texto."""
    if elegir_carpeta is None and preguntar is None:
        elegir_carpeta = elegir_carpeta_con_explorador
    preguntar = preguntar or _ns()._entrada

    def destino_respuesta(texto_pregunta, titulo):
        """Lo que se habría escrito a mano: la carpeta elegida, o None si se canceló."""
        if elegir_carpeta:
            print("[i] Elige en el explorador la carpeta donde guardarlo (por ejemplo, el USB)...")
            ruta = elegir_carpeta(titulo)
            if ruta is _CANCELADO:
                return None
            if ruta:
                return ruta
        return preguntar(texto_pregunta)
    print("\nPORTABLE DE VERIFICACIÓN DE VULNERABILIDADES")
    print("Para llevar en un USB a otro PC (Windows 64 bits, sin instalar nada): solo")
    print("comprueba vulnerabilidades, por número de serie (P2P) o de los equipos de la red")
    print("local donde se ejecute. No lleva informes, análisis ni contraseñas.")
    origen = origen_por_defecto()
    faltan = faltan_en_origen(origen)
    if faltan:
        print(f"[-] No encuentro el verificador compilado en {origen} (falta {', '.join(faltan)}).")
        print("    Compílalo primero con build.bat.")
        return None
    if not getattr(sys, "frozen", False):
        print(f"[i] Se copia el compilado de {origen}: si cambiaste el código después de "
              f"compilar, vuelve a correr build.bat.")
    print("\n¿En qué formato?")
    print("  1. Un solo archivo .exe (unos 80 MB; al abrirlo se prepara solo y al cerrarlo")
    print("     no deja nada en el PC)")
    print("  2. Una carpeta")
    print("  3. Una carpeta y además un .zip para enviarla")
    formato = preguntar("Formato [1/2/3, por defecto 1]: ").strip() or "1"
    if formato not in ("1", "2", "3"):
        formato = "1"
    cifrar = False
    if verificador_cifra(origen):
        cifrar = preguntar("¿Cifrar los informes que haga el verificador? Al cerrarlo se "
                           "guardan en un .dhcif que solo se abre aquí, con la opción 30 "
                           "(s/n, por defecto s): ").strip().lower() not in ("n", "no")
        print("[i] Informes " + ("CIFRADOS al cerrar el verificador." if cifrar else
                                 "SIN cifrar (como antes)."))
    else:
        print("[i] Los informes del verificador irán sin cifrar. Para cifrarlos: crea tus "
              "claves con la opción 30 y vuelve a compilar con build.bat.")
    try:
        if formato == "1":
            defecto = destino_exe_elegido("")
            respuesta = destino_respuesta(
                f"Dónde crearlo (p. ej. la letra del USB, E:\\; Enter = {defecto}): ",
                "Carpeta donde guardar el Verificador portable (.exe)")
            if respuesta is None:
                print("[i] No se eligió carpeta; no se crea el portable.")
                return None
            destino, tamano = generar_exe(origen, destino_exe_elegido(respuesta), cifrar=cifrar)
            print(f"[✔] Portable listo, un solo archivo ({tamano / 1048576:.0f} MB): {destino}")
            print(f"    Huella SHA-256: {leer_huella(destino + '.sha256')}")
            print(f"    (también en {os.path.basename(destino)}.sha256 y en «Acerca de»: si no "
                  f"coincide, alguien cambió el .exe)")
            print("    En el otro PC: copiarlo y abrirlo con doble clic. Los resultados quedan en")
            print("    'reportes', junto al .exe.")
            _ns().log.info("Portable de verificación (.exe) generado en %s", destino)
            return destino
        defecto = destino_elegido("")
        respuesta = destino_respuesta(
            f"Carpeta donde crearlo (p. ej. la letra del USB, E:\\; Enter = {defecto}): ",
            "Carpeta donde guardar el Verificador portable")
        if respuesta is None:
            print("[i] No se eligió carpeta; no se crea el portable.")
            return None
        destino = destino_elegido(respuesta)
        destino, zip_ruta, tamano = generar_portable(origen, destino, formato == "3",
                                                     cifrar=cifrar)
    except (OSError, ValueError) as e:
        _ns().log.info("No se pudo generar el portable", exc_info=True)
        print(f"[-] No se pudo generar el portable: {e}")
        return None
    print(f"[✔] Portable listo ({tamano / 1048576:.0f} MB): {destino}")
    print(f"    Huellas SHA-256 de cada archivo en {ARCHIVO_HUELLAS}; la de {NOMBRE_EXE}: "
          f"{leer_huella(os.path.join(destino, ARCHIVO_HUELLAS), NOMBRE_EXE)}")
    if zip_ruta:
        huella_zip = escribir_huella(zip_ruta)
        print(f"[✔] Comprimido ({os.path.getsize(zip_ruta) / 1048576:.0f} MB): {zip_ruta}")
        print(f"    Huella SHA-256 del .zip: {huella_zip} (también en "
              f"{os.path.basename(zip_ruta)}.sha256)")
    print(f"    En el otro PC: copiar la carpeta entera (o descomprimir el .zip) y abrir "
          f"{NOMBRE_EXE}. Instrucciones en LEEME.txt y en el manual en PDF.")
    _ns().log.info("Portable de verificación generado en %s (zip: %s)", destino, zip_ruta)
    return destino


# ---------------------------------------------------------------------------
# 3. Instalar el portable en este PC (botón «Instalar en este PC» de la ventana)
# ---------------------------------------------------------------------------
# Para el usuario actual, sin pedir administrador: el programa en
# %LOCALAPPDATA%\Programs\Verificador Dahua, acceso en el menú Inicio (y en el Escritorio si
# se quiere) y una entrada en «Aplicaciones» de Windows para desinstalarlo. Los resultados,
# en Documentos\Verificador Dahua (netsd._carpeta_datos_portable): no se borran al desinstalar.
NOMBRE_APP = "Verificador Dahua"
CLAVE_DESINSTALAR = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\VerificadorDahua"
# Lo que no se copia al instalar: datos de este uso del portable y el candado del lanzador.
NO_INSTALAR = {"reportes", "logs", "_en_uso.lock", "_extraido.ok"}


def ruta_instalacion():
    base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData",
                                                          "Local")
    return os.path.join(base, "Programs", NOMBRE_APP)


def _carpeta_menu_inicio():
    base = os.environ.get("APPDATA") or os.path.join(os.path.expanduser("~"), "AppData",
                                                     "Roaming")
    return os.path.join(base, "Microsoft", "Windows", "Start Menu", "Programs")


def _ruta_acceso(escritorio=False):
    return os.path.join(_escritorio() if escritorio else _carpeta_menu_inicio(),
                        NOMBRE_APP + ".lnk")


def crear_acceso(lnk, destino, carpeta_trabajo, argumentos=""):
    """Acceso directo .lnk (con el WScript.Shell de Windows, vía PowerShell)."""
    def q(t):
        return "'" + str(t).replace("'", "''") + "'"
    orden = (f"$s=(New-Object -ComObject WScript.Shell).CreateShortcut({q(lnk)});"
             f"$s.TargetPath={q(destino)};$s.WorkingDirectory={q(carpeta_trabajo)};"
             f"$s.Arguments={q(argumentos)};$s.IconLocation={q(destino + ',0')};"
             f"$s.Description={q(NOMBRE_APP)};$s.Save()")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", orden],
                       capture_output=True, text=True, errors="replace",
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode != 0 or not os.path.exists(lnk):
        raise OSError(f"no se pudo crear el acceso directo: {(r.stderr or '').strip()[-200:]}")


def _registrar_desinstalador(destino, version, tamano):
    import winreg
    exe = os.path.join(destino, NOMBRE_EXE)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, CLAVE_DESINSTALAR) as k:
        for nombre, valor in (("DisplayName", NOMBRE_APP), ("DisplayVersion", version),
                              ("Publisher", "Juan Borges"), ("InstallLocation", destino),
                              ("DisplayIcon", exe),
                              ("UninstallString", f'"{exe}" --desinstalar')):
            winreg.SetValueEx(k, nombre, 0, winreg.REG_SZ, str(valor))
        for nombre, valor in (("NoModify", 1), ("NoRepair", 1),
                              ("EstimatedSize", int(tamano // 1024))):
            winreg.SetValueEx(k, nombre, 0, winreg.REG_DWORD, valor)


def _quitar_desinstalador():
    import winreg
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, CLAVE_DESINSTALAR)
    except OSError:
        pass


def instalar(origen=None, destino=None, acceso_escritorio=False, ahora=None, avisar=print,
             accesos=True, registrar=True):
    """Copia el portable que está corriendo (origen) a la carpeta de instalación,
    lo marca como instalado y crea los accesos y la entrada de desinstalar.
    Si ya estaba instalado, lo reemplaza. Devuelve la carpeta instalada."""
    origen = os.path.abspath(origen or _ns()._carpeta_programa())
    destino = os.path.abspath(destino or ruta_instalacion())
    if not _ns()._modo_portable(origen):
        raise ValueError("solo se instala el portable de verificación")
    if _dentro_de(destino, origen) or _dentro_de(origen, destino):
        raise ValueError("ya está instalado: este es el programa instalado")
    if os.path.exists(destino) and os.listdir(destino) and \
            not _ns()._portable_instalado(destino):
        raise ValueError(f"{destino} ya existe y no es una instalación del verificador")
    ahora = ahora or datetime.now()
    nuevo = destino + ".nuevo"
    shutil.rmtree(nuevo, ignore_errors=True)
    avisar(f"[i] Copiando el verificador a {destino}...")
    shutil.copytree(origen, nuevo, ignore=lambda _c, nombres: [
        n for n in nombres if n in NO_INSTALAR or n in IGNORAR_NOMBRES
        or n.lower().endswith(IGNORAR_EXT)])
    info = _ns()._info_portable(nuevo)
    info.update(instalado=True, instalado_el=f"{ahora:%Y-%m-%d %H:%M:%S}")
    with open(os.path.join(nuevo, _ns().ARCHIVO_PORTABLE), "w", encoding="utf-8") as f:
        json.dump(info, f, ensure_ascii=False, indent=1)
    if os.path.exists(destino):   # una instalación anterior: se reemplaza
        shutil.rmtree(destino)
    os.replace(nuevo, destino)
    exe = os.path.join(destino, NOMBRE_EXE)
    if accesos:
        os.makedirs(_carpeta_menu_inicio(), exist_ok=True)
        crear_acceso(_ruta_acceso(), exe, destino)
        if acceso_escritorio:
            crear_acceso(_ruta_acceso(escritorio=True), exe, destino)
    if registrar:
        _registrar_desinstalador(destino, info.get("version") or "", _tamano(destino))
    _ns().log.info("Verificador instalado en %s", destino)
    return destino


def desinstalar(carpeta=None, borrar_despues=True, registrar=True):
    """Quita los accesos, la entrada de «Aplicaciones» y la carpeta instalada (con un
    cmd aparte que espera a que este programa se cierre). Los resultados en
    Documentos\\Verificador Dahua se quedan. Solo borra una carpeta marcada como
    instalación del verificador."""
    carpeta = os.path.abspath(carpeta or _ns()._carpeta_programa())
    if not _ns()._portable_instalado(carpeta):
        raise ValueError("esta carpeta no es una instalación del verificador")
    for lnk in (_ruta_acceso(), _ruta_acceso(escritorio=True)):
        try:
            if os.path.exists(lnk):
                os.remove(lnk)
        except OSError:
            pass
    if registrar:
        _quitar_desinstalador()
    if borrar_despues:
        # Desde %TEMP% y esperando unos segundos: este .exe sigue abierto ahora mismo.
        subprocess.Popen(f'cmd /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "{carpeta}"',
                         cwd=tempfile.gettempdir(), shell=False,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    _ns().log.info("Verificador desinstalado de %s", carpeta)
    return carpeta


def desinstalar_con_aviso():
    """VerificadorDahua.exe --desinstalar (desde «Aplicaciones» de Windows)."""
    import tkinter as tk
    from tkinter import messagebox
    raiz = tk.Tk()
    raiz.withdraw()
    try:
        datos = _ns()._carpeta_datos_portable()
        if not messagebox.askyesno(
                f"Desinstalar {NOMBRE_APP}",
                f"¿Desinstalar el {NOMBRE_APP} de este PC?\n\nLos resultados guardados en\n"
                f"{datos}\nse conservan.", parent=raiz):
            return 1
        desinstalar()
        messagebox.showinfo(f"Desinstalar {NOMBRE_APP}", "Desinstalado.", parent=raiz)
        return 0
    except Exception as e:
        messagebox.showerror(f"Desinstalar {NOMBRE_APP}", f"No se pudo desinstalar: {e}",
                             parent=raiz)
        return 1
    finally:
        raiz.destroy()


# ---------------------------------------------------------------------------
# 2. Lo que hace el portable
# ---------------------------------------------------------------------------
# Semáforo de la ventana: crítico (rojo), aviso (ámbar), bien (verde) y sin datos (gris).
CRITICO, AVISO, BIEN, SIN_DATOS = "critico", "aviso", "bien", "sin_datos"


def nivel(fila):
    """Color del equipo en la ventana. Crítico: se entra o se ve sin contraseña
    (P2P, video, Telnet, sin inicializar) o tiene una CVE explotada activamente.
    Aviso: otras CVE, o no se pudo saber el firmware. Sin datos: por número de
    serie y fuera de línea (no se pudo mirar nada)."""
    if (fila.get("p2pwn") == "VULNERABLE" or fila.get("rtsp_sin_clave") == "SÍ"
            or fila.get("telnet") == "ABIERTO"
            or "SIN INICIALIZAR" in str(fila.get("estado_init") or "").upper()
            or any(c.get("kev") for c in fila.get("cve_afectado") or [])):
        return CRITICO
    if fila.get("origen") == "ip":
        # Por IP sin contraseña casi nunca hay firmware: eso no es un aviso. Sí lo es lo
        # abierto en internet; el propio login del equipo abierto en internet, crítico.
        if not fila.get("responde"):
            return SIN_DATOS
        if str(fila.get("alerta_internet") or "").startswith("LOGIN DEL EQUIPO ABIERTO"):
            return CRITICO
        if (fila.get("alerta_internet") or fila.get("no_concluyente")
                or fila.get("ip_de_esta_red")
                or fila.get("cve_afectado") or fila.get("cve_posible")):
            return AVISO
        return BIEN
    if fila.get("origen") == "serie":
        if fila.get("en_linea") != "en_linea" or fila.get("p2pwn") in ("", None, "sin veredicto"):
            return SIN_DATOS
        return AVISO if fila.get("cve_afectado") or fila.get("cve_posible") else BIEN
    if fila.get("cve_afectado") or fila.get("cve_posible") or not fila.get("firmware"):
        return AVISO
    return BIEN


def resumen(filas):
    """{"total", "critico", "aviso", "bien", "sin_datos"} para los recuadros de arriba."""
    cuenta = {"total": len(filas), CRITICO: 0, AVISO: 0, BIEN: 0, SIN_DATOS: 0}
    for f in filas:
        cuenta[nivel(f)] += 1
    return cuenta


def fila_de_serial(r):
    """Un resultado de netsd.comprobar_seriales_nube con la forma de las filas de la red."""
    fila = {"ip": "", "serial": r.get("sn", ""), "modelo": "", "firmware": "",
            "origen": "serie", "en_linea": r.get("estado", ""), "nube": r.get("nube", ""),
            "detalle": r.get("detalle", ""), "p2pwn": r.get("p2pwn", ""),
            "rtsp_sin_clave": r.get("rtsp_sin_clave", ""), "telnet": r.get("telnet", ""),
            "p2pwn_aviso": r.get("p2pwn_aviso", ""),
            "cve_afectado": [], "cve_posible": []}
    sumar_datos_web(fila, r)
    return fila


def sumar_datos_web(fila, r):
    """Lo que la web del equipo dio sin contraseña por el túnel P2P (modelo, firmware,
    IP interna, MAC, hora; ver netsd._datos_web_sin_clave) pasa a la fila, sin pisar lo
    que ya se sabía (p. ej. por el broadcast). Con firmware, se calculan sus CVE."""
    if r.get("ip_publica"):
        fila["ip_publica_p2p"] = r["ip_publica"]
    web = r.get("datos_web") or {}
    if not web:
        return fila
    for clave, origen in (("modelo", "modelo"), ("firmware", "firmware"), ("mac", "mac"),
                          ("ip_interna", "ip_interna")):
        if web.get(origen) and not fila.get(clave):
            fila[clave] = web[origen]
    for clave in ("info_sin_clave", "desfase_hora", "puerto_web_externo"):
        if clave in web:
            fila[clave] = web[clave]
    if fila.get("firmware") and not (fila.get("cve_afectado") or fila.get("cve_posible")):
        cves = _ns().vulnerabilidades_de(fila.get("modelo"), fila["firmware"])
        fila["cve_afectado"] = [c for c in cves if c["estado"] == "afectado"]
        fila["cve_posible"] = [c for c in cves if c["estado"] == "posible"]
    return fila


def _fila_broadcast(sn, e):
    firmware = str(e.get("firmware") or "").strip()
    return {"ip": str(e.get("ip_lan") or e.get("destino") or "").strip(), "serial": sn,
            "modelo": str(e.get("modelo") or "").strip(),
            "firmware": "" if firmware in ("N/D", "") else firmware,
            "estado_init": e.get("estado_init") or "", "mac": e.get("mac") or "",
            "puerto_http": e.get("puerto") or "80", "origen": "broadcast"}


def _red_de_este_pc(preguntar):
    ip = _ns().DahuaNetSDKManager._obtener_ip_local()
    if ip:
        red = ipaddress.ip_network(f"{ip}/24", strict=False)
        print(f"[i] Este PC tiene la IP {ip}: la red a revisar es {red}.")
        return red
    texto = preguntar("No detecto la IP de este PC. Segmento de red (ej. 192.168.1.0/24): ")
    try:
        return ipaddress.ip_network(texto.strip(), strict=False)
    except ValueError:
        print("[-] Segmento no válido.")
        return None


def buscar_broadcast(sdk_manager, pasadas=2, buscar_una=None):
    """El broadcast del NetSDK (el de "Buscar en mi red", ~4 s), repetido: visto
    real 25/11/2026, un XVR no contestó a la primera búsqueda y sí a la segunda.
    Junta lo de todas las pasadas sin repetir. Devuelve [(serial, info)]."""
    if not sdk_manager:
        return []
    buscar_una = buscar_una or (lambda: _ns()._equipos_de_mi_red(sdk_manager, "portable"))
    vistos = {}
    for n in range(pasadas):
        if n:
            print(f"[i] Pasada {n + 1} de {pasadas} del broadcast (a veces un equipo no "
                  f"contesta a la primera)...")
        for sn, e in buscar_una() or []:
            vistos.setdefault(sn, (sn, e))
    return list(vistos.values())


def _ip_en_red(ip, red):
    try:
        return ipaddress.ip_address(str(ip).strip()) in red
    except ValueError:
        return False


def redes_sugeridas(ips, excepto=None):
    """Las redes /24 de las IP que contestaron al broadcast fuera de la red
    autorizada (visto real 11/12/2026: el PC en una red y los equipos en otra
    del mismo cable), sin repetir y sin 'excepto'. Solo IPv4 privadas: es para
    proponer otra red del mismo cable, nunca una pública."""
    redes = []
    for ip in ips:
        try:
            dir_ip = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            continue
        if dir_ip.version != 4 or not dir_ip.is_private or dir_ip.is_loopback:
            continue
        red = ipaddress.ip_network(f"{dir_ip}/24", strict=False)
        if red != excepto and red not in redes:
            redes.append(red)
    return redes


def revisar_red(red, autorizacion, buscar=None, buscar_web=False, comprobar_nube=True,
                sondear=None, nube=None, sdk_manager=None, fuera_de_red=None):
    """Lo que se mira de la red local, sin preguntar nada (lo usan el menú de
    texto y la ventana). Sin una autorización válida para esa red no hace nada
    (movimiento_lateral.SinAutorizacion). Devuelve la lista de equipos (dicts),
    ordenada por IP; vacía si no apareció ninguno. En 'fuera_de_red' (una lista)
    deja las IP que contestaron al broadcast fuera de 'red', sin tocarlas, para
    proponer su red (redes_sugeridas)."""
    ns = _ns()
    import movimiento_lateral as ml
    ml.comprobar_autorizacion(autorizacion, red)
    sondear = sondear or ns.sondear_dahua_sin_clave
    nube = nube or ns.comprobar_seriales_nube
    if buscar is None:
        def buscar():
            return buscar_broadcast(sdk_manager)
    filas = {}
    fuera = []
    for sn, e in buscar() or []:
        f = _fila_broadcast(sn, e)
        if not f["ip"]:
            continue
        # El broadcast llega a todo el cable, también a equipos con IP de otra red: esos
        # no están en la autorización y no se tocan (ni web, ni RTSP, ni la nube).
        if not _ip_en_red(f["ip"], red):
            fuera.append(f"{f['ip']} ({sn})")
            if fuera_de_red is not None:
                fuera_de_red.append(f["ip"])
            continue
        filas[f["ip"]] = f
    if fuera:
        print(f"[!] {len(fuera)} equipo(s) contestaron al broadcast con una IP fuera de {red}: "
              f"no se revisan porque no están en la autorización: {', '.join(fuera)}")
        ns.log.info("Portable: fuera de la red autorizada %s, sin revisar: %s", red,
                    ", ".join(fuera))
    sondeos = {}
    if buscar_web and red.num_addresses <= 1024:
        ml.comprobar_autorizacion(autorizacion, red)
        print(f"[i] Buscando equipos Dahua por la web en {red} (1-2 min)...")
        encontrados, _fallidos = ns._escanear_paralelo(
            [str(ip) for ip in red.hosts()], sondear, max_hilos=30)
        for r in encontrados:
            sondeos[r["ip"]] = r
    faltan = [ip for ip in filas if ip not in sondeos]
    if faltan:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(faltan))) as h:
            def _sondear(ip):
                puerto = str(filas[ip].get("puerto_http") or "")
                return sondear(ip, int(puerto) if puerto.isdigit() else 80)
            for ip, r in zip(faltan, h.map(_sondear, faltan)):
                if r:
                    sondeos[ip] = r
    for ip, r in sondeos.items():
        f = filas.setdefault(ip, {"ip": ip, "serial": r.get("serial") or "", "modelo": "",
                                  "firmware": "", "estado_init": "", "mac": "",
                                  "origen": "web"})
        f.update(web=r.get("web") or "", tcp_37777=bool(r.get("tcp_37777")),
                 rtsp=r.get("rtsp") or "")
        f["serial"] = f["serial"] or r.get("serial") or ""
    for f in filas.values():
        cves = ns.vulnerabilidades_de(f["modelo"], f["firmware"]) if f["firmware"] else []
        f["cve_afectado"] = [c for c in cves if c["estado"] == "afectado"]
        f["cve_posible"] = [c for c in cves if c["estado"] == "posible"]
    seriales = sorted({f["serial"] for f in filas.values() if f.get("serial")})
    if seriales and comprobar_nube:
        por_sn = {r["sn"]: r for r in (nube(seriales) or [])}
        for f in filas.values():
            r = por_sn.get(f.get("serial"))
            if r:
                f.update(en_linea=r.get("estado", ""), nube=r.get("nube", ""),
                         p2pwn=r.get("p2pwn", ""), rtsp_sin_clave=r.get("rtsp_sin_clave", ""),
                         telnet=r.get("telnet", ""))
                sumar_datos_web(f, r)
    return sorted(filas.values(), key=lambda f: ipaddress.ip_address(f["ip"]))


def verificar_red_local(sdk_manager, preguntar=None, red=None, buscar=None, sondear=None,
                        nube=None, ahora=None):
    """Opción 3 del menú de texto del portable. Devuelve (filas, ruta_csv) o None
    si no se revisó."""
    ns = _ns()
    import movimiento_lateral as ml
    preguntar = preguntar or ns._entrada
    red = red or _red_de_este_pc(preguntar)
    if red is None:
        return None
    tecnico = preguntar("Nombre del técnico (para el registro): ").strip()
    cliente = preguntar("Cliente (Enter = sin nombre): ").strip() or None
    autorizacion = ml.pedir_autorizacion(red, cliente, tecnico, preguntar, ahora=ahora)
    if autorizacion is None:
        print("[i] Sin autorización no se revisa la red.")
        return None
    ns.log.info("Portable: red %s autorizada por %s (%s) a las %s", red, tecnico or "—",
                cliente or "—", autorizacion["fecha"])
    buscar_web = red.num_addresses <= 1024 and preguntar(
        f"¿Buscar también por la web en todo {red} (equipos que no contestan al "
        f"broadcast, p. ej. de otra subred; más lento, 1-2 min) (s/N)? "
    ).strip().lower() in ("s", "si", "sí")
    comprobar_nube = preguntar(
        "¿Comprobar por la nube de Dahua si los equipos abren el P2P sin contraseña "
        "(necesita Internet) (S/n)? ").strip().lower() not in ("n", "no")
    fuera = []
    lista = revisar_red(red, autorizacion, buscar, buscar_web, comprobar_nube, sondear, nube,
                        sdk_manager, fuera_de_red=fuera)
    resultado = _mostrar_y_guardar_red(lista, red, autorizacion, ahora)
    for otra in redes_sugeridas(fuera, red):
        # Los equipos están en otra red del mismo cable: se propone esa, con su propio
        # AUTORIZO (la autorización es por red) (pedido 11/12/2026).
        print(f"\n[i] Hay equipos Dahua en {otra}, fuera de la red que autorizaste ({red}).")
        otra_aut = ml.pedir_autorizacion(otra, cliente, tecnico, preguntar, ahora=ahora)
        if otra_aut is None:
            print(f"[i] Sin autorización no se revisa {otra}.")
            continue
        ns.log.info("Portable: red %s autorizada por %s (%s) a las %s (propuesta: equipos "
                    "fuera de %s)", otra, tecnico or "—", cliente or "—", otra_aut["fecha"], red)
        mas = revisar_red(otra, otra_aut, buscar, False, comprobar_nube, sondear, nube,
                          sdk_manager)
        resultado = _mostrar_y_guardar_red(mas, otra, otra_aut, ahora) or resultado
    return resultado


def _mostrar_y_guardar_red(lista, red, autorizacion, ahora=None):
    """Imprime los equipos de una red revisada y guarda su CSV. (lista, ruta) o None."""
    if not lista:
        print("[-] No apareció ningún equipo Dahua en esta red.")
        return None
    print(f"\n[✔] {len(lista)} equipo(s) en {red}:\n")
    for f in lista:
        print(f"  {f['ip']:<16} {f.get('serial') or '—':<20} {f.get('modelo') or '—':<22} "
              f"{f.get('firmware') or 'firmware ?'}")
        for h in hallazgos(f) or ["Nada que avisar con lo que se ve sin contraseña"]:
            print(f"      - {h}")
    print("\n    Sin contraseña no se ven los usuarios de fábrica ni las contraseñas débiles:")
    print("    para eso, la opción 4 (auditoría completa con usuario y contraseña).")
    ruta = guardar_csv_red(lista, autorizacion, ahora)
    if ruta:
        print(f"[OK] Guardado: {ruta}")
    return lista, ruta


def guardar_csv_red(filas, autorizacion, ahora=None):
    ns = _ns()
    ahora = ahora or datetime.now()
    try:
        os.makedirs(ns._carpeta_reportes(), exist_ok=True)
        ruta = ns._carpeta_reportes(f"verificacion_red_{ahora:%Y%m%d_%H%M%S}.csv")
        with open(ruta, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh, delimiter=";")
            w.writerow(["ip", "numero_serie", "modelo", "firmware", "estado_inicializacion",
                        "mac", "web", "puerto_37777", "rtsp", "cve_afectan", "cve_kev",
                        "cve_posibles", "p2p_en_linea", "nube", "p2pwn", "video_sin_clave",
                        "telnet", "hallazgos", "red_autorizada", "autorizado_por",
                        "cliente", "fecha_autorizacion", "consultado"])
            for f in filas:
                af = f.get("cve_afectado") or []
                # Lo que contestan los equipos (modelo, RTSP...) no es de fiar: sin fórmulas.
                w.writerow([ns.celda_csv(v) for v in [f["ip"], f.get("serial", ""), f.get("modelo", ""),
                            f.get("firmware", ""), f.get("estado_init", ""), f.get("mac", ""),
                            f.get("web", ""), "abierto" if f.get("tcp_37777") else "",
                            f.get("rtsp", ""), " ".join(c["cve"] for c in af),
                            " ".join(c["cve"] for c in af if c.get("kev")),
                            " ".join(c["cve"] for c in f.get("cve_posible") or []),
                            f.get("en_linea", ""), f.get("nube", ""), f.get("p2pwn", ""),
                            f.get("rtsp_sin_clave", ""), f.get("telnet", ""),
                            " | ".join(hallazgos(f)), autorizacion.get("red", ""),
                            autorizacion.get("tecnico") or "", autorizacion.get("cliente") or "",
                            autorizacion.get("fecha", ""), f"{ahora:%Y-%m-%d %H:%M:%S}"]])
        return ruta
    except OSError as e:
        print(f"[-] No se pudo guardar el CSV: {e}")
        return None


AVISO_SERIALES = ("Por número de serie se abre el túnel P2P hacia cada equipo, esté donde "
                  "esté, y a los que lo abren sin contraseña se les mira el video y el Telnet. "
                  "Solo con permiso del dueño de esos equipos.")


def autorizar_seriales(seriales, cliente, tecnico, respuesta, ahora=None):
    """La autorización de «Por número de serie»: hace falta el técnico y escribir
    AUTORIZO (en mayúsculas, como en la red local). Devuelve el registro o None."""
    if not idioma.es_autorizo(respuesta) or not (tecnico or "").strip():   # o AUTHORIZE
        return None
    ahora = ahora or datetime.now()
    return {"seriales": list(seriales), "cliente": cliente, "tecnico": tecnico.strip(),
            "fecha": f"{ahora:%Y-%m-%d %H:%M:%S}", "t": ahora.timestamp(),
            "texto": "El técnico confirma tener permiso del dueño de estos equipos para "
                     "comprobarlos por P2P."}


def comprobar_seriales_autorizados(seriales, autorizacion, nube=None):
    """comprobar_seriales_nube, solo con una autorización que cubra esos seriales.
    PermissionError si no la hay."""
    if not autorizacion or not set(seriales) <= set(autorizacion.get("seriales") or []):
        raise PermissionError("sin autorización para comprobar esos números de serie")
    _ns().log.info("Portable: números de serie %s autorizados por %s (%s) a las %s",
                   ", ".join(seriales), autorizacion["tecnico"],
                   autorizacion.get("cliente") or "—", autorizacion["fecha"])
    return (nube or _ns().comprobar_seriales_nube)(seriales)


def aviso_pruebas_seguidas(seriales):
    """Texto para avisar antes de probar números de serie ya probados varias veces hace
    poco (netsd.pruebas_p2p_recientes), o "" si no hace falta. Visto real 11/12/2026:
    con pruebas seguidas los equipos acaban contestando «exige contraseña» un rato."""
    ns = _ns()
    seguidas = {s: n for s, n in ns.pruebas_p2p_recientes(seriales).items() if n >= 2}
    if not seguidas:
        return ""
    lista = ", ".join(f"{s} ({n} veces)" for s, n in seguidas.items())
    return (f"Ya probado(s) en los últimos {ns._MINUTOS_PRUEBAS_SEGUIDAS} minutos: {lista}. "
            "Con pruebas seguidas los equipos pueden contestar «exige contraseña» un rato "
            "aunque sean vulnerables, y el resultado no sería fiable. Mejor esperar unos "
            "minutos.")


def verificar_seriales(preguntar=None, nube=None, ahora=None):
    """Opción 1 del portable: la opción 18 sobre los números de serie que se
    escriban (o un .txt/.csv/.xlsx), con AUTORIZO y guardando siempre el CSV."""
    ns = _ns()
    preguntar = preguntar or ns._entrada
    print("Escribe uno o varios números de serie (separados por espacios o comas),")
    print("o arrastra aquí un .txt/.csv/.xlsx con la lista.")
    seriales = ns._seriales_de_texto(preguntar("Número(s) de serie: "))
    if not seriales:
        print("[!] No reconozco ningún número de serie (letras y números, 8 a 24 caracteres).")
        return None
    tecnico = preguntar("Nombre del técnico (para el registro): ").strip()
    cliente = preguntar("Cliente (Enter = sin nombre): ").strip() or None
    print(f"\n[?] {AVISO_SERIALES}")
    autorizacion = autorizar_seriales(seriales, cliente, tecnico, preguntar(
        "    Si tienes ese permiso, escribe AUTORIZO (Enter = no): "), ahora)
    if autorizacion is None:
        print("[i] Sin autorización (y sin el nombre del técnico) no se comprueba nada.")
        return None
    aviso = aviso_pruebas_seguidas(seriales)
    if aviso:
        print(f"\n[!] {aviso}")
        if preguntar("    ¿Probar igualmente (s/n, por defecto n)? ").strip().lower() != "s":
            return None
    resultados = comprobar_seriales_autorizados(seriales, autorizacion, nube)
    if resultados is None:
        return None
    ns._mostrar_seriales_nube(resultados, guardar=True, autorizacion=autorizacion)
    return resultados


# ---------------------------------------------------------------------------
# Por IP (pedido 10/12/2026): una IP pública, una de la red local o un dominio (DDNS),
# sin contraseña. Lo que se ve desde fuera: qué puertos responden y quién contesta en
# ellos, si es un Dahua (y su serie, por la web), video sin clave, Telnet y, con la
# serie, el P2P sin contraseña. En la red local, además, modelo y firmware por el
# broadcast (y con eso, las CVE). Sin contraseña no hay firmware de una IP pública.
# ---------------------------------------------------------------------------
# Lo que se prueba siempre: los puertos de fábrica del propio equipo y el que se escriba.
# Los ~100 típicos de una IP pública, solo si se pide con permiso para toda la IP
# (decisión 10/12/2026: detrás del router puede haber otros aparatos; visto real
# 31/10/2026: un 5004 publicado solo apareció con la lista de típicos).
PUERTOS_POR_IP = {80: "HTTP", 443: "HTTPS", 8080: "HTTP", 554: "RTSP", 37777: "NetSDK",
                  37778: "NetSDK TLS", 23: "Telnet", 22: "SSH"}
MAX_IPS = 32

AVISO_IP = ("Por IP se prueba desde este PC qué puertos del equipo responden y quién "
            "contesta en ellos (sin probar contraseñas ni cambiar nada) y, si se sabe su número "
            "de serie, si abre el P2P sin contraseña. Solo con permiso del dueño de esos equipos.")
AVISO_IP_TIPICOS = ("Además se prueban los ~100 puertos típicos de las IP públicas: detrás del "
                    "router puede haber otros aparatos del cliente, así que el permiso tiene que "
                    "cubrir toda esa IP, no solo el grabador.")


def aviso_ip(tipicos=False):
    return AVISO_IP + (" " + AVISO_IP_TIPICOS if tipicos else "")


def objetivos_ip_de_texto(texto):
    """IPs o dominios escritos (separados por comas, espacios o líneas), cada uno con
    ':puerto' si no es el de fábrica. Devuelve ([(host, puerto o None)], [no entendidos]).
    Sin repetir; como mucho MAX_IPS."""
    objetivos, malos = [], []
    for trozo in re.split(r"[\s,;]+", texto or ""):
        trozo = trozo.strip().strip('"').strip("'")
        if not trozo:
            continue
        m = re.fullmatch(r"([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)(?::(\d{1,5}))?", trozo)
        puerto = int(m.group(2)) if m and m.group(2) else None
        if not m or (puerto is not None and not 0 < puerto < 65536) or \
                not _host_valido(m.group(1)):
            malos.append(trozo)
            continue
        objetivo = (m.group(1).lower(), puerto)
        if objetivo not in objetivos:
            objetivos.append(objetivo)
    return objetivos[:MAX_IPS], malos


def _host_valido(host):
    """Un dominio, o una IP a la que tiene sentido conectarse (no 0.0.0.0, ni
    multicast, ni la de difusión)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        # Cuatro números con puntos que no son una IP (300.1.1.1) no son un dominio.
        return not re.fullmatch(r"[\d.]+", host)
    return not (ip.is_unspecified or ip.is_multicast or ip.is_reserved
                or str(ip) == "255.255.255.255")


def resolver_host(host):
    """La IP (v4) de un dominio; la misma si ya es una IP. ValueError si no se resuelve."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        return socket.gethostbyname(host)
    except OSError as e:
        raise ValueError(f"no se pudo resolver {host} ({e})") from e


def es_ip_publica(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def autorizar_ips(hosts, cliente, tecnico, respuesta, ahora=None, tipicos=False):
    """La autorización de «Por IP»: el técnico y AUTORIZO, como en las otras dos.
    Cubre solo esas IPs o dominios y, con 'tipicos', también los ~100 puertos típicos de
    las que sean públicas (toda la IP, no solo el equipo). Devuelve el registro o None."""
    if not idioma.es_autorizo(respuesta) or not (tecnico or "").strip() or not hosts:
        return None
    ahora = ahora or datetime.now()
    return {"objetivos": [str(h).lower() for h in hosts], "cliente": cliente,
            "tecnico": tecnico.strip(), "fecha": f"{ahora:%Y-%m-%d %H:%M:%S}",
            "t": ahora.timestamp(), "tipicos": bool(tipicos),
            "texto": "El técnico confirma tener permiso del dueño de estos equipos para "
                     "comprobarlos por su IP" + (" y para probar los puertos típicos de "
                                                  "toda la IP pública." if tipicos else ".")}


def comprobar_autorizacion_ip(autorizacion, host):
    """PermissionError si la autorización no cubre ese equipo o ya caducó (la misma
    validez que la de la red local)."""
    import movimiento_lateral as ml
    if not autorizacion or str(host).lower() not in (autorizacion.get("objetivos") or []):
        raise PermissionError(f"sin autorización para comprobar {host}")
    if time.time() - float(autorizacion.get("t", 0)) > ml.VALIDEZ_AUTORIZACION:
        raise PermissionError("la autorización caducó: vuelve a darla")


def _puertos_de_texto(texto):
    """Del texto de netsd._probar_puertos_ip_publica: ({puerto: lo que contesta},
    [no concluyentes])."""
    abiertos, dudosos = {}, []
    for parte in (texto or "").split(" | "):
        if parte.startswith("ABIERTOS DESDE INTERNET"):
            for item in re.split(r",\s*(?=\d+ \()", parte.split(": ", 1)[1]):
                m = re.match(r"(\d+) \((.*)\)$", item.strip())
                if m:
                    abiertos[int(m.group(1))] = m.group(2)
        elif parte.startswith("no concluyente: "):
            dudosos = [x.strip() for x in re.split(r",\s*(?=\d+ \()",
                                                   parte[len("no concluyente: "):])]
    return abiertos, dudosos


def _serie_del_certificado(descripcion):
    """Números de serie de Dahua en el certificado que describe _identificar_servicio_web
    («certificado 'None, ZZ0A000PAJ00001'»): letras y cifras, 13 a 20, con las dos."""
    m = re.search(r"certificado '([^']*)'", descripcion or "")
    if not m:
        return []
    return [p for p in re.findall(r"\b[A-Z0-9]{13,20}\b", m.group(1))
            if re.search(r"\d", p) and re.search(r"[A-Z]", p)
            and not re.fullmatch(r"[0-9A-F]{16}", p)]


def _resumir_sin_respuesta(texto):
    """La lista larga de puertos sin respuesta, en un número (como el informe del Auditor)."""
    partes = []
    for parte in (texto or "").split(" | "):
        if parte.startswith("sin respuesta: ") and parte.count(",") >= 12:
            parte = f"sin respuesta: los otros {parte.count(',') + 1} puertos probados"
        partes.append(parte)
    return " | ".join(partes)


def _texto_puertos_local(texto):
    """En una IP de la red local no es «desde internet»."""
    return (texto.replace("ABIERTOS DESDE INTERNET en", "Abiertos en")
            .replace("Ningún puerto responde desde internet en", "Ningún puerto responde en"))


def _broadcast_por_ip(buscar):
    """{ip: (serial, info)} de lo que contestó al broadcast."""
    por_ip = {}
    for sn, e in buscar() or []:
        ip = str(e.get("ip_lan") or e.get("destino") or "").strip()
        if ip:
            por_ip.setdefault(ip, (sn, e))
    return por_ip


def ip_publica_de_esta_red():
    """La IP pública con la que sale a Internet este PC (netsd._ip_publica_del_pc, una
    consulta por sesión), o None."""
    try:
        return _ns()._ip_publica_del_pc()
    except Exception:
        return None


def ips_de_esta_red(hosts):
    """Las de 'hosts' que son la IP pública de la red desde la que se comprueba (pedido
    11/12/2026: desde la red local, «Revisar su IP pública» probaba la del propio router
    desde dentro). Solo pregunta la IP del PC si hay alguna IP pública."""
    publicas = []
    for h in hosts:
        try:
            ip = resolver_host(h)
        except Exception:
            continue
        if es_ip_publica(ip):
            publicas.append((h, ip))
    propia = ip_publica_de_esta_red() if publicas else None
    return [h for h, ip in publicas if propia and ip == propia]


def texto_ip_de_esta_red(lista):
    """El aviso de ips_de_esta_red. Desde dentro de la red, el router contesta él mismo
    a su IP pública («NAT loopback»): no es lo que ve alguien desde Internet."""
    return (f"{', '.join(lista)}: es la IP pública de la misma red en la que está este PC. "
            "Comprobarla desde aquí es como mirar desde dentro de casa si la puerta de la calle "
            "está abierta: contesta el router de esta red por dentro, no lo que vería alguien "
            "desde Internet. Puede salir todo cerrado aunque esté abierto, o abierta la página "
            "del router en lugar de la del equipo. Para saber cómo se ve de verdad, repite la "
            "comprobación desde otra conexión, por ejemplo conectando este PC a los datos del "
            "móvil.")


def revisar_ip(host, puerto, autorizacion, comprobar_nube=True, probar=None, sondear=None,
               rtsp=None, nube=None, broadcast=None):
    """Lo que se ve de un equipo por su IP, sin contraseña (lo usan el menú de texto y la
    ventana). Sin una autorización que cubra 'host' no hace nada (PermissionError).
    'broadcast': {ip: (serial, info)} de la red local, si se buscó. Devuelve la fila."""
    ns = _ns()
    comprobar_autorizacion_ip(autorizacion, host)
    probar = probar or (lambda ip, puertos: ns._probar_puertos_ip_publica(
        ip, puertos, max_hilos=32))
    sondear = sondear or ns.sondear_dahua_sin_clave
    rtsp = rtsp or ns._verificar_rtsp_sin_auth
    nube = nube or ns.comprobar_seriales_nube
    ip = resolver_host(host)
    publica = es_ip_publica(ip)
    fila = {"ip": ip, "host": host if host != ip else "", "origen": "ip",
            "ip_publica": publica, "puerto_pedido": puerto, "serial": "", "modelo": "",
            "firmware": "", "estado_init": "", "mac": "", "cve_afectado": [],
            "cve_posible": [],
            "ip_de_esta_red": bool(publica and ip == ip_publica_de_esta_red())}
    puertos = dict(PUERTOS_POR_IP)
    if puerto:
        puertos.setdefault(puerto, "pedido")
    tipicos = publica and bool(autorizacion.get("tipicos"))
    if tipicos:
        for p in ns._PUERTOS_TIPICOS:
            puertos.setdefault(p, "típico")
    print(f"[i] {host}{f' ({ip})' if fila['host'] else ''}: probando {len(puertos)} puerto(s) "
          f"{'desde internet (IP pública)' if publica else '(IP de red local)'}...")
    texto = probar(ip, puertos)
    abiertos, dudosos = _puertos_de_texto(texto)
    resumen = _resumir_sin_respuesta(texto if publica else _texto_puertos_local(texto))
    if publica and not tipicos:
        resumen += " | " + ns.NOTA_SIN_TIPICOS
    fila.update(puertos=resumen, puertos_tipicos=tipicos,
                puertos_abiertos=abiertos, no_concluyente=dudosos,
                responde=bool(abiertos or dudosos), tcp_37777=37777 in abiertos)
    # Lo grave en una IP pública: el propio acceso del equipo (NetSDK o su web) abierto
    # en internet, cualquiera puede probar contraseñas.
    fila["alerta_internet"] = (ns._evaluar_puertos_abiertos_internet(texto) or "") \
        if publica and abiertos else ""
    # La web sin contraseña: el «Login to <serie>» del 401 de Dahua. Primero el puerto
    # que se escribió, luego los web de siempre, también HTTPS (visto real 10/12/2026:
    # un grabador con la web solo en el 443).
    web = [p for p in dict.fromkeys([puerto, 80, 8080, 443, 8443]) if p and p in abiertos
           and "NetSDK" not in abiertos[p]]
    for p in web:
        r = sondear(ip, p)
        if r:
            fila.update(web=f"{p}: {r.get('realm') or r.get('web') or ''}".strip(),
                        es_dahua=r.get("veredicto") or "", serial=r.get("serial") or "")
            if r.get("serial") or r.get("veredicto") == "Dahua":
                break
    # Si el 401 no dio la serie, la del certificado HTTPS de fábrica (su CN es la serie,
    # visto real 10/12/2026: «certificado 'None, ZZ0A000PAJ00001'»).
    if not fila["serial"]:
        fila["serial"] = next((s for d in abiertos.values() for s in _serie_del_certificado(d)),
                              "")
    if not fila.get("es_dahua"):
        if any("grabador Dahua" in d for d in abiertos.values()):
            fila["es_dahua"] = "Dahua (su web)"
        elif any("Dahua" in d for d in abiertos.values()) or 37777 in abiertos:
            fila["es_dahua"] = "Probable Dahua" + (" (37777 abierto)" if 37777 in abiertos
                                                   else "")
    # Para la auditoría completa: el 37777 si responde; si no, el puerto que se escribió.
    fila["puerto_netsdk"] = 37777 if 37777 in abiertos or not puerto else puerto
    # En la red local, modelo y firmware por el broadcast (si contestó esa IP).
    if broadcast and ip in broadcast:
        sn, e = broadcast[ip]
        firmware = str(e.get("firmware") or "").strip()
        fila.update(serial=fila["serial"] or sn, modelo=str(e.get("modelo") or "").strip(),
                    firmware="" if firmware in ("N/D", "") else firmware,
                    estado_init=e.get("estado_init") or "", mac=e.get("mac") or "",
                    es_dahua=fila.get("es_dahua") or "Dahua (broadcast)", responde=True)
    if fila["firmware"]:
        cves = ns.vulnerabilidades_de(fila["modelo"], fila["firmware"])
        fila["cve_afectado"] = [c for c in cves if c["estado"] == "afectado"]
        fila["cve_posible"] = [c for c in cves if c["estado"] == "posible"]
    if 554 in abiertos:
        fila["rtsp_sin_clave"] = "SÍ" if str(rtsp(ip) or "").startswith(
            "RTSP RESPONDE SIN PEDIR") else "no"
    fila["telnet"] = "ABIERTO" if 23 in abiertos else "cerrado"
    if fila["serial"] and comprobar_nube:
        r = next(iter(nube([fila["serial"]]) or []), None)
        if r:
            fila.update(en_linea=r.get("estado", ""), nube=r.get("nube", ""),
                        p2pwn=r.get("p2pwn", ""))
            # Lo peor de lo visto por la IP y por el túnel P2P.
            if r.get("rtsp_sin_clave") == "SÍ":
                fila["rtsp_sin_clave"] = "SÍ"
            if r.get("telnet") == "ABIERTO":
                fila["telnet"] = "ABIERTO"
            # Por IP pública no hay firmware sin contraseña; por el túnel, a veces sí.
            sumar_datos_web(fila, r)
    return fila


def revisar_ips(objetivos, autorizacion, comprobar_nube=True, sdk_manager=None, buscar=None,
                **pruebas):
    """revisar_ip de cada (host, puerto). Si hay alguna IP de red local y el NetSDK, una
    búsqueda por broadcast para su modelo y firmware. Un equipo que falla (p. ej. el
    dominio no se resuelve) sale como fila sin respuesta, con el motivo."""
    for host, _p in objetivos:   # antes de tocar nada: todos autorizados
        comprobar_autorizacion_ip(autorizacion, host)
    broadcast = None
    if buscar is None and sdk_manager:
        def buscar():
            return buscar_broadcast(sdk_manager)
    filas = []
    for host, puerto in objetivos:
        try:
            if broadcast is None and buscar and not es_ip_publica(resolver_host(host)):
                print("[i] Buscando por broadcast el modelo y el firmware de los equipos de "
                      "la red local...")
                broadcast = _broadcast_por_ip(buscar)
            filas.append(revisar_ip(host, puerto, autorizacion, comprobar_nube,
                                    broadcast=broadcast, **pruebas))
        except PermissionError:
            raise
        except Exception as e:
            _ns().log.info("Por IP: no se pudo revisar %s", host, exc_info=True)
            print(f"[-] {host}: {e}")
            filas.append({"ip": "", "host": host, "origen": "ip", "responde": False,
                          "detalle": str(e), "serial": "", "modelo": "", "firmware": "",
                          "cve_afectado": [], "cve_posible": []})
    return filas


def _hallazgos_ip(fila):
    salida = []
    if fila.get("ip_de_esta_red"):
        salida.append("Resultado NO FIABLE (no es un fallo del equipo): "
                      + texto_ip_de_esta_red([fila.get("host") or fila["ip"]]))
    if not fila.get("responde"):
        salida.append(f"No se pudo comprobar: {fila['detalle']}" if fila.get("detalle") else
                      "No responde en ninguno de los puertos probados (apagado, filtrado o "
                      "IP equivocada)")
        return salida
    if fila.get("alerta_internet"):
        salida.append(fila["alerta_internet"])
    if fila.get("no_concluyente") and not fila.get("ip_publica"):
        # En la red local no hay proxy por medio: el equipo aceptó y no contestó.
        salida.append("Sin poder confirmar " + ", ".join(fila["no_concluyente"])
                      + ": el equipo acepta la conexión pero no contesta (ocupado o servicio "
                        "colgado; repetir en unos minutos)")
    elif fila.get("no_concluyente"):
        salida.append("Sin poder confirmar " + ", ".join(fila["no_concluyente"])
                      + ": contesta un proxy o filtro de esta red, no el equipo (repetir desde "
                        "otra conexión, p. ej. los datos del móvil)")
    if not fila.get("es_dahua"):
        salida.append("No parece un equipo Dahua (no contesta como Dahua en la web ni en "
                      "el 37777)")
    return salida


def hallazgos(fila):
    """Lista de textos con lo que se encontró en un equipo (red local, serie o IP)."""
    salida = []
    if "SIN INICIALIZAR" in str(fila.get("estado_init") or "").upper():
        salida.append("SIN INICIALIZAR: cualquiera en la red puede ponerle la contraseña "
                      "y quedárselo")
    afectados = fila.get("cve_afectado") or []
    posibles = fila.get("cve_posible") or []
    if afectados:
        kev = sum(1 for c in afectados if c.get("kev"))
        salida.append(f"{len(afectados)} CVE que le afectan"
                      + (f" ({kev} explotada{'s' if kev > 1 else ''} activamente, CISA KEV)"
                         if kev else "")
                      + ": " + ", ".join(c["cve"] for c in afectados[:6])
                      + (" ..." if len(afectados) > 6 else ""))
    if posibles:
        salida.append(f"{len(posibles)} CVE posibles ("
                      + ("su ficha no dice hasta qué versión afecta"
                         if _ns()._fecha_build(fila.get("firmware")) else
                         "no se pudo fechar el firmware") + "): "
                      + ", ".join(c["cve"] for c in posibles[:4])
                      + (" ..." if len(posibles) > 4 else ""))
    if fila.get("p2pwn") == "VULNERABLE":
        salida.append("Abre el P2P SIN CONTRASEÑA (p2pwn): con el número de serie se llega "
                      "a él desde Internet")
    if fila.get("p2pwn_aviso"):
        salida.append(fila["p2pwn_aviso"])
    if fila.get("rtsp_sin_clave") == "SÍ":
        salida.append("Da el VIDEO SIN CONTRASEÑA (RTSP)")
    if fila.get("telnet") == "ABIERTO":
        salida.append("TELNET ABIERTO (servicio de mantenimiento de fábrica)")
    if fila.get("info_sin_clave"):
        salida.append("Su web entrega SIN CONTRASEÑA su modelo, firmware y red interna "
                      "(cualquiera sabe qué fallos tiene sin entrar)")
    if abs(fila.get("desfase_hora") or 0) > _ns()._DESFASE_HORA_AVISO:
        salida.append(_ns()._texto_desfase(fila["desfase_hora"]))
    if fila.get("origen") == "ip":
        return salida + _hallazgos_ip(fila)
    if fila.get("origen") == "serie":
        # Por número de serie no se sabe el firmware: no es un aviso, es lo normal.
        if fila.get("en_linea") and fila["en_linea"] != "en_linea":
            salida.append(f"No se pudo comprobar: {fila.get('detalle') or 'fuera de línea'}")
        elif fila.get("p2pwn") == "sin veredicto":
            salida.append("Sin veredicto del P2P (el túnel no respondió a tiempo): repetir")
    elif not fila.get("firmware"):
        salida.append("Sin firmware (no contestó al broadcast): para las CVE, la opción 4 "
                      "con usuario y contraseña")
    return salida


def guardar_csv_ip(filas, autorizacion, ahora=None):
    ns = _ns()
    ahora = ahora or datetime.now()
    try:
        os.makedirs(ns._carpeta_reportes(), exist_ok=True)
        ruta = ns._carpeta_reportes(f"verificacion_ip_{ahora:%Y%m%d_%H%M%S}.csv")
        with open(ruta, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh, delimiter=";")
            w.writerow(["ip", "dominio", "tipo_ip", "numero_serie", "modelo", "firmware",
                        "estado_inicializacion", "es_dahua", "web", "puertos",
                        "puertos_tipicos_probados", "puerto_netsdk",
                        "cve_afectan", "cve_kev", "cve_posibles", "p2p_en_linea", "nube",
                        "p2pwn", "video_sin_clave", "telnet", "hallazgos", "autorizado_por",
                        "cliente", "fecha_autorizacion", "consultado"])
            for f in filas:
                af = f.get("cve_afectado") or []
                tipo = ("" if not f.get("ip") else
                        "pública" if f.get("ip_publica") else "red local")
                # Lo que contestan los equipos (título de la web, realm...) no es de fiar:
                # sin fórmulas.
                w.writerow([ns.celda_csv(v) for v in [
                    f.get("ip", ""), f.get("host", ""), tipo, f.get("serial", ""),
                    f.get("modelo", ""), f.get("firmware", ""), f.get("estado_init", ""),
                    f.get("es_dahua", ""), f.get("web", ""), f.get("puertos", ""),
                    "sí" if f.get("puertos_tipicos") else "no", f.get("puerto_netsdk", ""), " ".join(c["cve"] for c in af),
                    " ".join(c["cve"] for c in af if c.get("kev")),
                    " ".join(c["cve"] for c in f.get("cve_posible") or []),
                    f.get("en_linea", ""), f.get("nube", ""), f.get("p2pwn", ""),
                    f.get("rtsp_sin_clave", ""), f.get("telnet", ""),
                    " | ".join(hallazgos(f)), autorizacion.get("tecnico") or "",
                    autorizacion.get("cliente") or "", autorizacion.get("fecha", ""),
                    f"{ahora:%Y-%m-%d %H:%M:%S}"]])
        return ruta
    except OSError as e:
        print(f"[-] No se pudo guardar el CSV: {e}")
        return None


def verificar_por_ip(preguntar=None, sdk_manager=None, ahora=None, **pruebas):
    """Opción 2 del portable: por IP o dominio, sin contraseña, con AUTORIZO.
    Devuelve (filas, ruta_csv) o None si no se revisó."""
    ns = _ns()
    preguntar = preguntar or ns._entrada
    print("Escribe una o varias IP o dominios (separados por espacios o comas), con")
    print(":puerto si no es el de fábrica. Ej.: 203.0.113.10:5004, 192.168.1.108")
    objetivos, malos = objetivos_ip_de_texto(preguntar("IP o dominio: "))
    if malos:
        print(f"[!] No entiendo (se dejan fuera): {', '.join(malos[:8])}")
    if not objetivos:
        print("[!] No reconozco ninguna IP ni dominio.")
        return None
    de_esta_red = ips_de_esta_red([h for h, _p in objetivos])
    if de_esta_red:
        print(f"[!] {texto_ip_de_esta_red(de_esta_red)}")
        if preguntar("    ¿Comprobar igualmente (s/n, por defecto n)? ").strip().lower() != "s":
            return None
    tecnico = preguntar("Nombre del técnico (para el registro): ").strip()
    cliente = preguntar("Cliente (Enter = sin nombre): ").strip() or None
    tipicos = preguntar(
        "¿Probar también los ~100 puertos típicos de las IP públicas? Detrás del router puede "
        "haber otros aparatos del cliente: solo con permiso para toda la IP (s/N): "
    ).strip().lower() in ("s", "si", "sí")
    print(f"\n[?] {aviso_ip(tipicos)}")
    autorizacion = autorizar_ips([h for h, _p in objetivos], cliente, tecnico, preguntar(
        "    Si tienes ese permiso, escribe AUTORIZO (Enter = no): "), ahora, tipicos)
    if autorizacion is None:
        print("[i] Sin autorización (y sin el nombre del técnico) no se comprueba nada.")
        return None
    ns.log.info("Portable: por IP %s, autorizado por %s (%s) a las %s",
                ", ".join(autorizacion["objetivos"]), autorizacion["tecnico"],
                cliente or "—", autorizacion["fecha"])
    comprobar_nube = preguntar(
        "¿Comprobar por la nube de Dahua si abren el P2P sin contraseña, con el número de "
        "serie que den (necesita Internet) (S/n)? ").strip().lower() not in ("n", "no")
    filas = revisar_ips(objetivos, autorizacion, comprobar_nube, sdk_manager, **pruebas)
    print(f"\n[✔] {len(filas)} equipo(s):\n")
    for f in filas:
        nombre = " · ".join(x for x in (f.get("host"), f.get("ip")) if x)
        print(f"  {nombre:<32} {f.get('serial') or '—':<20} {f.get('modelo') or '—':<22} "
              f"{f.get('firmware') or 'firmware ?'}")
        if f.get("puertos"):
            print(f"      {f['puertos']}")
        for h in hallazgos(f) or ["Nada que avisar con lo que se ve sin contraseña"]:
            print(f"      - {h}")
    print("\n    Sin contraseña no se ven los usuarios, las contraseñas débiles ni (en una IP")
    print("    pública) el firmware: para eso, la opción 4 (auditoría completa con usuario y")
    print("    contraseña).")
    ruta = guardar_csv_ip(filas, autorizacion, ahora)
    if ruta:
        print(f"[OK] Guardado: {ruta}")
    return filas, ruta


def _actualizar_cve():
    ns = _ns()
    print(f"\n[i] Lista actual: {ns.fecha_base_cve() or 'no hay'}. Se descarga de NVD y "
          f"CISA (unos 20 s) y se guarda en este portable.")
    try:
        total, explotadas = ns.actualizar_base_cve()
        print(f"[✔] Lista actualizada: {total} vulnerabilidades ({explotadas} explotadas "
              f"activamente según CISA).")
    except Exception as e:
        ns.log.info("Portable: no se pudo actualizar la lista de CVE", exc_info=True)
        print(f"[-] No se pudo actualizar ({e}); se sigue con la que trae el portable.")


def texto_actualizacion(nueva, version):
    """El aviso de una versión nueva (actualizaciones.comprobar), igual en la
    ventana y en la consola."""
    texto = (f"Hay una versión nueva del verificador: {nueva['nombre']}, del "
             f"{nueva['fecha']} (commit {nueva['commit']}).\n"
             f"La que estás usando: {version}.")
    if nueva.get("novedades"):
        texto += "\n\nNovedades:\n" + nueva["novedades"]
    texto += ("\n\nSe descarga de la página de la Release en GitHub; comprueba allí su "
              "huella SHA-256 antes de usarla.")
    return texto


def buscar_actualizacion_en_segundo_plano(version=None):
    """Empieza a preguntar a GitHub si hay una versión nueva, sin esperar. Devuelve
    una función: llamada, da el resultado de actualizaciones.comprobar (None si no
    hay nada que avisar o aún no contestó)."""
    import threading
    import actualizaciones
    import idioma
    ns = _ns()
    resultado = {}
    if not actualizaciones.activado(idioma._leer_config()):
        return lambda espera=0: None
    version = version or ns._version_programa()

    def _buscar():
        try:
            resultado["r"] = actualizaciones.comprobar(version, ingles=idioma.es_ingles())
        except Exception:
            ns.log.debug("Comprobar actualizaciones", exc_info=True)
    hilo = threading.Thread(target=_buscar, daemon=True, name="actualizaciones")
    hilo.start()

    def leer(espera=0):
        hilo.join(espera)
        return resultado.get("r")
    leer.hilo = hilo
    leer.version = version
    return leer


def menu_verificacion(preguntar=None):
    ns = _ns()
    preguntar = preguntar or ns._entrada
    # Con la salida redirigida (VerificadorDahua.exe > salida.txt) Windows usa cp1252 y
    # un "✔" cortaba la carga de las DLL: se escribe "?" en su lugar.
    for flujo in (sys.stdout, sys.stderr):
        try:
            flujo.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    print("=================================================")
    print("   VERIFICADOR DE VULNERABILIDADES DAHUA (portable)")
    print("=================================================")
    print(f"[i] Versión: {ns._version_programa()}")
    print(f"[i] Lista de CVE: {ns.fecha_base_cve() or 'no hay (opción 5)'}")
    print(f"[i] Los resultados se guardan en {ns._carpeta_reportes()}")
    import idioma
    print("[i] Informes: marco legal de España (ENS y leyes españolas). Para otro país, "
          "opción 6 (Español o English genérico)." if idioma.es_espana() else
          "[i] Informes genéricos, sin normativa española (opción 6 para cambiarlo).")
    if ns._configurar_log():
        ns.log.info("=== Portable de verificación (versión %s) ===", ns._version_programa())
    actualizacion = buscar_actualizacion_en_segundo_plano()
    sdk_manager = ns.DahuaNetSDKManager()
    sdk_disponible = sdk_manager.cargar_sdks()
    if sdk_disponible:
        sdk_manager.inicializar()
    netclient = sdk_manager.inicializar_netclient()
    ns._GESTOR_SDK = sdk_manager if netclient else None
    # Solo mirar: ni correcciones al final de la auditoría.
    sdk_manager.ofrecer_correcciones = False
    sdk_manager.capturar_imagenes = True
    nueva = actualizacion(3)
    if nueva:
        print("\n[!] " + texto_actualizacion(nueva, ns._version_programa()))
        print(f"    Descarga: {nueva['url']}")
        ns.log.info("Versión nueva en GitHub: %s (%s)", nueva["commit"], nueva["fecha"])
    try:
        while True:
            print("\n" + "=" * 50)
            print("1. Por número de serie (P2P sin contraseña, video sin clave, Telnet)")
            print("2. Por IP o dominio, pública o de la red local (puertos, video sin clave, P2P)")
            print("3. Equipos de esta red local (CVE por modelo y firmware, sin inicializar, P2P)"
                  if sdk_disponible else
                  "3. Equipos de esta red local (sin el NetSDK: solo por la web del segmento)")
            if netclient:
                print("4. Auditoría completa con usuario y contraseña (serie, IP o Excel)")
            print("5. Actualizar la lista de vulnerabilidades (CVE)")
            print("6. Idioma y país / Language and country")
            print("0. Salir")
            opcion = preguntar("\nSelecciona una opción: ").strip()
            try:
                if opcion == "0":
                    break
                elif opcion == "1":
                    verificar_seriales(preguntar)
                elif opcion == "2":
                    verificar_por_ip(preguntar, sdk_manager if sdk_disponible else None)
                elif opcion == "3":
                    verificar_red_local(sdk_manager if sdk_disponible else None, preguntar)
                elif opcion == "4" and netclient:
                    ns.opcion_reporte_rapido(sdk_manager, True)
                elif opcion == "5":
                    _actualizar_cve()
                elif opcion == "6":
                    idioma.opcion_consola()
                else:
                    print("[-] Opción no válida.")
            except KeyboardInterrupt:
                print("\n[i] Cancelado; se vuelve al menú.")
            except Exception as e:
                ns.log.exception("Error no controlado en el portable (opción %s)", opcion)
                print(f"\n[-] Error inesperado: {e}")
    except (KeyboardInterrupt, EOFError):
        print("\n[i] Saliendo.")
    finally:
        try:
            sdk_manager.cerrar()
        except Exception:
            pass
