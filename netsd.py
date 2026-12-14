import base64
import concurrent.futures
import contextlib
import ctypes
import hashlib
import io
import random
import csv
import getpass
import glob
import ipaddress
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import date, datetime, timedelta, timezone
import requests
from requests.auth import HTTPDigestAuth

# psutil es opcional: solo se usa para el diagnóstico de la opción 5 (ver qué
# conexiones de red abre el proceso durante un intento de login P2P fallido).
try:
    import psutil
except ImportError:
    psutil = None

# openpyxl es opcional: solo hace falta para el modo "lista" (cargar varias
# IPs/seriales desde un Excel en vez de escribir uno por uno) en las
# opciones 1, 4 y 5. No viene con Python; si falta se avisa con el comando
# exacto para instalarlo en vez de fallar con un traceback críptico.
try:
    import openpyxl
    OPENPYXL_DISPONIBLE = True
except ImportError:
    openpyxl = None
    OPENPYXL_DISPONIBLE = False

# tkinter viene incluido con Python en Windows (no hay que instalar nada
# aparte); se usa solo para los diálogos nativos de "Abrir archivo" (elegir
# el Excel con la lista de IPs/seriales) y "Guardar como" (elegir dónde
# guardar el CSV). Si por algún motivo no está disponible (raro en Windows,
# posible en algunas instalaciones mínimas de Linux), se cae de vuelta a
# pedir la ruta escrita a mano, como antes.
try:
    import tkinter as tk
    from tkinter import filedialog
    TKINTER_DISPONIBLE = True
except ImportError:
    tk = None
    filedialog = None
    TKINTER_DISPONIBLE = False

# python-docx es opcional: solo hace falta para exportar el reporte como
# documento Word (.docx) en vez de/además del CSV. No viene con Python; si
# falta se avisa con el comando exacto para instalarlo.
try:
    import docx
    from docx.shared import Pt, RGBColor, Inches
    DOCX_DISPONIBLE = True
except ImportError:
    docx = None
    DOCX_DISPONIBLE = False
# segno (opcional): código QR del número de serie en el informe Word, para
# agregar el equipo escaneándolo desde DMSS.
try:
    import segno
except ImportError:
    segno = None
from ctypes import (
    c_char, c_byte, c_int, c_uint, c_ubyte, c_ushort, c_longlong, c_ulong,
    c_void_p, Structure, byref, CFUNCTYPE, c_char_p, POINTER, sizeof,
    create_string_buffer, cast
)
import json
import logging
import logging.handlers

# Log en archivo (logs\dahua_auditor.log junto al .py o al .exe). Muchos
# chequeos atrapan errores para que un dato que falta no corte la auditoría;
# el log guarda el error real, así un campo vacío en el informe se puede
# diagnosticar después. La consola no cambia.
log = logging.getLogger("dahua_auditor")

# Grabación y días guardados de un equipo sin tarjeta SD ni disco: no hay qué buscar.
_NO_APLICA_SIN_ALMACENAMIENTO = ("No aplica: sin tarjeta SD/disco instalado, el equipo no guarda "
                                 "grabaciones propias (si se graba, es en un grabador o NAS aparte)")

# Marca de "la búsqueda de grabaciones falló" (distinto de "no hubo grabación").
_CONSULTA_FALLIDA = object()
_MSG_ENLACE_PERDIDO = "conexión con el equipo perdida (túnel inestable)"


def _carpeta_programa():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


# Carga de DLL endurecida (revisión del verificador, 04/12/2026). Sin esto, las DLL que
# cargan por nombre las DLL de Dahua (P2PDll pide libdsl.dll, MSVCR80.dll, "%s.dll"...)
# se buscan también en el directorio actual y en el PATH: con el portable en un USB o
# en %TEMP%, quien deje ahí una DLL con ese nombre ejecuta código con tu usuario.
# Con SetDefaultDllDirectories solo se busca en la carpeta del .exe, System32 y las
# carpetas añadidas a propósito (AddDllDirectory / la _internal de PyInstaller).
_LOAD_LIBRARY_SEARCH_DEFAULT_DIRS = 0x00001000
_CARGA_DLL_ENDURECIDA = False
_CARPETAS_DLL = {}   # ruta -> objeto de os.add_dll_directory (hay que guardarlo vivo)


def _endurecer_carga_dll():
    """Quita el directorio actual y el PATH de la búsqueda de DLL de este proceso.
    True si quedó activo. Lo llama el verificador al arrancar, antes de cargar el SDK."""
    global _CARGA_DLL_ENDURECIDA
    if os.name != "nt" or _CARGA_DLL_ENDURECIDA:
        return _CARGA_DLL_ENDURECIDA
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.SetDefaultDllDirectories.argtypes = [ctypes.c_uint32]
        k32.SetDefaultDllDirectories.restype = ctypes.c_int
        if k32.SetDefaultDllDirectories(_LOAD_LIBRARY_SEARCH_DEFAULT_DIRS):
            _CARGA_DLL_ENDURECIDA = True
        else:
            log.warning("SetDefaultDllDirectories falló (error %s)", ctypes.get_last_error())
    except (AttributeError, OSError):
        log.warning("Este Windows no permite endurecer la búsqueda de DLL", exc_info=True)
    return _CARGA_DLL_ENDURECIDA


def _agregar_carpeta_dll(carpeta):
    """Hace visible 'carpeta' para las DLL que se cargan por nombre. Con la carga
    endurecida, con AddDllDirectory (no toca el PATH ni lo heredan los hijos); si no,
    como antes, delante del PATH."""
    if not carpeta or not os.path.isdir(carpeta):
        return
    carpeta = os.path.abspath(carpeta)
    if _CARGA_DLL_ENDURECIDA and hasattr(os, "add_dll_directory"):
        if carpeta not in _CARPETAS_DLL:
            _CARPETAS_DLL[carpeta] = os.add_dll_directory(carpeta)
        return
    os.environ["PATH"] = carpeta + os.pathsep + os.environ.get("PATH", "")


# Marca del portable de verificación (opción 24 del menú, ver portable.py): con
# este archivo junto al .exe, el programa abre solo el menú de verificación.
ARCHIVO_PORTABLE = "portable.json"


def _info_portable(carpeta=None):
    """El contenido de portable.json junto al programa ({} si no hay o está mal)."""
    try:
        with open(os.path.join(carpeta or _carpeta_programa(), ARCHIVO_PORTABLE),
                  encoding="utf-8") as f:
            info = json.load(f)
        return info if isinstance(info, dict) else {}
    except (OSError, ValueError):
        return {}


# True en el Verificador Dahua (verificador.py, VerificadorDahua.exe): el programa del
# portable, compilado aparte y sin el resto del Auditor.
SOLO_VERIFICACION = False
# Lo que dicen las funciones que en el verificador no tienen código (las que cambiarían
# algo en los equipos o revisarían otros equipos de la red).
MENSAJE_VERIFICADOR = 'No disponible en el Verificador Dahua: solo mira, no cambia nada en los equipos ni revisa otros equipos de la red. Usa el Auditor.'


def _modo_portable(carpeta=None):
    """¿Este programa es un portable de verificación? El Verificador Dahua siempre;
    si no, con portable.json junto al programa con "modo": "verificacion"."""
    if SOLO_VERIFICACION and carpeta is None:
        return True
    return _info_portable(carpeta).get("modo") == "verificacion"


def _preguntar_marco_legal(consola=False):
    """La primera vez que se abre (en la carpeta de datos del portable): los informes
    están pensados para el marco legal de España; si se trabaja en otro país, se elige
    Español genérico o English generic (pedido 11/12/2026). Después, con 🌐."""
    import idioma
    try:
        if not idioma.falta_elegir_marco():
            return
        if consola:
            idioma.preguntar_marco_consola()
        else:
            idioma.preguntar_marco_tk()
        log.info("Marco legal elegido al abrir: idioma %s, país %s", idioma.idioma(),
                 idioma.pais())
    except Exception:
        log.warning("No se pudo preguntar el marco legal; sigue con %s/%s",
                    idioma.idioma(), idioma.pais(), exc_info=True)


def arrancar_verificador(args):
    """Lo que hace el portable al abrirse (verificador.py, o el Auditor con
    portable.json / --verificador): doble clic, su ventana (ventana_portable.py);
    --consola, el menú de texto; --desinstalar, quitarlo del PC."""
    sys.modules.setdefault("netsd", sys.modules[__name__])
    _limpiar_tuneles_huerfanos()
    if "--desinstalar" in args:
        import portable
        return portable.desinstalar_con_aviso()
    if _modo_portable():
        _datos_solo_en_portable()
    _preguntar_marco_legal(consola="--consola" in args)
    claves_informes = _abrir_sesion_informes()
    try:
        if "--consola" in args:
            import portable
            portable.menu_verificacion()
            return 0
        _esconder_consola_propia()
        import ventana_portable
        ventana_portable.main()
        return 0
    finally:
        _cerrar_sesion_informes(claves_informes)


def _huellas_internas():
    """En el Verificador Dahua compilado, lo que tools\\fuente_verificador.py deja dentro
    al compilar (huellas de la lista de CVE y de dh-fwd.exe, clave pública de los
    informes). None fuera del verificador o desde el código fuente."""
    if not SOLO_VERIFICACION:
        return None
    try:
        import huellas_internas
        return huellas_internas
    except ImportError:
        return None


def _sha256_archivo(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for trozo in iter(lambda: f.read(1 << 20), b""):
            h.update(trozo)
    return h.hexdigest()


def _datos_solo_en_portable():
    """Portable de verificación: que no quede nada en el PC del cliente. La config, las
    capturas y los temporales (registros de dh-fwd y del túnel, con series y puertos de
    los equipos) van a la carpeta de datos del portable (el USB): se redirigen
    LOCALAPPDATA, TEMP y TMP de este proceso y de los que abre (dh-fwd). Los temporales
    se borran al cerrar, menos los registros de dh-fwd, que pasan a logs\\dh-fwd (junto
    a dahua_auditor.log) para poder revisar después un túnel que falló. Devuelve
    (carpeta de config, carpeta temporal) o None si la carpeta de datos no se puede
    escribir (entonces se sigue como antes)."""
    import atexit
    import tempfile
    datos = _carpeta_datos_portable()
    config = os.path.join(datos, "datos_pc")
    temporal = os.path.join(datos, "tmp")
    try:
        os.makedirs(config, exist_ok=True)
        # Lo de una vez que se cortó: sus registros de dh-fwd a logs\\dh-fwd, el resto fuera.
        _guardar_logs_dhfwd(temporal, os.path.join(datos, "logs", "dh-fwd"))
        os.makedirs(temporal, exist_ok=True)
    except OSError:
        log.warning("No se puede escribir en %s: config y temporales quedan en este PC", datos)
        return None
    os.environ["LOCALAPPDATA"] = config
    os.environ["TEMP"] = os.environ["TMP"] = temporal
    tempfile.tempdir = temporal
    atexit.register(_guardar_logs_dhfwd, temporal, os.path.join(datos, "logs", "dh-fwd"))
    return config, temporal


_MAX_LOGS_DHFWD = 200   # registros de dh-fwd que se guardan (los más nuevos)


def _guardar_logs_dhfwd(temporal, destino, maximo=None):
    """Al cerrar el portable: los registros de dh-fwd y del túnel de la carpeta
    temporal (dh_fwd_*.log, dh_tunel_*.log) pasan a 'destino' (logs\\dh-fwd) y
    luego se borra la temporal. Antes se borraban con ella y no se podía mirar
    por qué un túnel no abrió (visto real 11/12/2026). Se guardan los 'maximo'
    más nuevos."""
    import glob
    maximo = _MAX_LOGS_DHFWD if maximo is None else maximo
    try:
        logs = [r for patron in ("dh_fwd_*.log", "dh_tunel_*.log")
                for r in glob.glob(os.path.join(temporal, patron))]
        if logs:
            os.makedirs(destino, exist_ok=True)
            for ruta in logs:
                nombre = os.path.basename(ruta)
                sello = time.strftime("%Y%m%d_%H%M%S", time.localtime(os.path.getmtime(ruta)))
                try:
                    shutil.move(ruta, os.path.join(destino, f"{sello}_{nombre}"))
                except OSError:
                    pass
        guardados = sorted(glob.glob(os.path.join(destino, "*.log")), key=os.path.getmtime)
        for viejo in guardados[:max(0, len(guardados) - maximo)]:
            try:
                os.remove(viejo)
            except OSError:
                pass
    except Exception:
        log.debug("No se pudieron guardar los registros de dh-fwd", exc_info=True)
    finally:
        shutil.rmtree(temporal, True)


def _abrir_sesion_informes():
    """Verificador con clave pública (clave_publica_informes.pem al compilar): cifra los
    informes de una sesión anterior que se cortó y marca el inicio de esta. Devuelve
    (clave pública, clave de recuperación o None) para cerrar la sesión, o None si los
    informes van sin cifrar."""
    h = _huellas_internas()
    clave = getattr(h, "CLAVE_PUBLICA_INFORMES", None) if h else None
    if not clave:
        return None
    if _info_portable().get("cifrar_informes") is False:
        log.info("Informes sin cifrar: así se generó este portable (opción 24)")
        return None
    claves = (clave, getattr(h, "CLAVE_RECUPERACION_INFORMES", None))
    import cifrado_informes
    carpeta = _carpeta_reportes()
    try:
        pendiente = cifrado_informes.iniciar_sesion(carpeta, clave, recuperacion=claves[1])
    except Exception:
        log.exception("No se pudieron cifrar los informes de la sesión anterior")
        return claves
    if pendiente:
        log.info("Informes de una sesión anterior cortada, cifrados en %s", pendiente)
        print(f"[i] Los informes de la última vez (se cerró de golpe) están cifrados en "
              f"{pendiente}")
    return claves


def _cerrar_sesion_informes(claves):
    if not claves:
        return
    import cifrado_informes
    try:
        ruta = cifrado_informes.cerrar_sesion(_carpeta_reportes(), claves[0],
                                              recuperacion=claves[1])
    except Exception:
        log.exception("No se pudieron cifrar los informes al cerrar")
        print("[!] No se pudieron cifrar los informes: quedan SIN cifrar en "
              f"{_carpeta_reportes()} (ver el registro).")
        return
    if ruta:
        log.info("Informes de esta sesión cifrados en %s", ruta)
        print(f"[i] Informes cifrados en {ruta} (se abren en tu PC con: python "
              "cifrado_informes.py abrir)")


def _portable_instalado(carpeta=None):
    """¿Es el portable instalado en este PC con «Instalar en este PC»?"""
    info = _info_portable(carpeta)
    return info.get("modo") == "verificacion" and bool(info.get("instalado"))


def _carpeta_datos_portable():
    """Dónde guarda el portable sus resultados, logs y la lista de CVE actualizada: la
    carpeta del programa o, si lo abrió el lanzador del .exe de un solo archivo
    (tools\\lanzador_portable.cs), la de ese .exe (DAHUA_PORTABLE_DATOS): el programa
    corre en VerificadorDahua_programa, junto a ese .exe. Instalado en el PC, en
    Documentos\\Verificador Dahua (se conserva al desinstalar)."""
    datos = os.environ.get("DAHUA_PORTABLE_DATOS")
    if datos and os.path.isdir(datos):
        return datos
    if _portable_instalado():
        return os.path.join(_carpeta_documentos(), "Verificador Dahua")
    return _carpeta_programa()


def _carpeta_documentos():
    """Documentos del usuario (aunque esté redirigida, p. ej. a OneDrive)."""
    if os.name == "nt":
        try:
            buf = ctypes.create_unicode_buffer(260)
            if ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf) == 0 and buf.value:
                return buf.value  # 5 = CSIDL_PERSONAL
        except Exception:
            pass
    return os.path.join(os.path.expanduser("~"), "Documents")


def _carpeta_reportes(*sub):
    """Dónde se guardan informes, evidencia y registros: fuera de la carpeta del
    programa (pedido 12/11/2026), para que no queden junto al .exe, no viajen si
    se copia el programa y no se pierdan al recompilar. Por defecto
    Documentos\\DahuaAuditor\\reportes; se cambia con "carpeta_reportes" en
    %LOCALAPPDATA%\\DahuaAuditor\\config.json.
    En el portable de verificación (opción 24), en reportes\\ junto al programa:
    los resultados viajan con el USB y no quedan en el PC del cliente."""
    if _modo_portable():
        return os.path.join(_carpeta_datos_portable(), "reportes", *sub)
    base = None
    try:
        with open(os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                               "DahuaAuditor", "config.json"), encoding="utf-8") as f:
            base = (json.load(f) or {}).get("carpeta_reportes")
    except (OSError, ValueError):
        pass
    base = base or os.path.join(_carpeta_documentos(), "DahuaAuditor", "reportes")
    return os.path.join(base, *sub)


def _version_programa():
    """Con qué código corre el auditor: el .exe lee version.txt (lo escribe
    build.bat); desde netsd.py se pregunta a git. Visto real 31/10/2026: se
    probaba varias veces con un .exe viejo sin saberlo."""
    if getattr(sys, "frozen", False):
        try:
            with open(os.path.join(_carpeta_programa(), "version.txt"), encoding="utf-8") as f:
                return f.read().strip() or "desconocida"
        except OSError:
            return "desconocida (falta version.txt: recompilar con build.bat)"
    try:
        r = subprocess.run(["git", "log", "-1", "--format=%h %cd", "--date=format:%Y-%m-%d %H:%M"],
                           capture_output=True, text=True, cwd=_carpeta_programa(), timeout=5)
        return (r.stdout.strip() or "sin git") + " (desde netsd.py)"
    except Exception:
        return "desconocida (desde netsd.py)"


def _configurar_log():
    if log.handlers:
        return None
    try:
        carpeta = os.path.join(_carpeta_datos_portable() if _modo_portable()
                               else _carpeta_programa(), "logs")
        os.makedirs(carpeta, exist_ok=True)
        ruta = os.path.join(carpeta, "dahua_auditor.log")
        # 10 MB x 5 copias; el visor y el auditor escriben este mismo archivo a la vez:
        # registro_log.ManejadorCompartido lo abre y cierra en cada línea para poder
        # rotarlo en Windows (con el RotatingFileHandler normal la rotación fallaba
        # mientras el otro programa estuviera abierto).
        import registro_log
        manejador = registro_log.ManejadorCompartido(ruta)
        manejador.setFormatter(logging.Formatter(
            "%(asctime)s %(levelname)s [%(threadName)s] %(funcName)s: %(message)s"))
        log.addHandler(manejador)
        log.setLevel(logging.DEBUG)
        log.propagate = False
        return ruta
    except OSError:
        return None


# Las entradas numéricas del menú (puertos, índices) antes usaban int(input())
# directo: una letra por error cerraba el programa con un traceback.
def _entrada(prompt=""):
    """input() buscado al llamar, no al definir la función: en la ventana se
    cambia builtins.input después de cargar el módulo, y un 'preguntar=input'
    se quedaba con el original (la pregunta no salía y parecía colgado)."""
    return input(prompt)


def pedir_entero(prompt, defecto=None, minimo=None, maximo=None):
    """Pide un entero hasta que sea válido. Enter vacío devuelve 'defecto' (si
    hay)."""
    while True:
        texto = input(prompt).strip()
        if not texto and defecto is not None:
            return defecto
        try:
            valor = int(texto)
        except ValueError:
            print(f"[-] '{texto}' no es un número válido. Probá de nuevo.")
            continue
        if (minimo is not None and valor < minimo) or (maximo is not None and valor > maximo):
            print(f"[-] El valor tiene que estar entre {minimo} y {maximo}.")
            continue
        return valor


def pedir_credenciales():
    """Usuario (admin por defecto) y contraseña con asteriscos. Un Enter sin
    contraseña por error gastaba un intento de login (y puede bloquear la
    cuenta tras varios): se vuelve a pedir una vez antes de aceptarla vacía."""
    usuario = input("Usuario [admin por defecto]: ").strip() or "admin"
    password = leer_password_con_asteriscos("Contraseña (se muestra como *): ")
    if not password:
        print("[!] La contraseña quedó vacía. Escribila de nuevo (o Enter otra vez si "
              "de verdad no tiene).")
        password = leer_password_con_asteriscos("Contraseña (se muestra como *): ")
    return usuario, password

# msvcrt es exclusivo de Windows (viene con el intérprete, no hace falta
# instalarlo) y deja leer tecla por tecla sin que la consola la muestre sola,
# que es lo que se necesita para poder imprimir un "*" por cada una en vez de
# no mostrar nada (que es lo único que hace getpass.getpass()) o de mostrar la
# contraseña en texto plano.
try:
    import msvcrt
    _MSVCRT_DISPONIBLE = True
except ImportError:
    _MSVCRT_DISPONIBLE = False


# Dentro de la ventana (interfaz.py, opción --gui) el auditor corre con la
# entrada y la salida por tuberías: cada pregunta lleva una marca para que la
# ventana sepa que espera respuesta, y las de contraseña otra para que el campo
# muestre asteriscos.
_EN_VENTANA = os.environ.get("DAHUA_GUI") == "1"
# Motor de la web del móvil (movil_auditor.py lo arranca con DAHUA_MOVIL=1): nadie
# está delante del PC, así que no se abre ningún diálogo de Windows ni navegador.
_EN_MOVIL = os.environ.get("DAHUA_MOVIL") == "1"
_MARCA_PREGUNTA = "\x00?\x00"
_MARCA_CLAVE = "\x00CLAVE\x00"


def _preparar_modo_ventana():
    try:
        _preparar_ventana_motor()
    finally:
        # Idioma (Español / English): en inglés, consola, ventanas e informes se
        # traducen al mostrarse. Después de lo de arriba, que cambia input().
        import idioma
        idioma.instalar_todo()


def _preparar_ventana_motor():
    if not _EN_VENTANA:
        return
    import builtins
    for flujo in (sys.stdout, sys.stderr, sys.stdin):
        try:
            flujo.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    try:
        sys.stdout.reconfigure(line_buffering=True, write_through=True)
    except (AttributeError, ValueError):
        pass

    def _input_ventana(prompt=""):
        sys.stdout.write(f"{prompt}{_MARCA_PREGUNTA}")
        sys.stdout.flush()
        linea = sys.stdin.readline()
        if not linea:
            raise EOFError
        return linea.rstrip("\r\n")
    builtins.input = _input_ventana


def _esconder_consola_propia():
    """El .exe es de consola: al abrir la ventana se esconde la consola negra,
    pero solo si es suya (si se lanzó desde un cmd abierto, no se toca)."""
    if not (getattr(sys, "frozen", False) and os.name == "nt"):
        return
    try:
        k32 = ctypes.windll.kernel32
        procesos = (ctypes.c_uint32 * 4)()
        if k32.GetConsoleProcessList(procesos, 4) <= 1:
            ctypes.windll.user32.ShowWindow(k32.GetConsoleWindow(), 0)
    except Exception:
        pass


def _interactivo():
    """¿Hay alguien que pueda contestar? (consola o la ventana)."""
    if _EN_VENTANA:
        return True
    try:
        return sys.stdin is not None and sys.stdin.isatty()
    except Exception:
        return False


def leer_password_con_asteriscos(prompt="Contraseña: "):
    """Reemplazo de getpass.getpass() que va mostrando un '*' por cada
    caracter tecleado (con soporte de Backspace para borrar), para que se
    pueda ver cuántos caracteres se llevan escritos sin exponer la contraseña
    en sí. Si msvcrt no está disponible (por ejemplo, corriendo en un sistema
    que no es Windows), cae de vuelta a getpass.getpass() sin romper nada."""
    if _EN_VENTANA:
        return input(f"{_MARCA_CLAVE}{prompt}")
    if not _MSVCRT_DISPONIBLE:
        return getpass.getpass(prompt)

    print(prompt, end="", flush=True)
    caracteres = []
    while True:
        ch = msvcrt.getch()

        # Enter (\r en consola de Windows) termina la entrada.
        if ch in (b"\r", b"\n"):
            print("")
            break

        # Ctrl+C: dejar que se propague como si se hubiera tecleado en un
        # input() normal, en vez de tragárselo silenciosamente.
        if ch == b"\x03":
            raise KeyboardInterrupt

        # Backspace: borra el último caracter, tanto de la lista como de la
        # pantalla (retrocede el cursor, pisa el '*' con un espacio, y
        # retrocede de nuevo).
        if ch in (b"\x08", b"\x7f"):
            if caracteres:
                caracteres.pop()
                print("\b \b", end="", flush=True)
            continue

        # Teclas especiales (flechas, F1-F12, etc.) llegan como dos bytes,
        # el primero \x00 o \xe0; se descartan sin mostrar nada.
        if ch in (b"\x00", b"\xe0"):
            msvcrt.getch()
            continue

        try:
            caracter = ch.decode("utf-8")
        except UnicodeDecodeError:
            continue

        caracteres.append(caracter)
        print("*", end="", flush=True)

    return "".join(caracteres)


# Diagnóstico de red del P2P (opción 5): en netsd_diagnostico_p2p.py
from netsd_diagnostico_p2p import (  # noqa: E402,F401  (antes estaba aquí; ver netsd_diagnostico_p2p.py)
    _obtener_cache_dns_windows, _diagnosticar_dns, _NUBE_P2P_SERVIDOR, _NUBE_P2P_USUARIO,
    _NUBE_P2P_CLAVE, _NUBE_P2P_INFO_CLAVE, _NUBE_P2P_INFO_IV, _consulta_nube_p2p,
    _xml_campo, _descifrar_info_p2p, diagnosticar_nube_p2p, estado_nube_p2p, _nombres_inversos,
    _mostrar_destinos_contactados, _muestrear_conexiones_propias,
)


try:
    from NetSDK.NetSDK import NetClient
    from NetSDK.SDK_Enum import (
        EM_LOGIN_SPAC_CAP_TYPE, EM_DEV_CFG_TYPE, EM_QUERY_DEV_INFO_TYPE, EM_CAMERA_STATE_TYPE,
        EM_A_NET_DEVICE_TYPE, EM_QUERY_RECORD_TYPE, SDK_RealPlayType, NET_CAPTURE_FORMATS,
        EM_A_LOG_QUERY_TYPE,
    )
    from NetSDK.SDK_Struct import (
        NET_IN_LOGIN_WITH_HIGHLEVEL_SECURITY, NET_OUT_LOGIN_WITH_HIGHLEVEL_SECURITY,
        NET_TIME, NET_IN_GET_CAMERA_STATEINFO, NET_OUT_GET_CAMERA_STATEINFO,
        NET_IN_SNAP_PIC_TO_FILE_PARAM, NET_OUT_SNAP_PIC_TO_FILE_PARAM,
        NET_IN_CAPTURE_PICTURE, NET_OUT_CAPTURE_PICTURE,
        NET_A_QUERY_DEVICE_LOG_PARAM, NET_A_DEVICE_LOG_ITEM_EX,
        NET_CAMERA_STATE_INFO, NET_IN_GET_SOFTWAREVERSION_INFO,
        NET_OUT_GET_SOFTWAREVERSION_INFO,
        # Usuarios (QueryUserInfoEx), canales con nombre (GetChannelInfo) y
        # discos/almacenamiento (QueryDevInfo + STORAGE_INFOS). A diferencia
        # del struct de broadcast (DEVICE_NET_INFO_EX), estos NO se
        # reconstruyen a mano: ya vienen definidos por el propio paquete
        # NetSDK instalado, confirmados con inspect.getsource() contra tu
        # entorno real antes de usarlos.
        NET_A_USER_MANAGE_INFO_EX,
        NET_IN_GET_CHANNEL_INFO, NET_OUT_GET_CHANNEL_INFO, NET_GET_CHANNEL_INFO,
        NET_IN_STORAGE_DEV_INFOS, NET_OUT_STORAGE_DEV_INFOS, SDK_STORAGE_DEVICE,
        # Usuarios ONVIF (GetOnvifUserInfoAll) - cuenta aparte de los
        # usuarios normales del equipo (QueryUserInfoEx); confirmado con
        # inspect.getsource()/_fields_ contra el entorno real: arreglo fijo
        # de hasta 20 usuarios, sin puntero que reservar/liberar.
        NET_IN_GETONVIF_USERINFO_ALL_INFO, NET_OUT_GETONVIF_USERINFO_ALL_INFO,
    )
    NETSDK_WRAPPER_DISPONIBLE = True
    # El wrapper imprime por su cuenta el GetLastErrorMessage() de cada
    # llamada que falla ("The device does not support current operation.",
    # etc.), sin decir de qué consulta viene: en la consola quedaban líneas
    # sueltas sin contexto. Este programa ya lee y muestra ese mismo error
    # en el campo correspondiente del reporte, así que se calla solo el
    # print del módulo del wrapper (no afecta a ningún otro print).
    import NetSDK.NetSDK as _modulo_netsdk
    _modulo_netsdk.print = lambda *args, **kwargs: None
except ImportError as _e:
    NetClient = None
    NETSDK_WRAPPER_DISPONIBLE = False
    _NETSDK_WRAPPER_ERROR = str(_e)

# Desactivar advertencias de conexiones HTTP no seguras
from requests.packages.urllib3.exceptions import InsecureRequestWarning
import ubicacion as _ubic  # noqa: E402  (ubicación configurada y aproximada por IP)
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# Tipos, estructuras y tablas del NetSDK: en netsd_tipos.py
from netsd_tipos import (  # noqa: E402,F401  (antes estaba aquí; ver netsd_tipos.py)
    LLONG, BOOL, WORD, DWORD, NET_EM_CFG_SYSTEM_INFO, EM_LOGIN_SPEC_CAP_TCP,
    EM_LOGIN_SPEC_CAP_P2P, EM_OPT_TYPE_P2P_NETPARAM_V1, DH_MAX_STRING_LEN,
    DH_COMMON_STRING_64, DH_MAX_IPADDR_LEN, DH_MACADDR_LEN, DH_MAX_URL_LEN,
    DH_DEV_SERIALNO_LEN, DH_DEV_TYPE_LEN, DH_MACHINE_NAME_NUM, DH_USER_NAME_LENGTH_EX,
    DH_DEV_CUSTOM_DEVICEID_LEN, DEVICE_NET_INFO_EX, _describir_definicion,
    _describir_abroad_info, _describir_reset_pwd, _describir_tipo_dispositivo,
    _describir_estado_disco, _describir_init_status, DLL_SOPORTE_P2P, DH_DEVSTATE_SOFTWARE,
    NET_DEVICEINFO_EX, NET_PARAM, DHDEV_VERSION_INFO, _RESOLUCIONES_A_PIXELES,
    _no_aplica_si_camara_individual, _calcular_megapixeles,
)


# ==========================================
# GESTOR DE SDK (ADAPTADO A CARPETA \dll)
# ==========================================

class DahuaNetSDKManager:
    def __init__(self):
        # Bajo PyInstaller, __file__ y sys.executable pueden apuntar a distintas
        # carpetas según la versión/layout (--onefile extrae a una temporal;
        # --onedir en PyInstaller 6.x separa el .exe de sus dependencias en una
        # subcarpeta \_internal, y en la práctica se vio que sys.executable no
        # siempre resuelve a la carpeta que uno espera). En vez de adivinar una
        # sola ruta "correcta", se arma una lista de carpetas candidatas y se
        # usa la primera que realmente tenga una carpeta \dll (o dhnetsdk.dll
        # suelto) — así funciona corriendo como script .py, como .exe --onedir,
        # y aunque el .exe termine ubicado dentro de \_internal.
        candidatos_base = []
        if getattr(sys, "frozen", False):
            exe_dir = os.path.dirname(os.path.abspath(sys.executable))
            candidatos_base.append(exe_dir)
            # El .exe de un solo archivo sin el NetSDK dentro: lo descargado queda en la
            # dll junto a ese .exe (sdk_dahua.dll_por_defecto), no en la carpeta temporal.
            datos_exe = os.environ.get("DAHUA_PORTABLE_DATOS")
            if datos_exe and os.path.isdir(datos_exe):
                candidatos_base.append(os.path.abspath(datos_exe))
            candidatos_base.append(os.path.dirname(exe_dir))  # por si el .exe quedó dentro de \_internal
            if hasattr(sys, "_MEIPASS"):
                candidatos_base.append(sys._MEIPASS)
                candidatos_base.append(os.path.dirname(sys._MEIPASS))
        try:
            candidatos_base.append(os.path.dirname(os.path.abspath(__file__)))
        except NameError:
            pass

        self.base_dir = candidatos_base[0] if candidatos_base else os.getcwd()
        self.dll_dir = os.path.join(self.base_dir, "dll")

        for candidato in candidatos_base:
            candidata_dll = os.path.join(candidato, "dll")
            if (os.path.exists(os.path.join(candidata_dll, "dhnetsdk.dll"))
                    or os.path.exists(os.path.join(candidata_dll, "netclient", "dhnetsdk.dll"))):
                self.base_dir = candidato
                self.dll_dir = candidata_dll
                break
            if os.path.exists(os.path.join(candidato, "dhnetsdk.dll")):
                self.base_dir = candidato
                self.dll_dir = candidato
                break

        # dhnetsdk.dll: la NUEVA de \dll\netclient (3.6.1, la misma que usa
        # NetClient) si está; si no, la vieja de ConfigTool en \dll (3.5, 2019,
        # sin parches desde entonces). Con la misma DLL las dos partes del
        # programa comparten instancia: el login_id de NetClient vale también
        # para las llamadas crudas (QueryDevState del modelo y las alarmas),
        # que con la DLL vieja eran otra instancia y no lo reconocían.
        # Volver a la vieja (solo si algo falla): "sdk_antiguo": true en config.json.
        nueva = os.path.join(self.dll_dir, "netclient", "dhnetsdk.dll")
        self.sdk_compartido = (os.path.exists(nueva)
                               and _leer_config_usuario().get("sdk_antiguo") is not True)
        self.dll_path = nueva if self.sdk_compartido else os.path.join(self.dll_dir, "dhnetsdk.dll")

        self.sdk = None
        self.config_sdk = None
        self.av_sdk = None
        self.play_sdk = None
        self.inicializado = False

        # Tiempo de espera (ms) de cada consulta al equipo. Por IP directa el
        # equipo responde rápido (5 s sobra). Por túnel P2P cada paquete da la
        # vuelta por la nube, así que las consultas pesadas (NVR con muchos
        # canales) necesitan más tiempo; conectar_y_extraer_configuracion lo
        # sube cuando el destino es el túnel (127.x).
        self.timeout_consulta = 5000

        # NetClient (wrapper oficial): carga SU PROPIA copia interna de
        # dhnetsdk.dll (site-packages\NetSDK\Libs\win64\), independiente de la
        # que cargamos a mano en self.sdk desde la carpeta \dll. Son dos
        # instancias de DLL distintas en memoria, no chocan entre sí. Se usa
        # solo para las opciones 4 y 5 (login/consulta); el resto del script
        # (búsqueda por broadcast, comprobación de DLL de soporte P2P) sigue
        # igual que antes.
        self.netclient = None
        self.netclient_listo = False

    def cargar_sdks(self):
        """Agrega la carpeta de DLL al PATH del sistema y carga las librerías."""
        print(f"[i] Carpeta de DLL en uso: {self.dll_dir}")
        try:
            if os.path.exists(self.dll_dir):
                _agregar_carpeta_dll(self.dll_dir)
                os.chdir(self.base_dir)
            else:
                print(f"[-] No se encontró ninguna carpeta con 'dhnetsdk.dll' junto a: {self.base_dir}")
                return False
            
            if not os.path.exists(self.dll_path):
                print(f"[-] NetSDK: No se encontró 'dhnetsdk.dll' en la carpeta 'dll' ni en 'dll\\netclient'.")
                return False

            self.sdk = ctypes.WinDLL(self.dll_path)

            self.sdk.CLIENT_Init.restype = BOOL
            self.sdk.CLIENT_Init.argtypes = [c_void_p, c_ulong]
            self.sdk.CLIENT_GetLastError.restype = DWORD
            self.sdk.CLIENT_GetLastError.argtypes = []
            self.sdk.CLIENT_Logout.argtypes = [LLONG]
            self.sdk.CLIENT_Logout.restype = BOOL
            self.sdk.CLIENT_Cleanup.restype = None

            # argtypes explícitos para los dos logins. Antes solo se fijaba
            # restype; los argumentos llegaban ya envueltos en tipos ctypes
            # así que funcionaba, pero sin argtypes ctypes no valida nada y
            # un error de tipo pasa silencioso. Firma confirmada en tu propio
            # dhnetsdk.h.
            if hasattr(self.sdk, "CLIENT_LoginEx2"):
                self.sdk.CLIENT_LoginEx2.argtypes = [
                    c_char_p, WORD, c_char_p, c_char_p, c_int, c_void_p,
                    POINTER(NET_DEVICEINFO_EX), POINTER(c_int)
                ]
                self.sdk.CLIENT_LoginEx2.restype = LLONG
            if hasattr(self.sdk, "CLIENT_LoginEx"):
                self.sdk.CLIENT_LoginEx.restype = LLONG
            if hasattr(self.sdk, "CLIENT_SetOptimizeMode"):
                self.sdk.CLIENT_SetOptimizeMode.argtypes = [c_int, c_void_p]
                self.sdk.CLIENT_SetOptimizeMode.restype = BOOL
            if hasattr(self.sdk, "CLIENT_QueryDevState"):
                self.sdk.CLIENT_QueryDevState.argtypes = [
                    LLONG, c_int, c_void_p, c_int, POINTER(c_int), c_int
                ]
                self.sdk.CLIENT_QueryDevState.restype = BOOL

            if hasattr(self.sdk, "CLIENT_StartSearchDevices"):
                # Firma real confirmada en tu dhnetsdk.h:
                #   LLONG CLIENT_StartSearchDevices(fSearchDevicesCB cbSearchDevices,
                #                                    void* pUserData, char* szLocalIp=NULL);
                # El callback toma un DEVICE_NET_INFO_EX* (struct), no valores sueltos.
                self.sdk.CLIENT_StartSearchDevices.argtypes = [
                    CFUNCTYPE(None, POINTER(DEVICE_NET_INFO_EX), c_void_p),
                    c_void_p, c_char_p
                ]
                self.sdk.CLIENT_StartSearchDevices.restype = LLONG
            if hasattr(self.sdk, "CLIENT_StopSearchDevices"):
                self.sdk.CLIENT_StopSearchDevices.argtypes = [LLONG]
                self.sdk.CLIENT_StopSearchDevices.restype = BOOL

            print("[✔] NetSDK principal ('dhnetsdk.dll') cargado desde "
                  + ("\\dll\\netclient (versión nueva)." if self.sdk_compartido
                     else "\\dll (versión vieja de 2019)."))

            faltan_p2p = [n for n in DLL_SOPORTE_P2P if not os.path.exists(os.path.join(self.dll_dir, n))]
            if faltan_p2p:
                print("[!] Aviso: faltan estas DLL de soporte P2P en la carpeta \\dll:")
                print(f"    {', '.join(faltan_p2p)}")
                print("    dhnetsdk.dll las carga internamente solo cuando intentas un login")
                print("    P2P/Cloud (opción 5). Si faltan, ese login puede fallar por timeout")
                print("    sin que sea un problema de SN, usuario o contraseña.")
                print("    No vienen en el NetSDK público de Dahua: el login P2P va por dh-fwd")
                print("    (bin\\dh-fwd.exe). Si las tienes, ponlas en la carpeta \\dll.")

            # dhconfigsdk.dll, avnetsdk.dll y dhplay.dll de \dll ya no se cargan:
            # nada del programa las usaba y eran las de 2019 (código sin parches
            # en memoria para nada). NetClient carga su propia dhconfigsdk/play.dll
            # nuevas desde \dll\netclient.
            return True

        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[-] Error crítico al cargar las librerías desde la carpeta dll: {e}")
            return False

    def inicializar(self):
        if not self.sdk:
            return False
        if self.sdk_compartido and NETSDK_WRAPPER_DISPONIBLE:
            # Misma DLL que NetClient: la inicializa él una sola vez (InitEx) y
            # la cierra él al final; un segundo CLIENT_Init/Cleanup sobre la
            # misma instancia no hace falta.
            self.inicializado = self.inicializar_netclient()
            if self.inicializado:
                print("[✔] Entorno NetSDK inicializado con éxito.")
            return self.inicializado
        try:
            resultado = self.sdk.CLIENT_Init(None, 0)
            if resultado:
                self.inicializado = True
                print("[✔] Entorno NetSDK inicializado con éxito.")
                return True
            else:
                err = self.sdk.CLIENT_GetLastError()
                print(f"[-] CLIENT_Init falló. Error: 0x{err:08X}")
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[-] Error durante la inicialización: {e}")
        return False

    def inicializar_netclient(self):
        """Inicializa el wrapper oficial (paquete NetSDK) para las opciones 4 y 5.

        NetClient carga su propia dhnetsdk.dll empaquetada, pero esa DLL sigue
        necesitando encontrar P2PDll.dll/p35114_sdk.dll/dslalien.dll/SIPClient.dll
        para el login P2P (opción 5). Windows las busca, entre otros sitios, en
        el PATH del proceso — por eso seguimos añadiendo la carpeta \\dll (donde
        ya copiaste esas 4 DLL) al PATH antes de inicializar, aunque el login en
        sí no use el dhnetsdk.dll de esa carpeta.

        IMPORTANTE: el dhnetsdk.dll que vive en \\dll (usado para el broadcast
        crudo de la opción 3) es la versión vieja de ConfigTool (2019) y NO
        tiene LoginWithHighLevelSecurity/GetSoftwareVersion/CAMERA_STATE.
        NetClient necesita la versión NUEVA (la del wheel NetSDK-2.0.0.1 que
        tenés instalado). Por eso sus 6 DLL viven en la subcarpeta separada
        \\dll\\netclient — para no pisar ni mezclarse con la vieja de \\dll.
        """
        if self.netclient_listo:
            return True
        if not NETSDK_WRAPPER_DISPONIBLE:
            print(f"[-] El paquete oficial 'NetSDK' no está instalado o no se pudo importar "
                  f"({_NETSDK_WRAPPER_ERROR}). Instálalo con el .whl "
                  f"(NetSDK-2.0.0.1-py3-none-win_amd64.whl) para usar las opciones 4 y 5.")
            return False
        try:
            self.netclient_dll_dir = os.path.join(self.dll_dir, "netclient")

            _agregar_carpeta_dll(self.dll_dir)
            _agregar_carpeta_dll(self.netclient_dll_dir)

            # El wrapper oficial calcula, al importarse, las rutas de sus 6 DLL
            # como os.path.dirname(__file__)+"\\Libs\\win64\\..." (confirmado
            # leyendo el propio SDK_Struct.py instalado). Eso depende de dónde
            # quedó *instalado* el paquete NetSDK, y es justo el tipo de ruta
            # que un empaquetado con PyInstaller puede resolver mal o que no
            # existe en la máquina de destino si ahí no se instaló el mismo
            # paquete. Para que el script/ejecutable sea portable, se
            # sobreescriben esas 6 rutas para que apunten siempre a
            # \dll\netclient (la versión NUEVA del NetSDK: dhnetsdk.dll,
            # dhconfigsdk.dll, RenderEngine.dll, Infra.dll, ImageAlg.dll y
            # play.dll, copiados desde site-packages\NetSDK\Libs\win64\).
            if os.path.exists(self.netclient_dll_dir):
                import NetSDK.NetSDK as _netclient_mod
                _netclient_mod.netsdkdllpath = os.path.join(self.netclient_dll_dir, "dhnetsdk.dll")
                _netclient_mod.configdllpath = os.path.join(self.netclient_dll_dir, "dhconfigsdk.dll")
                _netclient_mod.rendersdkdllpath = os.path.join(self.netclient_dll_dir, "RenderEngine.dll")
                _netclient_mod.infrasdkdllpath = os.path.join(self.netclient_dll_dir, "Infra.dll")
                _netclient_mod.imagealgdllpath = os.path.join(self.netclient_dll_dir, "ImageAlg.dll")
                _netclient_mod.playsdkdllpath = os.path.join(self.netclient_dll_dir, "play.dll")
            else:
                print(f"[!] No existe {self.netclient_dll_dir}; NetClient usará las rutas "
                      f"que trae por defecto (dependen de dónde esté instalado el paquete "
                      f"NetSDK en esta máquina — no es portable así).")

            self.netclient = NetClient()
            resultado = self.netclient.InitEx()
            if resultado:
                self.netclient_listo = True
                print("[✔] NetClient (wrapper oficial NetSDK) inicializado correctamente.")
                return True
            else:
                print(f"[-] NetClient.InitEx falló: {self.netclient.GetLastErrorMessage()}")
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[-] Error crítico inicializando NetClient: {e}")
        return False

    @staticmethod
    def _obtener_ip_local():
        """Detecta la IP LAN 'real' de esta PC (la de la interfaz que usaría
        para salir a Internet), en vez de dejar que el SDK elija sola la
        interfaz para el broadcast. Se comprobó en la práctica que, en PCs
        con adaptadores virtuales extra (VirtualBox, VPN, Hyper-V, etc.),
        CLIENT_StartSearchDevices(cb, None, None) -- sin szLocalIp -- puede
        elegir el adaptador equivocado y entonces no llega ninguna respuesta,
        aunque el broadcast "arranque" sin error. No abre conexión real (UDP
        connect() solo consulta la tabla de rutas), así que es seguro e
        instantáneo incluso sin Internet.
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        except Exception:
            return None
        finally:
            s.close()

    def buscar_dispositivos_en_red(self):
        if not self.inicializado:
            print("[-] NetSDK no está inicializado.")
            return []

        print("\n[i] Buscando dispositivos Dahua en la red local (Broadcast)...")
        encontrados = []
        vistos = set()  # (ip, sn) ya reportados, para no duplicar

        ip_local = self._obtener_ip_local()
        if ip_local:
            print(f"    [i] Forzando búsqueda por el adaptador local: {ip_local}")
            local_ip_bytes = ip_local.encode("ascii")
        else:
            print("    [!] No se pudo detectar la IP local; se deja que el SDK elija sola "
                  "(puede fallar si hay varios adaptadores de red).")
            local_ip_bytes = None

        try:
            @CFUNCTYPE(None, POINTER(DEVICE_NET_INFO_EX), c_void_p)
            def sdk_device_callback(p_dev_info, p_user):
                try:
                    if not p_dev_info:
                        return
                    info = p_dev_info.contents

                    ip_str = info.szIP.decode('utf-8', errors='ignore').strip()
                    try:
                        ipaddress.IPv4Address(ip_str)
                    except Exception:
                        # Struct corrupta o respuesta basura (se vio pasar
                        # alguna vez en pruebas reales); se descarta en vez
                        # de mostrarla como un "equipo" con IP inválida.
                        return

                    sn_str = info.szSerialNo.decode('utf-8', errors='ignore').strip() or "Sin S/N"

                    # El equipo no siempre llena los mismos campos en cada
                    # respuesta de broadcast (se vio en pruebas reales:
                    # a veces trae el modelo en szDetailType, otras veces ese
                    # campo viene vacío y algún otro trae directamente el S/N
                    # repetido en vez de un nombre). Se prueban varios campos
                    # en orden y se descarta cualquiera que sea igual al S/N,
                    # porque eso claramente no es un nombre de modelo.
                    candidatos_modelo = [
                        info.szDetailType.decode('utf-8', errors='ignore').strip(),
                        info.szDevName.decode('utf-8', errors='ignore').strip(),
                        info.szDeviceType.decode('utf-8', errors='ignore').strip(),
                    ]
                    dev_str = next(
                        (c for c in candidatos_modelo if c and c != sn_str),
                        "Dahua Genérico"
                    )
                    estado_init = _describir_init_status(info.byInitStatus)

                    clave = (ip_str, sn_str)
                    if clave in vistos:
                        return
                    vistos.add(clave)

                    mac_str = info.szMac.decode('utf-8', errors='ignore').strip() or "N/D"
                    vendor_str = info.szVendor.decode('utf-8', errors='ignore').strip() or "N/D"
                    submask_str = info.szSubmask.decode('utf-8', errors='ignore').strip() or "N/D"
                    gateway_str = info.szGateway.decode('utf-8', errors='ignore').strip() or "N/D"
                    grupo_str = info.szMachineGroup.decode('utf-8', errors='ignore').strip() or "N/D"
                    pais_str = info.szCountryCode.decode('utf-8', errors='ignore').strip() or "N/D"

                    dev_info = {
                        "destino": ip_str,
                        "puerto": str(info.nHttpPort) if info.nHttpPort else "37777",
                        # Puerto NetSDK (TCP) del equipo: el de arriba es el web. Para la opción 11.
                        "_puerto_sdk": str(info.nPort) if 0 < info.nPort < 65536 else "37777",
                        "modelo": dev_str,
                        "serial": sn_str,
                        "tipo_dispositivo": "N/D (autodescubrimiento no reporta tipo)",
                        "firmware": info.szDevSoftVersion.decode('utf-8', errors='ignore').strip() or "N/D",
                        "ip_lan": ip_str,
                        "ip_wan": "Local",
                        "usuarios": "N/A",
                        "camaras": "Detectado por Broadcast",
                        "metodo": "NetSDK SearchDevice",
                        "estado_init": estado_init,
                        # --- Todo lo demás que viene gratis en la respuesta
                        # de broadcast (DEVICE_NET_INFO_EX), sin login:
                        "mac": mac_str,
                        "vendor": vendor_str,
                        "submask": submask_str,
                        "gateway": gateway_str,
                        "dhcp": "Sí" if info.bDhcpEn else "No",
                        "definicion": _describir_definicion(info.byDefinition),
                        "canales_video_in": info.wVideoInputCh,
                        "canales_video_out": info.wVideoOutputCh,
                        "canales_alarma_in": info.wAlarmInputCh,
                        "canales_alarma_out": info.wAlarmOutputCh,
                        "reset_pwd": _describir_reset_pwd(info.byPwdResetWay),
                        "_init_raw": int(info.byInitStatus),
                        "_reset_raw": int(info.byPwdResetWay),
                        "grupo_maquina": grupo_str,
                        "pais": pais_str,
                        "origen": _describir_abroad_info(info.byAbroadInfo),
                    }
                    encontrados.append(dev_info)
                    print(f"    [+] Encontrado -> IP: {ip_str} | S/N: {sn_str} | Estado: {estado_init}")
                except Exception as e_cb:
                    # Antes esto era "except: pass" y se tragaba cualquier error
                    # sin avisar (por ejemplo si el struct no coincidiera con
                    # el real y el .decode() reventara) — dejaba parecer que
                    # "no se encontró nada" cuando en realidad el callback sí
                    # se disparaba pero fallaba adentro. Ahora se imprime.
                    print(f"    [!] Error procesando un dispositivo detectado: {e_cb}")

            if hasattr(self.sdk, "CLIENT_StartSearchDevices"):
                handle = self.sdk.CLIENT_StartSearchDevices(sdk_device_callback, None, local_ip_bytes)
                if not handle:
                    err = self.sdk.CLIENT_GetLastError() if hasattr(self.sdk, "CLIENT_GetLastError") else 0
                    print(f"    [!] CLIENT_StartSearchDevices devolvió 0 (no arrancó). Error: 0x{err:08X}")
                else:
                    print(f"    [i] Búsqueda iniciada (handle=0x{handle:X}). Esperando respuestas...")
                import time
                time.sleep(4.0)
                if handle and hasattr(self.sdk, "CLIENT_StopSearchDevices"):
                    try:
                        self.sdk.CLIENT_StopSearchDevices(handle)
                    except Exception as e_stop:
                        print(f"    [!] Error al detener la búsqueda: {e_stop}")
            else:
                print("[-] La función de búsqueda por broadcast no está expuesta en esta versión de la DLL.")

        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[-] Error durante la búsqueda local: {e}")

        return encontrados

    def _login_alto_nivel(self, ip_o_sn, puerto, usuario, password, modo, etiqueta, silencioso=False):
        """Login único, compartido por las opciones 4 (TCP/IP directa) y 5 (P2P/SN),
        usando el wrapper oficial LoginWithHighLevelSecurity. Devuelve
        (login_id, device_info, error_msg, dt) — login_id=0 si falló.

        silencioso=True se usa cuando se están probando varias IPs en
        paralelo (escaneo de segmento): con varios hilos imprimiendo a la vez
        estos avisos ("Conectando...", "Esperando respuesta... Ns") se
        entrelazan y ensucian la consola sin aportar nada útil, así que se
        omiten y solo queda el resumen final por IP."""
        stuIn = NET_IN_LOGIN_WITH_HIGHLEVEL_SECURITY()
        stuIn.dwSize = sizeof(NET_IN_LOGIN_WITH_HIGHLEVEL_SECURITY)
        stuIn.szIP = ip_o_sn.encode('utf-8')
        stuIn.nPort = puerto
        stuIn.szUserName = usuario.encode('utf-8')
        stuIn.szPassword = password.encode('utf-8')
        stuIn.emSpecCap = modo
        stuIn.pCapParam = None  # confirmado en SDK_Struct.py para TCP (0) y P2P (19)

        stuOut = NET_OUT_LOGIN_WITH_HIGHLEVEL_SECURITY()
        stuOut.dwSize = sizeof(NET_OUT_LOGIN_WITH_HIGHLEVEL_SECURITY)

        if not silencioso:
            print(f"\n[i] {etiqueta}...")

        # LoginWithHighLevelSecurity es una llamada bloqueante del SDK sin
        # timeout configurable en este struct: si el equipo remoto no
        # responde a nivel de protocolo (aunque el puerto TCP esté abierto),
        # puede quedar así varios minutos sin dar ninguna señal de vida. Para
        # no parecer "trabado", se corre en un hilo aparte y mientras tanto
        # se va mostrando un contador de segundos en la misma línea.
        resultado = {}

        def _hacer_login():
            resultado["valor"] = self.netclient.LoginWithHighLevelSecurity(stuIn, stuOut)

        # Login contra 127.0.0.1 = a través del túnel P2P (tunel_37777.py):
        # cada paquete va y viene por la nube, y el timeout de conexión por
        # defecto del SDK (5 s, visto real: "登录超时" a los 5.0 s) no alcanza.
        # Se sube solo para este caso y se restaura después, para no alargar
        # los escaneos de segmentos con IPs que no responden.
        por_tunel = str(ip_o_sn).startswith("127.")
        sdk_login = getattr(self.netclient, "sdk", None)
        if por_tunel and sdk_login is not None and hasattr(sdk_login, "CLIENT_SetConnectTime"):
            sdk_login.CLIENT_SetConnectTime(30000, 1)
            if not silencioso:
                print("    [i] Destino local (túnel P2P): se espera hasta 30 s por el login.")

        t0 = time.time()
        hilo = threading.Thread(target=_hacer_login, daemon=True)
        hilo.start()

        # Nota: se imprime cada tick en su PROPIA línea (con salto de línea
        # normal), no pisando la anterior con "\r". El wrapper de NetSDK
        # puede imprimir su propio mensaje de error por su cuenta apenas el
        # login termina, en un momento que no controlamos desde este hilo;
        # con "\r" ese texto puede quedar pegado al final del contador. Con
        # líneas nuevas eso ya no pasa: en el peor caso queda una línea de
        # más, nunca texto superpuesto.
        segundos = 0
        while hilo.is_alive():
            hilo.join(timeout=1.0)
            if hilo.is_alive():
                segundos += 1
                if not silencioso:
                    print(f"    [i] Esperando respuesta del equipo... {segundos}s "
                          f"(seguimos vivos, el SDK no tiene timeout propio)", flush=True)

        dt = time.time() - t0
        if por_tunel and sdk_login is not None and hasattr(sdk_login, "CLIENT_SetConnectTime"):
            sdk_login.CLIENT_SetConnectTime(5000, 1)
        login_id, device_info, error_msg = resultado.get("valor", (0, None, "Sin respuesta"))
        return login_id, device_info, error_msg, dt

    def _leer_info_extra(self, login_id, num_canales):
        """Datos adicionales reales, tras un login ya exitoso: hora del equipo
        (GetDevConfig/TIMECFG, la única opción documentada) y estado de cada
        canal/cámara (QueryDevInfo/NET_QUERY_GET_CAMERA_STATE). Ninguna de las
        dos requiere adivinar nada: structs y llamada confirmados contra tu
        propio SDK_Struct.py/SDK_Enum.py y el código fuente del wrapper."""
        hora_txt = "No disponible"
        try:
            t = NET_TIME()
            ok = self.netclient.GetDevConfig(
                login_id, int(EM_DEV_CFG_TYPE.TIMECFG), -1, t, sizeof(NET_TIME),
                self.timeout_consulta
            )
            if ok:
                hora_txt = (f"{t.dwYear:04d}-{t.dwMonth:02d}-{t.dwDay:02d} "
                            f"{t.dwHour:02d}:{t.dwMinute:02d}:{t.dwSecond:02d}")
                # Hora de esta PC en el mismo momento: el desfase se calcula
                # contra esta, no contra la hora en que se arma el informe.
                self._hora_pc_lectura = f"{datetime.now():%Y-%m-%d %H:%M:%S}"
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[i] No se pudo leer la hora del equipo: {e}")

        camaras_txt = "No disponible"
        try:
            max_num = max(int(num_canales), 1)
            info_array = (NET_CAMERA_STATE_INFO * max_num)()

            stuIn = NET_IN_GET_CAMERA_STATEINFO()
            stuIn.dwSize = sizeof(NET_IN_GET_CAMERA_STATEINFO)
            stuIn.bGetAllFlag = True

            stuOut = NET_OUT_GET_CAMERA_STATEINFO()
            stuOut.dwSize = sizeof(NET_OUT_GET_CAMERA_STATEINFO)
            stuOut.nMaxNum = max_num
            stuOut.pCameraStateInfo = ctypes.cast(info_array, POINTER(NET_CAMERA_STATE_INFO))

            ok = self.netclient.QueryDevInfo(
                login_id, int(EM_QUERY_DEV_INFO_TYPE.CAMERA_STATE), stuIn, stuOut,
                None, self.timeout_consulta
            )
            if ok:
                nombres_estado = {e.value: e.name for e in EM_CAMERA_STATE_TYPE}
                partes = []
                for i in range(stuOut.nValidNum):
                    # nChannel es el índice interno del SDK (0-based); se
                    # muestra +1 para que coincida con la numeración que se
                    # ve en la interfaz del propio DVR (Canal 1, 2, 3...).
                    ch = info_array[i].nChannel
                    estado = nombres_estado.get(info_array[i].emConnectionState, "DESCONOCIDO")
                    partes.append(f"Canal {ch + 1}: {estado}")
                if partes:
                    # Una línea por canal (igual que nombres/resolución), para
                    # que se lea bien con muchos canales en vez de todo junto.
                    camaras_txt = "\n".join(partes)
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[i] No se pudo leer el estado de las cámaras: {e}")

        return hora_txt, camaras_txt

    def _leer_firmware(self, login_id):
        """Versión de firmware real, vía CLIENT_GetSoftwareVersion (expuesta como
        NetClient.GetSoftwareVersion en este wrapper, confirmado con hasattr).
        Devuelve el texto a mostrar en el campo 'firmware' del reporte."""
        try:
            stuIn = NET_IN_GET_SOFTWAREVERSION_INFO()
            stuIn.dwSize = sizeof(NET_IN_GET_SOFTWAREVERSION_INFO)
            stuOut = NET_OUT_GET_SOFTWAREVERSION_INFO()
            stuOut.dwSize = sizeof(NET_OUT_GET_SOFTWAREVERSION_INFO)

            ok = self.netclient.GetSoftwareVersion(login_id, stuIn, stuOut, self.timeout_consulta)
            if not ok:
                return f"No disponible ({self.netclient.GetLastErrorMessage()})"

            version = stuOut.szVersion.decode('latin-1', errors='ignore').strip('\x00').strip()
            web_version = stuOut.szWebVersion.decode('latin-1', errors='ignore').strip('\x00').strip()
            b = stuOut.stuBuildDate
            fecha_txt = f"{b.dwYear:04d}-{b.dwMonth:02d}-{b.dwDay:02d}" if b.dwYear else ""

            partes = [version] if version else ["Desconocida"]
            if fecha_txt:
                partes.append(f"(build {fecha_txt})")
            if web_version:
                partes.append(f"| Web: {web_version}")
            return " ".join(partes)
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    def _leer_modelo_real(self, login_id):
        """Modelo real del equipo (ej. "IPC-HDW1239T1-A-LED") vía
        CLIENT_QueryDevState(DH_DEVSTATE_SOFTWARE, ...) - la llamada de bajo
        nivel (self.sdk, no self.netclient) que ya estaba preparada
        (argtypes/restype fijados en cargar_sdks) pero nunca se usaba.

        Sirve como alternativa a la consulta HTTP a magicBox.cgi para sacar
        el modelo: esa consulta falla y cae a "Dahua Genérico" cuando el
        puerto 80 de la IP pública no llega al equipo sino a un router/ISP
        (visto en pruebas reales contra equipos con solo el 37777
        reenviado). Esta consulta, en cambio, viaja por la misma conexión
        NetSDK ya autenticada, sin depender de otro puerto/protocolo.

        DHDEV_VERSION_INFO no está verificada byte a byte contra el SDK real
        (está reconstruida de documentación pública), así que devuelve None
        (para que el llamador caiga al texto genérico) ante cualquier
        problema, PERO mientras se termina de confirmar esto imprime por qué
        falló en cada caso, en vez de fallar en silencio - una vez
        confirmado que funciona bien, se puede quitar ese detalle."""
        if not (self.sdk and self.inicializado):
            print("[i] Modelo real (plan B): no disponible (SDK crudo no inicializado).")
            return None
        if not hasattr(self.sdk, "CLIENT_QueryDevState"):
            print("[i] Modelo real (plan B): 'dhnetsdk.dll' no expone CLIENT_QueryDevState.")
            return None
        try:
            info = DHDEV_VERSION_INFO()
            bytes_devueltos = c_int(0)
            ok = self.sdk.CLIENT_QueryDevState(
                login_id, DH_DEVSTATE_SOFTWARE, byref(info), sizeof(info),
                byref(bytes_devueltos), 5000
            )
            if not ok:
                # Confirmado real: las cámaras IP no soportan esta consulta
                # (GetLastError=0x80000004); no se avisa en consola porque
                # pasaba en todos los equipos y solo agregaba ruido.
                return None
            crudo = bytes(info.szDevType)
            modelo = crudo.decode('latin-1', errors='ignore').strip('\x00').strip()
            if not _modelo_valido(modelo):
                print(f"[i] Modelo real (plan B): szDevType no trae un modelo ({modelo!r}). "
                      f"Bytes crudos: {crudo!r}")
                return None
            return modelo
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[i] Modelo real (plan B): excepción {type(e).__name__}: {e}")
            return None

    def _leer_modelo_via_config_general(self, login_id):
        """Tercer intento para el modelo real, vía GetNewDevConfig con
        CFG_CMD_TYPE.DEV_GENERRAL (valor confirmado: "General"). Se usa
        cuando tanto la consulta HTTP (bloqueada por el router en equipos
        remotos) como CLIENT_QueryDevState (plan B, no soportado en cámaras
        IP standalone - confirmado con GetLastError=0x80000004) fallan.

        Es la config general del equipo (no por canal), así que se asume
        que 'table' viene como un único objeto, igual que con NTP - tampoco
        confirmado byte a byte, así que si no aparece ningún campo de
        modelo reconocido se imprime el JSON crudo (o las claves recibidas)
        en vez de inventar un resultado."""
        try:
            tam_buffer = 1024 * 8
            buffer_salida = create_string_buffer(tam_buffer)
            ok = self.netclient.GetNewDevConfig(
                login_id, "General", -1, buffer_salida, tam_buffer, 0, self.timeout_consulta
            )
            if not ok:
                print(f"[i] Modelo real (plan C, config General): no disponible "
                      f"({self.netclient.GetLastErrorMessage()})")
                return None

            crudo = buffer_salida.value.decode('utf-8', errors='ignore').strip()
            if not crudo:
                print("[i] Modelo real (plan C, config General): respuesta vacía.")
                return None

            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                print(f"[i] Modelo real (plan C, config General): no es JSON: {crudo[:300]}")
                return None

            parametros = data.get("params", data) if isinstance(data, dict) else data
            tabla = parametros.get("table", parametros) if isinstance(parametros, dict) else parametros
            if isinstance(tabla, list) and len(tabla) == 1:
                tabla = tabla[0]

            if isinstance(tabla, dict):
                # "MachineName" SE DESCARTÓ como candidato: se confirmó contra
                # un equipo real que ahí viene el nombre que el instalador le
                # puso al equipo/canal (ej. "ALMACEN_PRINCIPAL"), no el
                # modelo de hardware - se aceptó por error en una versión
                # anterior y contaminó el campo "Modelo" del reporte.
                # Confirmado en pruebas reales (5 equipos, 03/10) que esta
                # config no trae ningún campo de modelo (solo LocalNo,
                # MachineName y la política de bloqueo de login), así que ya
                # no se vuelca su contenido en consola; se deja el intento por
                # si algún firmware sí lo trae.
                modelo = tabla.get("DeviceType") or tabla.get("DeviceModel") or tabla.get("Model")
                return modelo if _modelo_valido(modelo) else None

            print(f"[i] Modelo real (plan C, config General): formato inesperado: {crudo[:300]}")
            return None
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[i] Modelo real (plan C, config General): excepción {type(e).__name__}: {e}")
            return None

    def _leer_usuarios(self, login_id):
        """Usuarios configurados en el equipo, vía CLIENT_QueryUserInfoEx
        (expuesto como NetClient.QueryUserInfoEx). NET_A_USER_MANAGE_INFO_EX
        y sus structs anidados (NET_A_USER_INFO_EX, NET_A_USER_GROUP_INFO_EX)
        ya vienen definidos por el paquete NetSDK; no dwSize en el struct
        raíz (confirmado con inspect.getsource, no lleva ese campo)."""
        try:
            info = NET_A_USER_MANAGE_INFO_EX()
            ok, err = self._llamar_con_reintento(
                self.netclient.QueryUserInfoEx, login_id, info, self.timeout_consulta)
            if not ok:
                return f"No disponible ({err})"

            grupos = {}
            for i in range(info.dwGroupNum):
                g = info.groupList[i]
                grupos[g.dwID] = g.name.decode('latin-1', errors='ignore').strip('\x00').strip()

            nombres_permiso = {}
            for i in range(min(info.dwRightNum, 100)):
                r = info.rightList[i]
                nombres_permiso[r.dwID] = r.name.decode('latin-1', errors='ignore').strip('\x00').strip()

            partes, detalle = [], []
            for i in range(info.dwUserNum):
                u = info.userList[i]
                nombre = u.name.decode('latin-1', errors='ignore').strip('\x00').strip() or "(sin nombre)"
                grupo = grupos.get(u.dwGroupID, f"grupo {u.dwGroupID}")
                partes.append(f"{nombre} ({grupo})")
                permisos = [nombres_permiso.get(u.rights[k], str(u.rights[k]))
                            for k in range(min(u.dwRightNum, 100))]
                campo = u.passWord.decode('latin-1', errors='ignore').strip('\x00')
                # Visto real 02/11/2026: muchos firmwares devuelven "******" en
                # lugar de la clave. Eso es la clave OCULTA, no entregada.
                log.debug("Usuario %s: campo de clave %s", nombre,
                          "vacío" if not campo.strip() else "solo asteriscos"
                          if re.fullmatch(r"\*+", campo.strip())
                          else f"{len(campo.strip())} caracteres que NO son asteriscos")
                if re.fullmatch(r"\*+", campo.strip()):
                    campo = ""
                n_permisos = min(u.dwRightNum, 100)
                detalle.append({
                    "id": u.dwID, "id_grupo": u.dwGroupID, "n_permisos": n_permisos,
                    "permisos_crudos": permisos,
                    "largo_clave": len(campo.strip()) if campo.strip() else 0,
                    "nombre": nombre, "grupo": grupo,
                    "permisos": _resumir_permisos(permisos),
                    # Nunca se guarda ni se muestra la clave: solo si el equipo
                    # la entrega en la consulta (fallo de seguridad en sí) y en
                    # qué forma, comparándola en memoria con la usada para entrar.
                    "clave_visible": bool(campo.strip()),
                    "clave_formato": _formato_clave_entregada(
                        campo, nombre, getattr(self, "_credencial_actual", None)),
                    # Para relacionar cuentas entre equipos sin ver la clave: huella
                    # con un secreto de esta PC (no se puede revertir ni probar
                    # claves contra ella sin ese secreto).
                    "clave_huella": _huella_clave(campo) if campo.strip() else None,
                    "clave_igual_a_la_usada": bool(
                        campo.strip() and getattr(self, "_credencial_actual", None)
                        and campo == self._credencial_actual[1]),
                    "multisesion": bool(u.dwFouctionMask & 1),
                    "nota": u.memo.decode('latin-1', errors='ignore').strip('\x00').strip(),
                })
            self._usuarios_lista = detalle

            if not partes:
                return "0 usuarios"
            return f"{info.dwUserNum} usuario(s): " + ", ".join(partes)
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    def _leer_usuarios_onvif(self, login_id):
        """Usuarios ONVIF (cuenta aparte de los usuarios normales del
        equipo), vía CLIENT_GetOnvifUserInfoAll. Confirmado con
        inspect.getsource()/_fields_ contra el entorno real: stuUserInfo es
        un arreglo fijo de 20 (NET_ONVIF_USER_INFO_Array_20), no un puntero,
        así que no hay buffer que reservar/liberar como en GetChannelInfo.
        Por seguridad, nunca se imprime szPassword tal cual (aunque el SDK
        lo devolviera en claro); solo se avisa SI viene con algo cargado,
        porque eso ya sería un hallazgo en sí mismo."""
        try:
            stuIn = NET_IN_GETONVIF_USERINFO_ALL_INFO()
            stuIn.dwSize = sizeof(NET_IN_GETONVIF_USERINFO_ALL_INFO)
            stuOut = NET_OUT_GETONVIF_USERINFO_ALL_INFO()
            stuOut.dwSize = sizeof(NET_OUT_GETONVIF_USERINFO_ALL_INFO)

            ok, err = self._llamar_con_reintento(
                self.netclient.GetOnvifUserInfoAll, login_id, stuIn, stuOut, self.timeout_consulta)
            if not ok:
                return f"No disponible ({err})"

            partes = []
            for i in range(stuOut.nRetUserInfoNumber):
                u = stuOut.stuUserInfo[i]
                nombre = u.szName.decode('latin-1', errors='ignore').strip('\x00').strip() or "(sin nombre)"
                clave_onvif = u.szPassword.decode('latin-1', errors='ignore').strip('\x00').strip()
                # "******" = oculta (visto real 02/11/2026 en la consulta de usuarios).
                tiene_pwd_expuesta = bool(clave_onvif) and not re.fullmatch(r"\*+", clave_onvif)
                # Solo la forma, nunca el valor: para confirmar qué devuelve el equipo.
                log.debug("ONVIF %s: campo de clave %s", nombre,
                          "vacío" if not clave_onvif else "solo asteriscos"
                          if not tiene_pwd_expuesta else f"{len(clave_onvif)} caracteres que NO son asteriscos")
                etiqueta = f"{nombre}" + (" [¡contraseña visible en la consulta!]" if tiene_pwd_expuesta else "")
                partes.append(etiqueta)

            if not partes:
                return "0 usuarios ONVIF"
            return f"{stuOut.nRetUserInfoNumber} usuario(s) ONVIF: " + ", ".join(partes)
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    def _leer_canales_detalle(self, login_id, num_canales):
        """Nombre/estado de cada canal, vía CLIENT_GetChannelInfo (expuesto
        como NetClient.GetChannelInfo), junto con la identificación del
        dispositivo remoto conectado a ese canal (tipo/modelo, serie, IP,
        MAC y firmware) cuando el NVR la tiene disponible - campos
        confirmados contra NET_GET_CHANNEL_INFO._fields_ del entorno real
        (szDeviceType, szDeviceClass, szSerialNo, szIP, szMac,
        szDevSoftVersion). No incluye resolución: ese dato no está en este
        struct, haría falta otra consulta (capacidades de encode por canal)
        que todavía no se confirmó.

        Esto solo tiene sentido en un NVR/DVR con canales IP: en una cámara
        standalone esta llamada falla con "device not found com interface"
        (ya visto en pruebas anteriores), lo cual es el comportamiento
        esperado, no un error a corregir."""
        try:
            max_num = max(int(num_canales), 1)
            arr = (NET_GET_CHANNEL_INFO * max_num)()

            stuIn = NET_IN_GET_CHANNEL_INFO()
            stuIn.dwSize = sizeof(NET_IN_GET_CHANNEL_INFO)

            stuOut = NET_OUT_GET_CHANNEL_INFO()
            stuOut.dwSize = sizeof(NET_OUT_GET_CHANNEL_INFO)
            stuOut.nMaxCount = max_num
            stuOut.pstuChannelInfo = ctypes.cast(arr, POINTER(NET_GET_CHANNEL_INFO))

            ok, _ = self._llamar_con_reintento(
                self.netclient.GetChannelInfo, login_id, stuIn, stuOut, self.timeout_consulta)
            if not ok:
                # CLIENT_GetChannelInfo no está soportado en varios XVR/DVR
                # (responden "does not support current operation"). El detalle
                # de canales ya se cubre con Nombres de canal, Estado cámaras,
                # Resolución y Cámaras IP, así que se omite el campo en vez de
                # ensuciar el reporte con "No disponible (...)".
                return None

            def _txt(campo):
                return campo.decode('latin-1', errors='ignore').strip('\x00').strip()

            partes = []
            for i in range(stuOut.nRetCount):
                c = arr[i]
                # nRemoteChannel es el índice interno del SDK (0-based); se
                # muestra +1 para que coincida con la numeración de la
                # interfaz del propio DVR (Canal 1, 2, 3...).
                num_canal = c.nRemoteChannel + 1
                if not c.byUsed:
                    partes.append(f"Canal {num_canal}: sin cámara configurada")
                    continue
                nombre = _txt(c.szName) or f"Canal {num_canal}"
                estado = "En línea" if c.byOnline else "Fuera de línea"
                detalle = [f"{nombre} ({estado})"]
                tipo = _txt(c.szDeviceType)
                clase = _txt(c.szDeviceClass)
                if tipo or clase:
                    detalle.append(f"Modelo: {tipo or clase}")
                serie = _txt(c.szSerialNo)
                if serie:
                    detalle.append(f"Serial: {serie}")
                ip = _txt(c.szIP)
                if ip:
                    detalle.append(f"IP: {ip}")
                mac = _txt(c.szMac)
                if mac:
                    detalle.append(f"MAC: {mac}")
                firmware = _txt(c.szDevSoftVersion)
                if firmware:
                    detalle.append(f"Firmware: {firmware}")
                partes.append(", ".join(detalle))

            # En cascada (una línea por canal) en vez de todo junto separado
            # por " | ", para que se pueda leer con varios canales.
            return "\n".join(partes) if partes else "Sin canales reportados"
        except Exception:
            return None

    def _leer_titulos_canal(self, login_id):
        """Nombre configurado de cada canal (ej. el que se ve superpuesto en
        el video), vía la interfaz JSON más nueva GetNewDevConfig. Se usa
        esta en vez de GetChannelInfo porque esa última está pensada para
        canales REMOTOS de un NVR y falla con "device not found com
        interface" en cámaras standalone - confirmado contra el entorno
        real: inspect.getsource(NetClient.GetNewDevConfig) y el valor real
        de CFG_CMD_TYPE.CHANNELTITLE ("ChannelTitle"). El canal -1 (todos)
        sigue el mismo patrón ya usado en _leer_info_extra con TIMECFG.

        El formato exacto del JSON de respuesta de Dahua para este comando
        no se pudo confirmar sin probarlo contra un equipo real, así que si
        no calza con ninguna de las formas esperadas, se devuelve el texto
        crudo en vez de fallar en silencio - eso permite ajustar el parseo
        con un caso real en vez de adivinar."""
        try:
            tam_buffer = 1024 * 16
            buffer_salida = create_string_buffer(tam_buffer)
            ok = self.netclient.GetNewDevConfig(
                login_id, "ChannelTitle", -1, buffer_salida, tam_buffer, 0, self.timeout_consulta
            )
            if not ok:
                return f"No disponible ({self.netclient.GetLastErrorMessage()})"

            crudo = buffer_salida.value.decode('utf-8', errors='ignore').strip()
            if not crudo:
                return "Sin datos de título de canal"

            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                return f"Respuesta no reconocida (no es JSON): {crudo[:200]}"

            # Forma real confirmada contra un equipo (respuesta tipo RPC):
            # {"id": ..., "params": {"table": [{"Name": "..."}]}, "result": true}
            # La lista de canales va anidada bajo "params" -> "table".
            if isinstance(data, list):
                lista = data
            elif isinstance(data, dict):
                parametros = data.get("params", data)
                if isinstance(parametros, dict):
                    lista = parametros.get("table") or parametros.get("ChannelTitle") or [parametros]
                else:
                    lista = parametros if isinstance(parametros, list) else [parametros]
            else:
                lista = [data]

            nombres = []
            for idx, item in enumerate(lista):
                if isinstance(item, dict):
                    nombre = (item.get("Name") or item.get("Title")
                              or item.get("ChannelTitle") or str(item))
                else:
                    nombre = str(item)
                # idx es la posición en la lista (0-based); se muestra +1
                # para que coincida con la numeración de la interfaz del
                # propio DVR (Canal 1, 2, 3...), igual que en los otros
                # campos por canal.
                nombres.append(f"Canal {idx + 1}: {nombre}")

            # En cascada (una línea por canal) en vez de todo junto separado
            # por comas, para que se pueda leer con varios canales.
            return "\n".join(nombres) if nombres else f"Respuesta sin reconocer: {crudo[:200]}"
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    def _leer_resolucion_canal(self, login_id, num_canales=None):
        """Resolución configurada por canal (stream principal), vía
        GetNewDevConfig con CFG_CMD_TYPE.CMD_ENCODE (valor confirmado contra
        el entorno real: "Encode"). Sigue el mismo patrón que ChannelTitle:
        'table' trae un elemento por canal (canal -1 = todos).

        Estructura confirmada contra equipos reales: cada canal trae
        'MainFormat' (stream principal, varios perfiles día/noche/alarma,
        todos con la misma resolución), 'ExtraFormat' (sub-stream, casi
        siempre en baja resolución tipo D1 - NO es la resolución real de la
        cámara aunque parezca, ya se confirmó este error con equipos IP que
        devolvían 'D1') y 'SnapFormat' (resolución de la foto/snapshot). El
        campo real es 'Video.CustomResolutionName' (o 'Video.Width'/'Height'
        si ese no viene) dentro del primer elemento de cada array.

        Prioridad: MainFormat (stream principal) primero; si el equipo no lo
        expone (confirmado real en un intercomunicador/control de acceso que
        solo trae ExtraFormat y SnapFormat), se usa SnapFormat, y como último
        recurso ExtraFormat (marcado como sub-stream para no confundirlo con
        la resolución real de la cámara). Si ninguno aparece, se devuelve el
        JSON crudo del canal en vez de adivinar.

        Tamaño de buffer: confirmado con pruebas reales que 32 KB no alcanza
        para un equipo de 16 canales (el SDK devuelve 'There is no
        sufficient buffer' en vez de truncar o avisar cuánto necesitaba), a
        pesar de haber andado bien antes con menos canales. En vez de subir
        a un tamaño fijo más grande (que podría volver a quedarse corto en
        un equipo de 32/64+ canales), se usa _consultar_config_con_reintento,
        que agranda el buffer solo si hace falta - sirve para cualquier
        cantidad de canales sin tener que adivinar de antemano."""
        try:
            crudo, error = self._consultar_config_con_reintento(login_id, "Encode")
            if crudo is None:
                return f"No disponible ({error})"
            if not crudo:
                return "Sin datos de encode/resolución"

            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                return f"Respuesta no reconocida (no es JSON): {crudo[:200]}"

            if isinstance(data, list):
                lista = data
            elif isinstance(data, dict):
                parametros = data.get("params", data)
                if isinstance(parametros, dict):
                    lista = parametros.get("table") or parametros.get("Encode") or [parametros]
                else:
                    lista = parametros if isinstance(parametros, list) else [parametros]
            else:
                lista = [data]

            def _resolucion_de_formato(fmt_lista):
                """Toma el primer perfil de un array MainFormat/ExtraFormat/
                SnapFormat y devuelve su resolución: CustomResolutionName si
                está, o 'AnchoxAlto' armado desde Width/Height si no."""
                if not fmt_lista or not isinstance(fmt_lista, list):
                    return None
                primero = fmt_lista[0]
                if not isinstance(primero, dict):
                    return None
                video = primero.get("Video")
                if not isinstance(video, dict):
                    return None
                nombre = video.get("CustomResolutionName")
                if nombre:
                    return str(nombre)
                ancho, alto = video.get("Width"), video.get("Height")
                if ancho and alto:
                    return f"{ancho}x{alto}"
                return None

            partes = []
            for idx, item in enumerate(lista):
                if item is None:
                    # Canal sin cámara asignada (habitual en NVR con canales
                    # libres): no hay config de encode, no es un error.
                    partes.append(f"Canal {idx + 1}: (sin cámara)")
                    continue
                if not isinstance(item, dict):
                    partes.append(f"Canal {idx + 1}: dato inesperado ({item})")
                    continue

                resolucion = _resolucion_de_formato(item.get("MainFormat"))
                fuente = "stream principal"
                if not resolucion:
                    resolucion = _resolucion_de_formato(item.get("SnapFormat"))
                    fuente = "snapshot"
                if not resolucion:
                    resolucion = _resolucion_de_formato(item.get("ExtraFormat"))
                    fuente = "sub-stream, baja resolución"

                if resolucion:
                    mpx = _calcular_megapixeles(resolucion)
                    sufijo_mpx = f" (≈{mpx} MPX)" if mpx else ""
                    partes.append(f"Canal {idx + 1}: {resolucion}{sufijo_mpx} [{fuente}]")
                else:
                    crudo_canal = json.dumps(item, ensure_ascii=False)[:400]
                    partes.append(f"Canal {idx + 1}: campo de resolución no identificado "
                                  f"| JSON: {crudo_canal}")

            # La tabla Encode trae una fila por cada ranura de canal que el
            # firmware puede direccionar (su capacidad, p.ej. 64) más algún
            # canal virtual al final. Se recorta al número real de canales del
            # equipo (nChanNum) para no mostrar decenas de "(sin cámara)" de
            # relleno ni los índices internos (p.ej. el canal 67).
            try:
                tope = int(num_canales) if num_canales else 0
            except (TypeError, ValueError):
                tope = 0
            if tope > 0 and len(partes) > tope:
                partes = partes[:tope]
            return "\n".join(partes) if partes else f"Respuesta sin reconocer: {crudo[:200]}"
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    def _leer_camaras_ip(self, login_id):
        """Datos de las cámaras IP (canales tipo 'Remote') de un NVR/XVR, una
        línea por cámara: IP, modelo, nombre y MAC vía
        LogicDeviceManager.getCameraAll (la misma API que usa la web del
        equipo); serial y versión desde la config RemoteDevice si el firmware
        los expone. Los canales analógicos (BNC, tipo 'Local') se omiten.
        Devuelve una tupla (texto, desglose): 'texto' con una línea por cámara
        IP (o None si no hay), y 'desglose' el reparto de canales analógicos/IP
        (ej. "16 analógicos + 16 IP; 1 cámara IP conectada") o None."""
        params, err = self._rpc_web(login_id, "LogicDeviceManager.getCameraAll",
                                     tam_buffer=1024 * 256)
        if err or not isinstance(params, dict):
            return None, None
        camaras = params.get("camera")
        if not isinstance(camaras, list):
            return None, None

        # Serial/versión por IP desde RemoteDevice (getCameraAll no los trae en
        # varios firmwares). Puede venir vacío en equipos solo analógicos.
        extra_por_ip = {}
        try:
            crudo, _ = self._consultar_config_con_reintento(login_id, "RemoteDevice")
            data = json.loads(crudo) if isinstance(crudo, str) else crudo
            tabla = (data.get("params") or {}).get("table") if isinstance(data, dict) else None
            # 'table' puede venir como lista o como diccionario indexado por
            # UUID (ej. "uuid:System_CONFIG_NETCAMERA_INFO_16"); se normaliza.
            if isinstance(tabla, dict):
                entradas = [v for v in tabla.values() if isinstance(v, dict)]
            elif isinstance(tabla, list):
                entradas = [v for v in tabla if isinstance(v, dict)]
            else:
                entradas = []
            for ent in entradas:
                dinfo = ent.get("DeviceInfo") if isinstance(ent.get("DeviceInfo"), dict) else ent
                ip = ent.get("Address") or dinfo.get("Address")
                serial = dinfo.get("SerialNo") or ent.get("SerialNo")
                version = (dinfo.get("Version") or dinfo.get("SoftwareVersion")
                           or ent.get("Version") or ent.get("SoftwareVersion"))
                if ip and (serial or version):
                    extra_por_ip[ip] = {"serial": serial, "firmware": version}
        except Exception:
            log.debug("Error ignorado", exc_info=True)
            pass

        def _limpio(v, basura=()):
            return None if (v in (None, "") or v in basura) else v

        partes, rastros = [], 0
        for cam in camaras:
            if not isinstance(cam, dict) or cam.get("Type") != "Remote":
                continue  # 'Local' = canal analógico BNC; solo interesan los IP
            di = cam.get("DeviceInfo") if isinstance(cam.get("DeviceInfo"), dict) else {}
            ch = cam.get("UniqueChannel", cam.get("Channel"))
            ip = _limpio(di.get("Address"), ("192.168.0.0", "0.0.0.0"))
            modelo = _limpio(di.get("DeviceType"))
            nombre = _limpio(cam.get("Name")) or _limpio(di.get("Name"))
            mac = _limpio(di.get("Mac"), ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"))
            puerto = di.get("Port")
            serial = _limpio(di.get("SerialNo"))
            firmware = _limpio(di.get("Version")) or _limpio(di.get("SoftwareVersion"))
            ex = extra_por_ip.get(ip, {}) if ip else {}
            serial = serial or ex.get("serial")
            firmware = firmware or ex.get("firmware")
            # El equipo da la versión como "2.860...R,2025-10-30"; se muestra
            # como "2.860...R (build 2025-10-30)", igual que el firmware del DVR.
            if firmware and "," in firmware:
                ver, _, fecha = firmware.partition(",")
                firmware = f"{ver.strip()} (build {fecha.strip()})"

            # Ranura IP configurada pero sin cámara conectada (IP/modelo/serial
            # vacíos): se omite para no listar decenas de "Canal N: IP —".
            if not any((ip, modelo, serial, firmware, mac)):
                continue
            # Solo la MAC: el canal recuerda la cámara que tuvo antes (visto real
            # 01/11/2026, NVR5216 sin cámaras: 13 canales así). No es una cámara
            # agregada; se cuenta aparte en vez de listarla.
            if not any((ip, modelo, serial, firmware)):
                rastros += 1
                continue

            if ip:
                ip_txt = f"IP {ip}" + (f":{puerto}" if puerto and puerto not in (0, 37777) else "")
            else:
                ip_txt = "IP —"
            campos = [ip_txt,
                      f"Modelo {modelo}" if modelo else "Modelo —",
                      f"Serial {serial}" if serial else "Serial —",
                      f"FW {firmware}" if firmware else "FW —"]
            if mac:
                campos.append(f"MAC {mac}")
            etiqueta = (ch + 1) if isinstance(ch, int) else "?"
            nom = f" ({nombre})" if nombre else ""
            partes.append(f"Canal {etiqueta}{nom}: " + " | ".join(campos))

        # Desglose analógico/IP: 'Local' = entrada BNC analógica; 'Remote' =
        # canal IP. Más cuántas cámaras IP hay realmente conectadas.
        analogos = sum(1 for c in camaras if isinstance(c, dict) and c.get("Type") == "Local")
        ip_slots = sum(1 for c in camaras if isinstance(c, dict) and c.get("Type") == "Remote")
        trozos = []
        if analogos:
            trozos.append(f"{analogos} analógico{'s' if analogos != 1 else ''}")
        if ip_slots:
            trozos.append(f"{ip_slots} IP")
        desglose = " + ".join(trozos) if trozos else None
        if desglose and ip_slots:
            # Son las que tienen datos guardados, no las que funcionan ahora (visto
            # real: NVR5216 con 13 así y ninguna conectada); las conectadas se
            # suman después con el estado de cada canal.
            nconn = len(partes)
            desglose += (f"; {nconn} cámara{'s' if nconn != 1 else ''} IP "
                         f"configurada{'s' if nconn != 1 else ''}")
            if rastros:
                desglose += (f" (y {rastros} canal{'es' if rastros != 1 else ''} que solo recuerda"
                             f"{'n' if rastros != 1 else ''} la MAC de una cámara anterior)")

        texto = "\n".join(partes) if partes else None
        return texto, desglose

    def _auditar_credenciales_camaras(self, login_id, password_grabador):
        """Revisa las credenciales con las que el grabador se conecta a cada
        cámara IP. Muchos firmwares las devuelven en LogicDeviceManager.
        getCameraAll (o en la config RemoteDevice) en texto claro: ya eso es un
        hallazgo, y permite ver sin tocar las cámaras si alguna usa una
        contraseña débil/de fábrica o la misma que el grabador. Las contraseñas
        nunca se muestran ni se guardan; solo el resultado de la evaluación."""
        params, err = self._rpc_web(login_id, "LogicDeviceManager.getCameraAll",
                                     tam_buffer=1024 * 256)
        if err or not isinstance(params, dict) or not isinstance(params.get("camera"), list):
            return None
        camaras = []
        for cam in params["camera"]:
            if not isinstance(cam, dict) or cam.get("Type") != "Remote":
                continue
            di = cam.get("DeviceInfo") if isinstance(cam.get("DeviceInfo"), dict) else {}
            if not (di.get("Address") or di.get("SerialNo")) or di.get("Address") in ("0.0.0.0", "192.168.0.0"):
                continue
            ch = cam.get("UniqueChannel", cam.get("Channel"))
            camaras.append(((ch + 1) if isinstance(ch, int) else None,
                            di.get("UserName"), di.get("Password")))
        if not camaras:
            return None

        for c, _u, p in camaras:  # solo la forma, nunca el valor
            log.debug("Cámara canal %s: campo de clave %s", c,
                      "vacío" if p in (None, "") else "solo asteriscos"
                      if re.fullmatch(r"\*+", str(p)) else f"{len(str(p))} caracteres que NO son asteriscos")
        # "******" = oculta: no es una contraseña expuesta (igual que en usuarios).
        con_clave = [(c, u, p) for c, u, p in camaras
                     if p not in (None, "") and not re.fullmatch(r"\*+", str(p))]
        if not con_clave:
            return f"El grabador no expone las contraseñas de sus {len(camaras)} cámara(s) IP"

        debiles, repetidas = [], []
        for canal, usuario, clave in con_clave:
            motivo = _evaluar_credenciales_debiles(usuario, clave)
            if motivo:
                detalle = motivo[motivo.find("(") + 1:motivo.rfind(")")]
                debiles.append(f"Canal {canal} ({detalle})")
            elif password_grabador and clave == password_grabador:
                repetidas.append(canal)
        partes = [f"CONTRASEÑAS VISIBLES en la consulta para {len(con_clave)} de "
                  f"{len(camaras)} cámara(s) IP"]
        if debiles:
            partes.append("DÉBILES O DE FÁBRICA: " + ", ".join(debiles))
        if repetidas:
            partes.append("IGUAL A LA DEL GRABADOR: " + _rango_de_canales(repetidas))
        if not debiles and not repetidas:
            partes.append("ninguna débil ni repetida")
        return " | ".join(partes)

    # ---- Configuración por la API web (configManager), para leer y corregir ----
    def _rpc_leer_config(self, login_id, nombre):
        """configManager.getConfig por la conexión NetSDK. Devuelve la tabla
        (dict o lista) o None."""
        params, error = self._rpc_web(login_id, "configManager.getConfig", {"name": nombre})
        if params is None:
            log.debug("getConfig %s: %s", nombre, error)
            return None
        return params.get("table")

    def _rpc_guardar_config(self, login_id, nombre, tabla):
        """Guardaría la configuración en el equipo: sin código en el verificador."""
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)

    # Claves con que los firmwares Dahua guardan "sincronizar la hora de las
    # cámaras IP desde el grabador". No está documentado de forma única: se
    # busca en estas configs cualquier clave booleana que encaje y el contenido
    # queda en el log para afinarlo con equipos reales.
    # "IpcCheckTime": la web del grabador muestra la opción con el texto
    # sys.Ipcchecktime (lo encontró el usuario en un XVR real); se prueban
    # las variantes del nombre como config propia.
    # RemoteDeviceTimeSynchronization: confirmado en el código de la web de un
    # XVR5116H real (casilla "sys.Ipcchecktime" + "Intervalo", Period en minutos).
    _CONFIGS_HORA_IPC = ("RemoteDeviceTimeSynchronization", "IpcCheckTime", "IPCCheckTime",
                         "IPCTimeCheck", "NTP", "IPCTimeSync", "TimeSync", "General", "Locales")
    _PATRON_HORA_IPC = re.compile(r"(ipc|remote|camera|channel|device).*(time|sync|check)|"
                                  r"(sync|time|check).*(ipc|remote|camera)|timesync", re.I)

    def _leer_sincronizacion_hora_camaras(self, login_id):
        """Si el grabador ajusta la hora de sus cámaras IP. Devuelve (texto,
        ubicación) con ubicación = (config, ruta de claves) para poder
        activarlo, o None si el equipo no lo informa."""
        def _buscar(obj, ruta):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, bool) and self._PATRON_HORA_IPC.search(str(k)):
                        return ruta + [k], v
                    # {"IpcCheckTime": {"Enable": true, "Period": ...}}
                    if isinstance(v, dict) and isinstance(v.get("Enable"), bool)                             and self._PATRON_HORA_IPC.search(str(k)):
                        return ruta + [k, "Enable"], v["Enable"]
                    hallado = _buscar(v, ruta + [k])
                    if hallado:
                        return hallado
            return None

        # Visto en la web de un XVR real: la opción vive en la config
        # "SyncLocalityConfig" (sincronizar datos del grabador a los equipos
        # remotos), con una clave booleana por dato; la de la hora se busca
        # por nombre.
        # Visto real (XVR5116H): {"H265Enable", "LanguageEnable", "TimeZoneEnable",
        # "VideoStandardEnable"}. TimeZoneEnable sincroniza la ZONA horaria, no la
        # hora: se informa aparte y no cuenta como sincronización de hora.
        if self._enlace_perdido():
            return f"Sincronización de hora de las cámaras IP: No disponible ({_MSG_ENLACE_PERDIDO})", None
        zona = None
        tabla = self._rpc_leer_config(login_id, "SyncLocalityConfig")
        if isinstance(tabla, dict):
            log.debug("Config SyncLocalityConfig (hora de cámaras): %s",
                      json.dumps(tabla, ensure_ascii=False)[:1500])
            for clave, valor in tabla.items():
                if not isinstance(valor, bool):
                    continue
                if re.search(r"zone", str(clave), re.I):
                    zona = valor
                elif re.search(r"time|hora", str(clave), re.I):
                    estado = "Habilitada" if valor else "DESHABILITADA"
                    return (f"Sincronización de hora de las cámaras IP: {estado}",
                            ("SyncLocalityConfig", [clave]))
        nota_zona = ("" if zona is None else
                     f" (la zona horaria sí se sincroniza: {'Sí' if zona else 'No'})")

        alguna_respuesta = isinstance(tabla, dict)
        for nombre in self._CONFIGS_HORA_IPC:
            tabla = self._rpc_leer_config(login_id, nombre)
            if tabla is None:
                continue
            alguna_respuesta = True
            # La propia config con nombre de "hora de IPC" y un Enable arriba.
            if isinstance(tabla, dict) and isinstance(tabla.get("Enable"), bool)                     and self._PATRON_HORA_IPC.search(nombre):
                log.debug("Config %s (hora de cámaras): %s", nombre,
                          json.dumps(tabla, ensure_ascii=False)[:1500])
                estado = "Habilitada" if tabla["Enable"] else "DESHABILITADA"
                periodo = tabla.get("Period")
                if tabla["Enable"] and isinstance(periodo, (int, float)) and periodo > 0:
                    estado += f" (cada {periodo / 60:g} h)"
                return (f"Sincronización de hora de las cámaras IP: {estado}", (nombre, ["Enable"]))
            log.debug("Config %s (hora de cámaras): %s", nombre,
                      json.dumps(tabla, ensure_ascii=False)[:1500])
            hallado = _buscar(tabla, [])
            if hallado:
                ruta, valor = hallado
                estado = "Habilitada" if valor else "DESHABILITADA"
                return (f"Sincronización de hora de las cámaras IP: {estado}",
                        (nombre, ruta))
        if not alguna_respuesta:
            # Ni NTP/General/Locales respondieron: la consulta de configuración
            # falló (visto real por relay), no es que el equipo no lo tenga.
            return ("Sincronización de hora de las cámaras IP: No disponible (el equipo no "
                    "respondió a la consulta de configuración)", None)
        return ("Sincronización de hora de las cámaras IP: no informada por el equipo" + nota_zona,
                None)


    def _ofrecer_correcciones(self, login_id, datos, preguntar=_entrada):
        """Muestra lo que se puede corregir y aplica, de a una, solo lo que el
        usuario confirma. Cambia la configuración del equipo del cliente: por
        eso cada cambio se pregunta y queda en el log. Devuelve la lista de
        textos con lo hecho (para el informe)."""
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        return []

    def _leer_resolucion_entrada(self, login_id, num_canales, estado_camaras):
        """Resolución que realmente entrega cada cámara (no la de grabación
        configurada), vía devVideoInput (API web) por canal. No todos los
        firmwares la informan y no está confirmado contra un XVR real: se
        prueban los dos primeros canales y, si no traen nada reconocible, se
        deja de intentar (lo devuelto queda en el log para afinarlo).
        Devuelve {canal 1-based: "AnchoxAlto"}."""
        conectados = _canales_a_revisar(estado_camaras, num_canales)

        def _par(obj):
            if isinstance(obj, dict):
                for kw, kh in (("Width", "Height"), ("MaxWidth", "MaxHeight"),
                               ("ResolutionWidth", "ResolutionHeight")):
                    w, h = obj.get(kw), obj.get(kh)
                    if isinstance(w, int) and isinstance(h, int) and w > 0 and h > 0:
                        return f"{w}x{h}"
                for clave in ("Resolution", "CurrentResolution", "InputResolution"):
                    v = obj.get(clave)
                    if isinstance(v, str) and re.fullmatch(r"\d{3,4}x\d{3,4}", v):
                        return v
                for v in obj.values():
                    r = _par(v)
                    if r:
                        return r
            elif isinstance(obj, list):
                for v in obj:
                    r = _par(v)
                    if r:
                        return r
            return None

        # Vía alternativa en grabadores: el estado de las cámaras (una sola consulta).
        estado, error = self._rpc_web(login_id, "LogicDeviceManager.getCameraState",
                                      {"uniqueChannels": [c - 1 for c in conectados]},
                                      tam_buffer=1024 * 256)
        log.debug("getCameraState: %s", json.dumps(estado, ensure_ascii=False)[:1500]
                  if estado else error)
        resultado = {}
        for item in (estado or {}).get("states") or []:
            if isinstance(item, dict) and isinstance(item.get("channel"), int):
                dato = _par(item)
                if dato:
                    resultado[item["channel"] + 1] = dato
        if resultado:
            return resultado

        probados_sin_dato = 0
        for canal in conectados:
            if self._enlace_perdido() or (probados_sin_dato >= 2 and not resultado):
                break
            inst, _ = self._rpc_web(login_id, "devVideoInput.factory.instance",
                                    {"channel": canal - 1})
            objeto = inst.get("result") if isinstance(inst, dict) else None
            dato = None
            if isinstance(objeto, int) and objeto:
                # getCaps del XVR5116H real solo trae capacidades (sin resolución);
                # se prueban también estos, que algunos firmwares implementan.
                for metodo in ("devVideoInput.getCurrentWindow", "devVideoInput.getVideoInState",
                               "devVideoInput.getStatus", "devVideoInput.getCaps"):
                    params, error = self._rpc_web(login_id, metodo, objeto=objeto)
                    if len(resultado) + probados_sin_dato < 2:
                        log.debug("%s canal %s: %s", metodo, canal,
                                  json.dumps(params, ensure_ascii=False)[:800] if params else error)
                    dato = _par(params) if params else None
                    if dato:
                        break
                self._rpc_web(login_id, "devVideoInput.destroy", objeto=objeto)
            if dato:
                resultado[canal] = dato
            else:
                probados_sin_dato += 1
        return resultado

    def _leer_config_red(self, login_id):
        """IP, máscara, puerta de enlace y DNS de cada interfaz (config
        "Network"). Primero por la API web; si no responde, por
        GetNewDevConfig."""
        if self._enlace_perdido():
            return "No disponible (conexión con el equipo perdida)"
        tabla = self._rpc_leer_config(login_id, "Network")
        if tabla is None:
            try:
                tam_buffer = 1024 * 16
                buffer_salida = create_string_buffer(tam_buffer)
                if self.netclient.GetNewDevConfig(login_id, "Network", -1, buffer_salida,
                                                  tam_buffer, 0, self.timeout_consulta):
                    data = json.loads(buffer_salida.value.decode('utf-8', errors='ignore') or "{}")
                    parametros = data.get("params", data) if isinstance(data, dict) else {}
                    tabla = parametros.get("table", parametros) if isinstance(parametros, dict) else None
            except Exception as e:
                log.debug("GetNewDevConfig Network: %s", e)
        if tabla is None:
            return "No disponible (el equipo no respondió a la consulta de red)"
        log.debug("Config Network: %s", json.dumps(tabla, ensure_ascii=False)[:2000])
        self._mac_red = _mac_de_red(tabla)
        return _texto_red(tabla)

    def _leer_config_ntp(self, login_id):
        """Config de sincronización horaria (NTP), vía GetNewDevConfig con
        CFG_CMD_TYPE.NTP (valor confirmado: "NTP"). A diferencia de
        ChannelTitle, esto es una config global del equipo, no por canal, así
        que se asume que 'table' viene como un único objeto en vez de una
        lista - ESTO NO ESTÁ CONFIRMADO contra un equipo real todavía. Si la
        forma no calza con lo esperado (tabla como dict con 'Enable'), se
        devuelve el JSON crudo en vez de fallar en silencio o adivinar,
        para poder ajustar el parseo con la respuesta real."""
        try:
            tam_buffer = 1024 * 8
            buffer_salida = create_string_buffer(tam_buffer)
            ok = self.netclient.GetNewDevConfig(
                login_id, "NTP", -1, buffer_salida, tam_buffer, 0, self.timeout_consulta
            )
            if not ok:
                return f"No disponible ({self.netclient.GetLastErrorMessage()})"

            crudo = buffer_salida.value.decode('utf-8', errors='ignore').strip()
            if not crudo:
                return "Sin datos de NTP"

            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                return f"Respuesta no reconocida (no es JSON): {crudo[:300]}"

            parametros = data.get("params", data) if isinstance(data, dict) else data
            tabla = parametros.get("table", parametros) if isinstance(parametros, dict) else parametros
            # Por si el equipo sí devuelve una lista de un elemento (como
            # ChannelTitle) en vez de un único objeto.
            if isinstance(tabla, list) and len(tabla) == 1:
                tabla = tabla[0]

            if isinstance(tabla, dict) and "Enable" in tabla:
                habilitado = tabla.get("Enable")
                servidor = tabla.get("Address") or tabla.get("HostName") or tabla.get("Server")
                puerto = tabla.get("Port")
                estado = "Habilitado" if habilitado else "Deshabilitado"
                partes = [f"NTP {estado}"]
                if servidor:
                    partes.append(f"servidor: {servidor}")
                if puerto:
                    partes.append(f"puerto: {puerto}")
                return ", ".join(partes)

            return f"Respuesta no reconocida (formato inesperado): {crudo[:300]}"
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    # Errores que por el túnel P2P suelen resolverse reintentando (latencia /
    # respuesta que no llegó entera a tiempo). En IP directa casi no aparecen.
    _ERRORES_TRANSITORIOS = ("network timeout", "protocol error",
                             "user parameter is illegal", "time out", "timeout",
                             "sufficient data",
                             # Visto real 05/11/2026 (1A0000APAZ00001, por túnel):
                             # el envío falla en un corte breve del relay.
                             "failed to send out data",
                             # Mismo día, por el túnel: el canal cifrado no se armó.
                             "encrypt data fail")

    # Por un túnel relay el enlace puede caerse a mitad de la lectura: cada
    # consulta pendiente esperaría entonces su tiempo máximo (con reintentos),
    # y la auditoría quedaba "colgada" muchos minutos (visto real 18/10/2026).
    # Tras 2 consultas seguidas que agotan el tiempo, se da el enlace por
    # perdido y las siguientes responden al instante "No disponible".
    def _enlace_perdido(self):
        return getattr(self, "_timeouts_seguidos", 0) >= 2

    def _registrar_respuesta(self, respondio):
        if respondio:
            self._timeouts_seguidos = 0
            return
        antes = self._enlace_perdido()
        self._timeouts_seguidos = getattr(self, "_timeouts_seguidos", 0) + 1
        if self._enlace_perdido() and not antes:
            log.warning("Enlace con el equipo perdido; se omiten las consultas restantes")
            print("\n[!] Se perdió la conexión con el equipo (túnel inestable). El resto de "
                  "los datos queda como 'No disponible'.", flush=True)

    def _llamar_con_reintento(self, func, *args, veces=4):
        """Ejecuta una llamada booleana del SDK (QueryUserInfoEx, GetChannelInfo,
        etc.) reintentando ante errores transitorios del túnel. Devuelve
        (ok, ultimo_error)."""
        if self._enlace_perdido():
            return False, _MSG_ENLACE_PERDIDO
        error = ""
        for intento in range(veces):
            if func(*args):
                self._registrar_respuesta(True)
                return True, ""
            error = self.netclient.GetLastErrorMessage()
            if not any(t in error.lower() for t in self._ERRORES_TRANSITORIOS):
                self._registrar_respuesta(True)
                break
            time.sleep(0.6 * (intento + 1))  # en un corte del túnel, dar tiempo a que vuelva
        else:
            self._registrar_respuesta(False)
        return False, error

    def _consultar_config_con_reintento(self, login_id, comando, canal=-1,
                                          tam_inicial=1024 * 32, tope=1024 * 1024 * 8):
        """Llama GetNewDevConfig doblando el tamaño del buffer (x4 cada vez)
        cuando el SDK avisa específicamente que no alcanza ('There is no
        sufficient buffer'), en vez de adivinar de antemano un tamaño fijo
        que puede quedarse corto en equipos con muchos canales (confirmado
        real: 32 KB no alcanzaba para 'Encode'/'Multicast' en un DVR de 16
        canales). Así funciona igual para un equipo de 8 canales que para
        uno de 64 o más, sin tener que sabre de antemano cuántos canales
        tiene. Si el error es otro (equipo no soporta el comando, etc.), no
        reintenta - devuelve ese error tal cual, para no ocultar el motivo
        real. Devuelve (texto_crudo, None) si pudo, o (None, mensaje) si
        falló por otro motivo o se llegó al tope sin conseguirlo."""
        if self._enlace_perdido():
            return None, _MSG_ENLACE_PERDIDO
        tam_buffer = tam_inicial
        ultimo_error = None
        transitorios = 0
        # Errores que, por el túnel P2P (latencia / respuesta grande que no
        # llegó entera a tiempo), suelen resolverse reintentando. En IP directa
        # casi no aparecen, así que esto no enlentece la auditoría local.
        _TRANSITORIOS = ("network timeout", "protocol error", "user parameter is illegal",
                         "time out", "timeout", "sufficient data", "failed to send out data",
                         "encrypt data fail")
        while tam_buffer <= tope:
            buffer_salida = create_string_buffer(tam_buffer)
            ok = self.netclient.GetNewDevConfig(
                login_id, comando, canal, buffer_salida, tam_buffer, 0, self.timeout_consulta
            )
            if ok:
                texto = buffer_salida.value.decode('utf-8', errors='ignore').strip()
                # Visto real 05/11/2026 (1A0000APAZ00001, Encode por túnel): el
                # equipo dice "ok" pero el JSON llega cortado. Se repite la
                # consulta (con más buffer, por si era eso) en vez de aceptarlo.
                if texto[:1] in "{[" and texto:
                    try:
                        json.loads(texto)
                    except json.JSONDecodeError:
                        # JSON completo con basura detrás (no cortado): se usa el JSON.
                        try:
                            _obj, fin = json.JSONDecoder().raw_decode(texto)
                            self._registrar_respuesta(True)
                            return texto[:fin], None
                        except json.JSONDecodeError:
                            pass
                        if transitorios < 3:
                            transitorios += 1
                            log.debug("%s: JSON cortado (%d bytes); repito", comando, len(texto))
                            if len(texto) >= tam_buffer - 16:
                                tam_buffer *= 4
                            time.sleep(0.6 * transitorios)
                            continue
                        self._registrar_respuesta(False)
                        return None, "respuesta incompleta (llegó cortada por el túnel)"
                self._registrar_respuesta(True)
                return texto, None
            ultimo_error = self.netclient.GetLastErrorMessage()
            err_l = ultimo_error.lower()
            if "sufficient buffer" in err_l:
                tam_buffer *= 4
                continue
            if any(t in err_l for t in _TRANSITORIOS) and transitorios < 3:
                transitorios += 1
                time.sleep(0.6 * transitorios)
                continue
            self._registrar_respuesta(not any(t in err_l for t in _TRANSITORIOS))
            return None, ultimo_error
        return None, (f"{ultimo_error} (no alcanzó ni con un buffer de "
                       f"{tope // (1024 * 1024)} MB)")

    def _leer_config_json_global(self, login_id, comando, tam_buffer=1024 * 32):
        """Utilidad compartida para leer configs globales (no por canal) vía
        GetNewDevConfig, con el mismo parseo que ya se confirmó real para
        NTP: 'table' viene como un único objeto (o una lista de un
        elemento, que se desempaqueta igual).

        A diferencia de NTP/General/ChannelTitle/Encode (ya confirmados
        contra CFG_CMD_TYPE de tu entorno), los comandos que usan esta
        función ('AccessFilter', 'UserGlobal', 'SSHD', 'UPnP') NO están en
        ese enum - son los mismos nombres que usa la API HTTP/CGI de Dahua
        (configManager.cgi?action=getConfig&name=<comando>), bajo la
        hipótesis de que GetNewDevConfig comparte el mismo motor de config
        y acepta el nombre igual aunque no esté en el enum. Puede que el
        equipo lo rechace - por eso se prueba y se informa el resultado en
        vez de asumir que va a funcionar.

        Devuelve (tabla_dict, None) si se pudo leer y es un dict, o
        (None, texto_para_mostrar) si falló o vino en un formato
        inesperado (en vez de fallar en silencio o adivinar campos)."""
        try:
            crudo, error = self._consultar_config_con_reintento(login_id, comando, tam_inicial=tam_buffer)
            if crudo is None:
                return None, f"No disponible ({error})"
            if not crudo:
                return None, "Sin datos"

            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                return None, f"Respuesta no reconocida (no es JSON): {crudo[:300]}"

            parametros = data.get("params", data) if isinstance(data, dict) else data
            tabla = parametros.get("table", parametros) if isinstance(parametros, dict) else parametros
            if isinstance(tabla, list) and len(tabla) == 1:
                tabla = tabla[0]

            if isinstance(tabla, dict):
                return tabla, None
            return None, f"Respuesta no reconocida (formato inesperado): {crudo[:300]}"
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return None, f"No disponible ({e})"

    def _leer_access_filter(self, login_id):
        """Firewall/lista blanca de IPs del propio equipo (AccessFilter),
        vía GetNewDevConfig con el nombre 'AccessFilter' (ver aclaración de
        _leer_config_json_global: nombre no confirmado contra CFG_CMD_TYPE,
        tomado de la API HTTP/CGI). Si el equipo lo soporta, esto llena algo
        que antes se había descartado por completo (no había forma de
        auditar el firewall del propio equipo vía NetSDK)."""
        tabla, error = self._leer_config_json_global(login_id, "AccessFilter")
        if tabla is None:
            return error
        if "Enable" not in tabla and "Type" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"

        habilitado = tabla.get("Enable")
        tipo = tabla.get("Type")
        lista_confianza = tabla.get("TrustList") or []
        lista_bloqueada = tabla.get("BannedList") or []

        estado = "Habilitado" if habilitado else "Deshabilitado"
        partes = [f"Filtro de acceso {estado}"]
        if tipo:
            partes.append(f"tipo: {tipo}")
        if lista_confianza:
            partes.append(f"lista blanca ({len(lista_confianza)}): {', '.join(map(str, lista_confianza))}")
        if lista_bloqueada:
            partes.append(f"lista negra ({len(lista_bloqueada)}): {', '.join(map(str, lista_bloqueada))}")
        return ", ".join(partes)

    def _leer_onvif_login_check(self, login_id):
        """Si el servicio ONVIF exige autenticación (UserGlobal.
        OnvifLoginCheck), vía GetNewDevConfig con el nombre 'UserGlobal'
        (ver aclaración de _leer_config_json_global). Si viene 'false',
        cualquiera en la red puede usar el servicio ONVIF sin usuario ni
        contraseña - más grave que solo ver la contraseña expuesta en la
        consulta (alerta que ya existía)."""
        tabla, error = self._leer_config_json_global(login_id, "UserGlobal")
        if tabla is None:
            return error
        if "OnvifLoginCheck" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"

        exige_login = tabla.get("OnvifLoginCheck")
        return "ONVIF exige autenticación" if exige_login else "ONVIF NO exige autenticación (acceso libre)"

    def _leer_sshd_config(self, login_id):
        """Config real del servicio SSH (SSHD.Enable/Port), vía
        GetNewDevConfig con el nombre 'SSHD' (ver aclaración de
        _leer_config_json_global). Complementa el chequeo de puerto 22
        abierto: esto confirma si el propio equipo tiene el servicio
        activo, en vez de inferirlo solo por si el puerto responde."""
        tabla, error = self._leer_config_json_global(login_id, "SSHD")
        if tabla is None:
            return error
        if "Enable" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"

        habilitado = tabla.get("Enable")
        puerto = tabla.get("Port")
        estado = "Habilitado" if habilitado else "Deshabilitado"
        return f"SSH {estado}" + (f", puerto {puerto}" if puerto else "")

    def _leer_upnp_config(self, login_id):
        """Config real de UPnP (UPnP.Enable + tabla de mapeos), vía
        GetNewDevConfig con el nombre 'UPnP' (ver aclaración de
        _leer_config_json_global). Dice directamente si el equipo está
        configurado para auto-abrir puertos en el router, en vez de
        inferirlo solo por si el puerto 1900 responde."""
        tabla, error = self._leer_config_json_global(login_id, "UPnP")
        if tabla is None:
            return error
        if "Enable" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"

        habilitado = tabla.get("Enable")
        estado = "Habilitado" if habilitado else "Deshabilitado"
        partes = [f"UPnP {estado}"]
        mapas = tabla.get("MapTable")
        if isinstance(mapas, list):
            activos = [m for m in mapas if isinstance(m, dict) and m.get("Enable")]
            if activos:
                detalle = ", ".join(
                    f"{m.get('ServiceName', '?')} {m.get('InnerPort', '?')}->{m.get('OuterPort', '?')}/{m.get('Protocol', '?')}"
                    for m in activos
                )
                # Con UPnP deshabilitado la tabla sigue trayendo los mapeos
                # marcados como Enable, pero el equipo no los pide al router:
                # decir "activos" ahí contradecía el "Deshabilitado" de al lado.
                if habilitado:
                    partes.append(f"mapeos activos: {detalle}")
                else:
                    partes.append(f"mapeos configurados (inactivos mientras UPnP "
                                  f"esté deshabilitado): {detalle}")
        return ", ".join(partes)

    def _leer_estado_p2p_clasico(self, login_id):
        """Si el equipo tiene habilitado el P2P clásico (por número de
        serie), vía GetNewDevConfig con el nombre 'T2UServer' (ver
        aclaración de _leer_config_json_global). Este nombre sale de una
        guía oficial de troubleshooting de Dahua Tech UK/Irlanda que usa
        'configManager.cgi?action=getConfig&name=T2UServer' para lo mismo
        por HTTP/CGI - no confirmado contra CFG_CMD_TYPE de tu entorno.

        Sirve para saber DE ANTEMANO, en un equipo al que ya se pudo entrar
        por otra vía (opción 4/6), si ese equipo en particular va a poder
        conectarse por la opción 5 (P2P) o no - en vez de solo enterarse
        después de un intento fallido. Desde el 15 de enero de 2026 Dahua
        exige el 'Modo Cuenta' (PaaS) para dar de alta equipos nuevos por
        P2P en DMSS/Dolink, lo cual puede dejar el P2P clásico deshabilitado
        en equipos dados de alta después de esa fecha."""
        tabla, error = self._leer_config_json_global(login_id, "T2UServer")
        if tabla is None:
            return error
        if "Enable" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"

        habilitado = tabla.get("Enable")
        estado = "Habilitado" if habilitado else "Deshabilitado"
        servidor = tabla.get("Address") or tabla.get("ServerIP") or tabla.get("HostName")
        partes = [f"P2P clásico (T2UServer) {estado}"]
        if servidor:
            partes.append(f"servidor: {servidor}")
        return ", ".join(partes)

    def _leer_estado_paas(self, login_id):
        """Si el equipo tiene habilitado el 'Modo Cuenta' (PaaS, el que usan
        DMSS/Dolink desde enero de 2026), vía GetNewDevConfig con el nombre
        'VSP_PaaS' (misma fuente y misma salvedad que
        _leer_estado_p2p_clasico: nombre tomado de la guía oficial de Dahua
        Tech UK/Irlanda, no confirmado contra CFG_CMD_TYPE de tu entorno)."""
        tabla, error = self._leer_config_json_global(login_id, "VSP_PaaS")
        if tabla is None:
            return error
        if "Enable" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"

        habilitado = tabla.get("Enable")
        estado = "Habilitado" if habilitado else "Deshabilitado"
        return f"Modo Cuenta / PaaS {estado}"

    def _leer_recuperacion_clave(self, login_id):
        """¿El equipo deja recuperar la contraseña olvidada (config 'PwdReset', la de
        "Cuenta > Restablecer contraseña" de la web)? Con ella activa, quien tenga
        acceso físico o a la red local puede pedir el código QR de reseteo y, con
        el correo de recuperación o el soporte de Dahua, cambiar la contraseña de
        admin. Es un dato para el informe, no un fallo: muchos instaladores la
        dejan activa a propósito. El correo/teléfono se muestra enmascarado."""
        tabla, error = self._leer_config_json_global(login_id, "PwdReset")
        if tabla is None:
            return error
        if "Enable" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"
        partes = ["Recuperación de contraseña " + ("HABILITADA" if tabla.get("Enable")
                                                  else "Deshabilitada")]
        for clave, valor in tabla.items():
            texto = str(valor or "").strip()
            if not texto or clave == "Enable" or isinstance(valor, (bool, dict, list)):
                continue
            if "@" in texto:
                usuario, _, dominio = texto.partition("@")
                partes.append(f"correo de recuperación: {usuario[:1]}***@{dominio}")
            elif re.fullmatch(r"\+?[\d\s-]{6,}", texto):
                partes.append(f"teléfono de recuperación: ***{texto[-3:]}")
        return ", ".join(partes)

    def _leer_lista_por_canal(self, login_id, comando):
        """Config que trae un elemento por canal ('Encode', 'WaterMark'...).
        Devuelve (lista, None) o (None, texto_del_error)."""
        try:
            crudo, error = self._consultar_config_con_reintento(login_id, comando)
        except Exception as e:
            return None, f"No disponible ({e})"
        if crudo is None:
            return None, f"No disponible ({error})"
        try:
            data = json.loads(crudo) if crudo else None
        except json.JSONDecodeError:
            return None, f"Respuesta no reconocida (no es JSON): {crudo[:200]}"
        if isinstance(data, dict):
            data = data.get("params", data)
            if isinstance(data, dict):
                data = data.get("table", data.get(comando, [data]))
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list) or not data:
            return None, "Sin datos"
        return data, None

    def _leer_audio_grabacion(self, login_id):
        """¿Se graba sonido? 'AudioEnable' del stream principal de cada canal
        (config 'Encode', la misma de la resolución). Para la AEPD grabar audio
        en videovigilancia casi nunca es proporcionado."""
        lista, error = self._leer_lista_por_canal(login_id, "Encode")
        if lista is None:
            return error
        con_audio, revisados = [], 0
        for idx, item in enumerate(lista):
            perfiles = item.get("MainFormat") if isinstance(item, dict) else None
            perfil = perfiles[0] if isinstance(perfiles, list) and perfiles else perfiles
            if not isinstance(perfil, dict) or "AudioEnable" not in perfil:
                continue
            revisados += 1
            if perfil.get("AudioEnable"):
                con_audio.append(str(idx + 1))
        if not revisados:
            return "No se pudo determinar (el equipo no informa AudioEnable)"
        if con_audio:
            return (f"Audio GRABÁNDOSE en {len(con_audio)} de {revisados} canal(es): "
                    f"{', '.join(con_audio)}")
        return f"Audio desactivado en los {revisados} canal(es)"

    def _leer_marca_agua(self, login_id):
        """Marca de agua del video (config 'WaterMark', nombre sacado del propio
        NetSDK de Dahua): permite comprobar que una grabación exportada sale
        tal cual del grabador. Sin ella pierde valor como prueba."""
        lista, error = self._leer_lista_por_canal(login_id, "WaterMark")
        if lista is None:
            lista, error2 = self._leer_lista_por_canal(login_id, "VideoWaterMark")
            if lista is None:
                return error
        sin, revisados = [], 0
        for idx, item in enumerate(lista):
            if not isinstance(item, dict) or "Enable" not in item:
                continue
            revisados += 1
            if not item.get("Enable"):
                sin.append(str(idx + 1))
        if not revisados:
            return f"Respuesta no reconocida (formato inesperado): {str(lista)[:200]}"
        if sin:
            return (f"Marca de agua DESACTIVADA en {len(sin)} de {revisados} canal(es): "
                    f"{', '.join(sin)}")
        return f"Marca de agua activada en los {revisados} canal(es)"

    def _leer_registro_plataformas(self, login_id):
        """Si el equipo se registra solo en un servidor externo (registro
        automático de DVRIP o plataforma GB28181). Un atacante puede dejarlo
        apuntando a su servidor para conservar el acceso aunque se borren sus
        cuentas. None si el equipo no tiene ninguna de esas configs."""
        partes, alguna = [], False
        tabla, _e = self._leer_config_json_global(login_id, "DVRIP")
        reg = tabla.get("RegisterServer") if isinstance(tabla, dict) else None
        if isinstance(reg, dict):
            alguna = True
            if reg.get("Enable"):
                servidores = [f"{x.get('Address')}:{x.get('Port')}" for x in reg.get("Servers") or []
                              if isinstance(x, dict) and not _sin_destino(x.get("Address"))]
                # Activado sin ningún servidor: no se registra en ningún sitio.
                partes.append(("Registro automático (DVRIP) HABILITADO hacia " + ", ".join(servidores)
                               + (f", ID {reg.get('DeviceID')}" if reg.get("DeviceID") else ""))
                              if servidores else
                              "Registro automático (DVRIP) activado pero sin servidor (no se "
                              "conecta a ninguno)")
        for nombre, etiqueta in (("VSP_GAYS", "GB28181"), ("SIPServer", "SIP/GB28181")):
            tabla, _e = self._leer_config_json_global(login_id, nombre)
            if not isinstance(tabla, dict) or "Enable" not in tabla:
                continue
            alguna = True
            if tabla.get("Enable"):
                campos_srv = [str(v) for k, v in tabla.items()
                              if re.search(r"server.*(ip|addr)|^(ip|address)$", k, re.I)
                              and v is not None]
                # El primero con algo útil; si todos son de relleno, "" = sin servidor.
                servidor = next((v for v in campos_srv if not _sin_destino(v)),
                                "" if campos_srv else None)
                if servidor is not None and _sin_destino(servidor):
                    partes.append(f"Plataforma {etiqueta} activada pero sin servidor "
                                  "(no se conecta a ninguno)")
                else:
                    partes.append(f"Plataforma {etiqueta} HABILITADA"
                                  + (f" hacia {servidor}" if servidor else ""))
        if partes:
            return "; ".join(partes)
        return "Sin registro automático a plataformas" if alguna else None

    def _leer_mantenimiento(self, login_id):
        """Reinicio automático programado y servicios de diagnóstico o de
        registro remoto que el equipo tenga activos (configs que no existen
        en el firmware se omiten)."""
        partes = []
        tabla, _e = self._leer_config_json_global(login_id, "AutoMaintain")
        if isinstance(tabla, dict) and "AutoRebootDay" in tabla:
            dia = tabla.get("AutoRebootDay")
            dias = ["todos los días", "domingos", "lunes", "martes", "miércoles", "jueves",
                    "viernes", "sábados"]
            if isinstance(dia, int) and 0 <= dia < len(dias):
                partes.append(f"Reinicio automático: {dias[dia]} a las {tabla.get('AutoRebootHour', '?')} h")
            else:
                partes.append("Reinicio automático: desactivado")
        for nombre in ("Syslog", "RemoteLog", "LogServer"):
            tabla, _e = self._leer_config_json_global(login_id, nombre)
            if isinstance(tabla, dict) and tabla.get("Enable"):
                destino = tabla.get("Address") or tabla.get("Server") or tabla.get("IP") or "?"
                if _sin_destino(destino):
                    partes.append(f"Registro remoto ({nombre}) activado pero sin servidor")
                else:
                    partes.append(f"Registro remoto ({nombre}) ACTIVO hacia {destino}")
        for nombre in ("Debug", "DebugMode", "RemoteDebug", "Diagnosis"):
            tabla, _e = self._leer_config_json_global(login_id, nombre)
            if isinstance(tabla, dict) and any(v is True for k, v in tabla.items()
                                               if re.search(r"enable|on|open", k, re.I)):
                partes.append(f"Modo de depuración ACTIVO ({nombre})")
        return " | ".join(partes) or None

    def _leer_ip_publica_equipo(self, login_id):
        """Pistas de la IP pública que tiene el propio equipo, para cuando la
        nube no la da (equipos solo-DMSS): el nombre DDNS configurado (se
        resuelve) y cualquier IP de internet que guarde la config de UPnP (la
        externa que le informó el router). Devuelve (texto_ddns o None,
        ip o None, de_dónde_salió)."""
        def _json(comando):
            crudo, _err = self._consultar_config_con_reintento(login_id, comando)
            if not crudo:
                return None
            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                return None
            log.debug("Config %s: %s", comando, crudo[:600])
            parametros = data.get("params", data) if isinstance(data, dict) else data
            return parametros.get("table", parametros) if isinstance(parametros, dict) else parametros

        ddns_txt, ip, fuente = None, None, None
        tabla = _json("DDNS")
        entradas = tabla if isinstance(tabla, list) else [tabla] if isinstance(tabla, dict) else []
        activos = [e for e in entradas if isinstance(e, dict) and e.get("Enable")]
        if activos:
            nombres = []
            for e in activos:
                host = str(e.get("HostName") or e.get("DomainName") or "").strip()
                tipo = e.get("Protocol") or e.get("Type") or e.get("Name") or "DDNS"
                if not host:
                    continue
                try:
                    resuelta = socket.gethostbyname(host)
                except OSError:
                    resuelta = None
                nombres.append(f"{host} ({tipo})" + (f" -> {resuelta}" if resuelta else " -> no resuelve"))
                if resuelta and _ip_es_publica(resuelta) and not ip:
                    ip, fuente = resuelta, f"DDNS {host}"
            ddns_txt = "DDNS habilitado: " + ", ".join(nombres) if nombres else "DDNS habilitado sin nombre"
        elif entradas:
            ddns_txt = "DDNS deshabilitado"

        if not ip:
            def _buscar_ips(obj):
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if isinstance(v, str) and "ip" in k.lower() and _ip_es_publica(v):
                            yield v
                        else:
                            yield from _buscar_ips(v)
                elif isinstance(obj, list):
                    for v in obj:
                        yield from _buscar_ips(v)
            externa = next(_buscar_ips(_json("UPnP")), None)
            if externa:
                ip, fuente = externa, "UPnP (IP externa informada por el router)"
        return ddns_txt, ip, fuente

    def _leer_ubicacion(self, login_id):
        """Ubicación configurada en el equipo (solo lectura): dirección de la
        config General, GPS / Location y, en cámaras de tráfico ITC,
        TrafficSnapshot / TrafficGlobal. Las configs que el equipo no tiene se
        saltan sin error. Devuelve (ubicacion_txt, coordenadas_txt), cada uno
        o None."""
        tablas = {}
        for nombre in _ubic.CONFIGS_UBICACION:
            if self._enlace_perdido():
                break
            try:
                crudo, error = self._consultar_config_con_reintento(login_id, nombre)
            except Exception:
                log.debug("Ubicación: %s falló", nombre, exc_info=True)
                continue
            if crudo is None:
                log.debug("Ubicación: %s no disponible (%s)", nombre, error)
                continue
            tablas[nombre] = _ubic.tabla_de_respuesta(crudo)
        try:
            return _ubic.ubicacion_de_configs(tablas)
        except Exception:
            log.debug("Ubicación: no se pudo interpretar", exc_info=True)
            return None, None

    def _leer_telnet_config(self, login_id):
        """Si el servicio Telnet del equipo está habilitado (config 'Telnet',
        mismo mecanismo no confirmado que SSHD). Telnet manda usuario y
        contraseña sin cifrar."""
        tabla, error = self._leer_config_json_global(login_id, "Telnet")
        if tabla is None:
            # Muchos equipos no tienen Telnet en absoluto (visto real 31/10/2026:
            # "does not support"): no hace falta una fila "No disponible".
            return None if "not support" in str(error).lower() else error
        if "Enable" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"
        return "Telnet Habilitado" if tabla.get("Enable") else "Telnet Deshabilitado"

    @staticmethod
    def _fecha_log(dw):
        """NET_A_DEVTIME: segundos 6 bits, minutos 6, hora 5, día 5, mes 4 y
        año desde 2000 en 6 (dhnetsdk.h)."""
        try:
            return datetime(2000 + ((dw >> 26) & 0x3F), (dw >> 22) & 0xF, (dw >> 17) & 0x1F,
                            (dw >> 12) & 0x1F, (dw >> 6) & 0x3F, dw & 0x3F)
        except ValueError:
            return None

    def _leer_log_eventos(self, login_id, hora_equipo_txt, dias=7, maximo=100, tope=1500):
        """Resumen del registro de eventos del equipo (CLIENT_QueryDeviceLog)
        de los últimos 'dias': logins fallidos y desde qué IPs, logins desde
        IPs de internet, borrados del registro, cambios de configuración,
        reinicios y actualizaciones. Es lo que dice si alguien ya intentó entrar,
        no solo si podría. Devuelve (texto, usuarios_que_entraron o None)."""
        try:
            ref = datetime.strptime(str(hora_equipo_txt).strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ref = datetime.now()

        def _net_time(dt):
            t = NET_TIME()
            t.dwYear, t.dwMonth, t.dwDay = dt.year, dt.month, dt.day
            t.dwHour, t.dwMinute, t.dwSecond = dt.hour, dt.minute, dt.second
            return t
        # Visto real 31/10/2026: con 500 registros pedidos el equipo contesta
        # "User parameter is illegal" (nEndNum es inclusivo y el buffer va
        # justo); y devuelve los más antiguos primero en tandas que pueden ser
        # menores a lo pedido (57 de 100), así que se pagina hasta que no venga
        # nada más, con tope de registros y de tiempo.
        def _consultar(inicio, fin, desde, tanda):
            param = NET_A_QUERY_DEVICE_LOG_PARAM()
            param.emLogType = int(EM_A_LOG_QUERY_TYPE.EM_A_LOG_ALL)
            param.stuStartTime = _net_time(inicio)
            param.stuEndTime = _net_time(fin)
            param.nStartNum = desde
            param.nEndNum = desde + tanda - 1
            param.nLogStuType = 1  # NET_A_DEVICE_LOG_ITEM_EX
            param.nChannelID = 0
            items = (NET_A_DEVICE_LOG_ITEM_EX * tanda)()
            ok = self.netclient.QueryDeviceLog(login_id, param, ctypes.cast(items, c_char_p),
                                               sizeof(items), 0, min(self.timeout_consulta, 15000))
            return ok, items

        def txt(b):
            crudo = bytes(b).split(b"\x00", 1)[0]
            try:
                return crudo.decode("utf-8").strip()
            except UnicodeDecodeError:
                return crudo.decode("latin-1").strip()  # visto real: textos en Latin-1

        # Día por día empezando por el más reciente: con un equipo que genera
        # muchos eventos el tope se alcanza antes de llegar a hoy (visto real
        # 01/11/2026: XVR5116H con más de 1500 en la semana), y lo que importa es
        # lo último. Si se corta, lo que falta son los días más viejos.
        eventos, tanda, error, dias_leidos = [], None, None, 0
        limite = time.monotonic() + 40
        fin_total = ref + timedelta(minutes=10)
        cortado = False
        try:
            for dia in range(dias):
                fin = fin_total if dia == 0 else ref - timedelta(days=dia)
                inicio = ref - timedelta(days=dia + 1)
                if tanda is None:
                    for prueba in dict.fromkeys((maximo, 32)):
                        ok, items = _consultar(inicio, fin, 0, prueba)
                        if ok:
                            tanda = prueba
                            break
                        error = self.netclient.GetLastErrorMessage()
                        log.debug("QueryDeviceLog con %s registros: %s", prueba, error)
                        if "illegal" not in str(error).lower():
                            break
                    if tanda is None:
                        return f"No disponible ({error})", None
                else:
                    ok, items = _consultar(inicio, fin, 0, tanda)
                del_dia = 0
                while ok:
                    nuevos = 0
                    for it in items:
                        if not it.stuOperateTime.date:
                            break  # el wrapper no dice cuántos trajo: el resto queda en cero
                        eventos.append((self._fecha_log(it.stuOperateTime.date), txt(it.szOperator),
                                        txt(it.szOperation), txt(it.szLogContext),
                                        txt(it.szDetailContext)))
                        nuevos += 1
                    del_dia += nuevos
                    if len(eventos) >= tope or time.monotonic() > limite or self._enlace_perdido():
                        cortado = True
                        break
                    if not nuevos:
                        break
                    ok, items = _consultar(inicio, fin, del_dia, tanda)
                if cortado:
                    break
                dias_leidos += 1
        except Exception as e:
            log.debug("QueryDeviceLog falló", exc_info=True)
            if not eventos:
                return f"No disponible ({e})", None
            cortado = True
        incompleto = cortado
        self._log_crudo = eventos  # tal cual, para el archivo de evidencia
        for e in eventos[:15] + eventos[-15:]:
            log.debug("Log del equipo: %s", e)
        if not eventos:
            # Ni siquiera el acceso del propio verificador: el equipo no anota
            # o no entrega su registro. No se sabe quién entró.
            self._ultimos_logins, self._log_completo = {}, False
            return f"Sin eventos en los últimos {dias} días", None

        # Palabras en inglés y en castellano (visto real: "Usuario conectado.",
        # "Desconex. usuario", "Apagar", "Boot up", "Guardar <P2P> Config!").
        fallidos, ips_fallo, logins, ips_login_publicas = 0, {}, 0, set()
        usuarios_login, borrados, cambios, reinicios, firmware, perdidas = set(), [], 0, 0, 0, 0
        anomalos, logins_fechados, smart, ultimos = [], [], {}, {}
        for fecha, operador, operacion, contexto, detalle in eventos:
            op = operacion.lower()
            todo = f"{operacion} {contexto} {detalle}".lower()
            ips = list(dict.fromkeys(
                ip for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", f"{contexto} {detalle}")
                if not ip.startswith(("0.", "127."))))
            m = re.search(r"(?:Nombre(?: Usr| de usuario)?|Username|User Name)\s*:\s*([^\s\\\"]+)",
                          detalle)
            usuario_ev = (m.group(1) if m else operador).strip()
            # Solo la operación y su resumen: el detalle de casi todo evento dice
            # "Inic sesión local" (desde dónde se hizo), no que fuera un login.
            cabecera = f"{operacion} {contexto}".lower()
            # Visto real: "User logged in." / "User Logout" (firmware en inglés).
            es_sesion = any(p in cabecera for p in _PALABRAS_LOGIN)
            es_remoto = "remot" in op  # "Info remoto: Canal 9 Usuario conectado" = una cámara
            if es_sesion and not es_remoto and any(p in cabecera for p in (
                    "fail", "fall", "error", "lock", "bloque", "incorrect", "invalid", "inválid")):
                fallidos += 1
                for ip in ips or ["IP desconocida"]:
                    ips_fallo[ip] = ips_fallo.get(ip, 0) + 1
            elif es_sesion and not es_remoto and not any(p in op for p in _PALABRAS_LOGOUT):
                logins += 1
                if usuario_ev:
                    usuarios_login.add(usuario_ev)
                ips_login_publicas.update(ip for ip in ips if _ip_es_publica(ip))
                if fecha:
                    # 127.0.0.x en el registro = entró por P2P (o en el propio equipo).
                    desde = ips[0] if ips else ("P2P/local" if "127.0.0." in todo else "")
                    logins_fechados.append((fecha, usuario_ev or "?", desde))
                    if usuario_ev and (usuario_ev not in ultimos or fecha > ultimos[usuario_ev][0]):
                        ultimos[usuario_ev] = (fecha, desde)
            if any(p in todo for p in ("clear", "borr", "elimin", "vaciar", "delete")) \
                    and any(p in todo for p in ("log", "registro")):
                borrados.append(fecha.strftime("%Y-%m-%d %H:%M") if fecha else "?")
            if any(p in op for p in ("reboot", "restart", "reinici", "boot up", "shutdown")):
                reinicios += 1
                # Visto real: "Reiniciar con Alerta [0x01]" / "Tipo de reinicio:
                # Reinicio anómalo" tras "Apagar": el equipo se apagó sin avisar.
                if any(p in todo for p in ("anómal", "anomal", "abnormal", "alerta", "alarm")):
                    anomalos.append(fecha.strftime("%d/%m %H:%M") if fecha else "?")
            if "s.m.a.r.t" in op or op.strip() == "smart":
                # Una fila por atributo: "5  140  200 :200  Bueno  Reallocated Sector Count".
                # El detalle trae los saltos de línea escritos como "\n" literal.
                texto_smart = detalle.replace("\\n", "\n").replace('"', "")
                disco = re.search(r"Modelo\s*:\s*([^\n]+)", texto_smart)
                for fila in re.findall(r"(?m)^\s*(\d+)\s+(\d+)\s+(\d+)\s*:\s*(\d+)\s+(\S+)\s+(.+?)\s*$",
                                       texto_smart):
                    _id, umbral, valor, _peor, estado, atributo = fila
                    smart[atributo.strip()] = (estado, int(valor), int(umbral),
                                               disco.group(1).strip() if disco else None)
            if any(p in op for p in ("upgrade", "actualiz")):
                firmware += 1
            if "config" in todo and not es_sesion:
                cambios += 1
            if any(p in op for p in ("video loss", "pérdida v", "perdida v")):
                perdidas += 1

        desde_txt = min((e[0] for e in eventos if e[0]), default=None)
        partes = [f"Últimos {dias} días: {len(eventos)} evento(s)"
                  + (f" desde {desde_txt:%Y-%m-%d}" if desde_txt else "")
                  + (f" (lectura cortada: solo los últimos {dias_leidos + 1} día(s))"
                     if incompleto else "")]
        if fallidos:
            detalle_ips = ", ".join(f"{ip}{' [internet]' if _ip_es_publica(ip) else ''} x{n}"
                                    for ip, n in sorted(ips_fallo.items(), key=lambda x: -x[1])[:8])
            partes.append(f"LOGINS FALLIDOS: {fallidos} (desde {detalle_ips})")
        else:
            partes.append("sin logins fallidos")
        partes.append(f"logins correctos: {logins}"
                      + (f" (usuarios: {', '.join(sorted(usuarios_login))})" if usuarios_login else ""))
        if ips_login_publicas:
            partes.append(f"logins desde IPs de internet: {', '.join(sorted(ips_login_publicas))}")
        if borrados:
            partes.append(f"REGISTRO BORRADO: {', '.join(borrados[:3])}")
        if cambios:
            partes.append(f"cambios de configuración: {cambios}")
        if reinicios:
            partes.append(f"reinicios/apagados: {reinicios}")
        if perdidas:
            partes.append(f"pérdidas de video: {perdidas}")
        if firmware:
            partes.append(f"actualizaciones de firmware: {firmware}")
        if anomalos:
            partes.append(f"REINICIOS ANÓMALOS: {len(anomalos)} ({', '.join(anomalos[:5])})")
        bucle = _resumir_bucle(logins_fechados, ref)
        if bucle:
            partes.append(bucle)
        self._smart_ultimo = smart
        self._ultimos_logins, self._log_completo = ultimos, not incompleto
        if not logins:
            # El propio verificador acaba de entrar, así que un registro leído sin
            # ningún inicio de sesión reconocible no dice que nadie entrara: el
            # equipo no los anota o los escribe con palabras que no conocemos.
            # No se afirma "sin accesos" de nadie.
            self._log_completo = False
            partes.append("no se reconocen inicios de sesión en el registro: "
                          "no se puede saber quién entró")
            return " | ".join(partes), None
        return " | ".join(partes), (usuarios_login if not incompleto else None)

    def _buscar_creacion_usuarios(self, login_id, nombres, hora_equipo_txt, dias=365, tope=20000):
        """Fecha en que se creó cada usuario, buscada en el registro de eventos
        de cuentas (la cuenta en sí no guarda la fecha). Solo aparece si el
        equipo todavía conserva ese evento. Devuelve {nombre: (fecha, desde)}."""
        if not nombres:
            return {}
        try:
            ref = datetime.strptime(str(hora_equipo_txt).strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ref = datetime.now()

        def _net_time(dt):
            t = NET_TIME()
            t.dwYear, t.dwMonth, t.dwDay = dt.year, dt.month, dt.day
            t.dwHour, t.dwMinute, t.dwSecond = dt.hour, dt.minute, dt.second
            return t

        def txt(b):
            crudo = bytes(b).split(b"\x00", 1)[0]
            try:
                return crudo.decode("utf-8").strip()
            except UnicodeDecodeError:
                return crudo.decode("latin-1").strip()

        creados, leidos, tanda, ultimo_login = {}, 0, 32, None
        limite = time.monotonic() + 30
        while leidos < tope and time.monotonic() < limite and not self._enlace_perdido():
            param = NET_A_QUERY_DEVICE_LOG_PARAM()
            param.emLogType = int(EM_A_LOG_QUERY_TYPE.EM_A_LOG_ACCOUNT)
            param.stuStartTime = _net_time(ref - timedelta(days=dias))
            param.stuEndTime = _net_time(ref + timedelta(minutes=10))
            param.nStartNum, param.nEndNum = leidos, leidos + tanda - 1
            param.nLogStuType = 1
            items = (NET_A_DEVICE_LOG_ITEM_EX * tanda)()
            try:
                ok = self.netclient.QueryDeviceLog(login_id, param, ctypes.cast(items, c_char_p),
                                                   sizeof(items), 0, min(self.timeout_consulta, 15000))
            except Exception:
                log.debug("QueryDeviceLog (cuentas) falló", exc_info=True)
                break
            if not ok:
                log.debug("QueryDeviceLog (cuentas): %s", self.netclient.GetLastErrorMessage())
                break
            nuevos = 0
            for it in items:
                if not it.stuOperateTime.date:
                    break
                nuevos += 1
                op = txt(it.szOperation)
                texto = f"{op} {txt(it.szLogContext)} {txt(it.szDetailContext)}"
                bajo = texto.lower()
                fecha = self._fecha_log(it.stuOperateTime.date)
                ips = [ip for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", texto)
                       if not ip.startswith(("0.", "127."))]
                desde = ips[0] if ips else ("P2P/local" if "127.0.0." in texto else "")
                cabecera = f"{op} {txt(it.szLogContext)}".lower()
                if any(p in cabecera for p in _PALABRAS_LOGIN) \
                        and not any(p in cabecera for p in _PALABRAS_LOGOUT + ("fall", "fail", "remot")):
                    m = re.search(r"(?:Nombre(?: Usr)?|Username)\s*:\s*([^\s\\\"]+)", texto)
                    ultimo_login = (fecha, desde, m.group(1) if m else txt(it.szOperator))
                    continue
                # "Add User" / "Agregar usuario" / "Añadir usuario" / "Crear usuario".
                if not (any(p in bajo for p in ("add", "agreg", "añad", "anad", "crea", "nuevo"))
                        and any(p in bajo for p in ("user", "usuario", "account", "cuenta"))):
                    continue
                log.debug("Alta de usuario en el registro: %s", texto[:300])
                # Sin IP en el evento (visto real: "Añadir Usuario<wffygnc>"): la
                # sesión abierta justo antes es la pista de desde dónde se hizo.
                if not desde and ultimo_login and fecha and ultimo_login[0] \
                        and timedelta(0) <= fecha - ultimo_login[0] <= timedelta(minutes=30):
                    desde = (f"sesión de {ultimo_login[2]}" if ultimo_login[2] else "una sesión") \
                            + (f" desde {ultimo_login[1]}" if ultimo_login[1] else "") \
                            + f" abierta a las {ultimo_login[0]:%H:%M}"
                for nombre in nombres:
                    if re.search(rf"(?<![\w]){re.escape(nombre)}(?![\w])", texto) and nombre not in creados:
                        creados[nombre] = (fecha, desde)
            leidos += nuevos
            if not nuevos:
                break
        log.info("Búsqueda de altas de usuario: %s eventos de cuentas leídos, %s", leidos, creados)
        return creados

    def _leer_retencion(self, login_id, canales, estado_camaras, hora_equipo_txt):
        """Cuántos días de grabación guarda de verdad el equipo: fecha del
        archivo más antiguo del primer canal con cámara. El equipo devuelve los
        archivos más antiguos primero (visto real), así que aunque corte en el
        tope, el primero es el más viejo."""
        try:
            ref = datetime.strptime(str(hora_equipo_txt).strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ref = datetime.now()
        conectados = [int(m.group(1)) for m in re.finditer(
            r"Canal (\d+): CONNECTED", str(estado_camaras or ""))] or [1]
        canal = conectados[0]

        def _net_time(dt):
            t = NET_TIME()
            t.dwYear, t.dwMonth, t.dwDay = dt.year, dt.month, dt.day
            t.dwHour, t.dwMinute, t.dwSecond = dt.hour, dt.minute, dt.second
            return t
        try:
            ok, cantidad, infos = self.netclient.QueryRecordFile(
                login_id, canal - 1, int(EM_QUERY_RECORD_TYPE.ALL), _net_time(ref - timedelta(days=400)),
                _net_time(ref), None, min(self.timeout_consulta, 20000), True)
        except Exception as e:
            log.debug("QueryRecordFile (retención) falló", exc_info=True)
            return f"No disponible ({e})"
        if not ok:
            if self._sin_archivos_de_grabacion():
                return f"Sin grabaciones guardadas en el canal {canal}"
            if self._sin_almacenamiento():
                return _NO_APLICA_SIN_ALMACENAMIENTO
            return f"No disponible ({self.netclient.GetLastErrorMessage()})"
        inicios = []
        for i in range(cantidad):
            t = infos[i].starttime
            try:
                inicios.append(datetime(t.dwYear, t.dwMonth, t.dwDay, t.dwHour, t.dwMinute, t.dwSecond))
            except ValueError:
                continue
        if not inicios:
            return f"Sin grabaciones guardadas en el canal {canal}"
        mas_vieja = min(inicios)
        dias = (ref - mas_vieja).days
        return f"Guarda {dias} día(s) de grabación (canal {canal}, desde {mas_vieja:%Y-%m-%d})"

    def _leer_snmp_config(self, login_id):
        """Si el servicio SNMP está habilitado (SNMP.Enable), vía
        GetNewDevConfig con el nombre 'SNMP' (mismo mecanismo no confirmado
        contra CFG_CMD_TYPE que AccessFilter/SSHD/UPnP; ver aclaración de
        _leer_config_json_global). Dahua recomienda en su propia guía de
        ciberseguridad deshabilitar SNMP si no se usa, o usarlo solo de forma
        temporal para diagnóstico."""
        tabla, error = self._leer_config_json_global(login_id, "SNMP")
        if tabla is None:
            return error
        if "Enable" not in tabla:
            return f"Respuesta no reconocida (formato inesperado): {tabla}"

        habilitado = tabla.get("Enable")
        estado = "Habilitado" if habilitado else "Deshabilitado"
        version = tabla.get("Version") or tabla.get("ReadCommunity")
        partes = [f"SNMP {estado}"]
        if habilitado and version:
            partes.append(f"comunidad/versión: {version}")
        return ", ".join(partes)

    def _leer_multicast_config(self, login_id):
        """Si el equipo tiene Multicast habilitado (uno o más canales), vía
        GetNewDevConfig con el nombre 'Multicast' (mismo mecanismo no
        confirmado contra CFG_CMD_TYPE; ver aclaración de
        _leer_config_json_global). Dahua no lo marca como un riesgo en sí
        (a diferencia de SNMP/UPnP), pero recomienda desactivarlo si no se
        usa. La tabla puede venir como un único objeto o una lista (uno por
        canal); se contemplan los dos casos en vez de asumir uno solo.

        Tamaño de buffer: confirmado con pruebas reales que 8 KB no alcanza
        (falla con 'There is no sufficient buffer' incluso en equipos chicos
        de 8-16 canales), igual que pasó con 'Encode'/resolución por canal.
        En vez de subir a un tamaño fijo más grande (que podría volver a
        quedarse corto en un equipo de 32/64+ canales), se usa
        _consultar_config_con_reintento, que agranda el buffer solo si hace
        falta - sirve para cualquier cantidad de canales sin tener que
        adivinar de antemano."""
        try:
            crudo, error = self._consultar_config_con_reintento(login_id, "Multicast")
            if crudo is None:
                return f"No disponible ({error})"
            if not crudo:
                return "Sin datos"
            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                return f"Respuesta no reconocida (no es JSON): {crudo[:300]}"
            parametros = data.get("params", data) if isinstance(data, dict) else data
            tabla = parametros.get("table", parametros) if isinstance(parametros, dict) else parametros

            # Formato visto real en un NVR: la tabla viene agrupada por
            # protocolo, ej. {'DHII': [{'Enable': False, ...}], 'RTP': [...]},
            # con una lista de canales por cada uno. Se recorre cada grupo en
            # vez de rechazarlo como formato desconocido.
            if isinstance(tabla, dict) and "Enable" not in tabla and tabla and \
                    all(isinstance(v, (list, dict)) for v in tabla.values()):
                grupos = {proto: (v if isinstance(v, list) else [v]) for proto, v in tabla.items()}
            else:
                grupos = {None: tabla if isinstance(tabla, list) else [tabla]}

            total = 0
            activos_por_grupo = {}
            for proto, lista in grupos.items():
                if not lista or not all(isinstance(x, dict) for x in lista) \
                        or "Enable" not in lista[0]:
                    return f"Respuesta no reconocida (formato inesperado): {crudo[:300]}"
                total += len(lista)
                activos_por_grupo[proto] = sum(1 for x in lista if x.get("Enable"))

            activos = sum(activos_por_grupo.values())
            # Cada elemento es un stream (principal, secundario...), no un
            # canal: una cámara de 1 canal devuelve 2 elementos.
            if activos == 0:
                return "Multicast Deshabilitado (todos los streams)"
            if None in activos_por_grupo:
                return f"Multicast Habilitado en {activos} de {total} stream(s)"
            detalle = ", ".join(f"{proto}: {n}" for proto, n in activos_por_grupo.items() if n)
            return f"Multicast Habilitado en {activos} de {total} stream(s) ({detalle})"
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    def _leer_politica_bloqueo_login(self, login_id):
        """Combina dos consultas relacionadas con la protección contra fuerza
        bruta: cuántos intentos fallidos tolera el equipo antes de bloquear
        la cuenta (General.LockLoginTimes, confirmado contra un equipo real
        en una sesión anterior de este mismo proyecto: 'table.General.
        LockLoginTimes=3') y si el equipo notifica cuando hay intentos
        fallidos (LoginFailureAlarm.Enable, confirmado en el manual oficial
        de la API HTTP). No hace una consulta nueva de 'General' si ya
        falló antes en esta misma corrida (ambas usan el mismo mecanismo)."""
        intentos = None
        tabla_general, error_general = self._leer_config_json_global(login_id, "General")
        if tabla_general is not None:
            # Nombre que el instalador le puso al equipo (p. ej. "DVR_IES_LOS_NEVEROS"):
            # se usa en el informe para identificar la instalación.
            nombre = str(tabla_general.get("MachineName") or "").strip()
            self._nombre_maquina = nombre if nombre and nombre != "MachineName" else None
            intentos = tabla_general.get("LockLoginTimes")
            if intentos is None:
                politica_local = tabla_general.get("LocalPolicy")
                if isinstance(politica_local, dict):
                    intentos = politica_local.get("LockLoginTimes")

        tabla_alarma, error_alarma = self._leer_config_json_global(login_id, "LoginFailureAlarm")
        notifica = tabla_alarma.get("Enable") if tabla_alarma else None

        if intentos is None and notifica is None:
            return (f"No disponible (General: {error_general or 'sin dato'}; "
                    f"LoginFailureAlarm: {error_alarma or 'sin dato'})")

        partes = []
        if intentos is not None:
            if intentos in (0, "0"):
                partes.append("SIN límite de intentos fallidos (LockLoginTimes=0)")
            else:
                partes.append(f"Bloquea tras {intentos} intento(s) fallido(s)")
        else:
            partes.append("Límite de intentos: no disponible")
        if notifica is not None:
            partes.append(f"Notificación de intentos fallidos: {'Habilitada' if notifica else 'Deshabilitada'}")
        return ", ".join(partes)

    def _rpc_web(self, login_id, metodo, params=None, objeto=None, tam_buffer=1024 * 64):
        """Manda una consulta JSON-RPC (la misma API que usa la interfaz web
        del equipo, ej. 'magicBox.getDeviceType') por la conexión NetSDK ya
        autenticada, vía TransmitInfoForWeb. Sirve en equipos remotos donde
        el puerto 80 no llega al equipo, porque no usa HTTP: viaja por el
        mismo 37777 del login. Devuelve (params_dict, None) si el equipo
        respondió result=true, o (None, motivo) si no."""
        if self._enlace_perdido():
            return None, _MSG_ENLACE_PERDIDO
        pedido = {"method": metodo, "params": params, "id": 1, "session": 0}
        if objeto is not None:
            pedido["object"] = objeto
        crudo_in = json.dumps(pedido).encode("utf-8")
        entrada = create_string_buffer(crudo_in)
        salida = create_string_buffer(tam_buffer)
        try:
            ok = self.netclient.TransmitInfoForWeb(
                login_id, entrada, len(crudo_in), salida, tam_buffer, None, 5000
            )
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return None, f"{type(e).__name__}: {e}"
        if not ok:
            error = self.netclient.GetLastErrorMessage()
            self._registrar_respuesta("timeout" not in error.lower())
            return None, error
        self._registrar_respuesta(True)
        crudo = salida.value.decode("utf-8", errors="ignore").strip()
        try:
            data = json.loads(crudo)
        except json.JSONDecodeError:
            return None, f"respuesta no es JSON: {crudo[:200]}"
        if not isinstance(data, dict) or not data.get("result"):
            detalle = data.get("error") if isinstance(data, dict) else data
            return None, f"el equipo rechazó {metodo}: {json.dumps(detalle, ensure_ascii=False)[:200]}"
        parametros = data.get("params")
        if isinstance(parametros, dict):
            return parametros, None
        # Métodos tipo *.factory.instance devuelven el id del objeto en
        # 'result' (un número) y params=null.
        if not isinstance(data.get("result"), bool):
            return {"result": data.get("result")}, None
        return {}, None

    def _leer_modelo_via_rpc(self, login_id):
        """Modelo real vía magicBox.getDeviceType (responde {'type': ...}),
        por la conexión NetSDK. Es la misma consulta que hace la web del
        equipo, sin depender de que el puerto 80 llegue hasta él."""
        parametros, _ = self._rpc_web(login_id, "magicBox.getDeviceType")
        if parametros:
            modelo = parametros.get("type")
            if _modelo_valido(modelo):
                return str(modelo).strip()
        return None

    def _leer_alarmas_activas(self, login_id, num_canales, estado_camaras):
        """Alarmas de estado activas ahora mismo (solo lectura, CLIENT_QueryDevState):
        cámara tapada (DH_DEVSTATE_SHELTER_ALARM 0x0002: 16 bytes, un bit por canal) y
        pérdida de vídeo (DH_DEVSTATE_VIDEOLOST 0x003f: NET_CLIENT_VIDEOLOST_STATE,
        dwAlarmState[64], un bit por canal). Los discos no se piden aquí: ya los traen
        Almacenamiento y Salud del disco. Texto con _texto_alarmas_activas, o None si el
        equipo no contesta ninguna de las dos."""
        if not (self.sdk and getattr(self, "inicializado", False)
                and hasattr(self.sdk, "CLIENT_QueryDevState")):
            return None
        n = max(1, min(int(num_canales or 0) or 1, 2048))

        def consultar(tipo, buf):
            devueltos = ctypes.c_int(0)
            try:
                ok = self.sdk.CLIENT_QueryDevState(login_id, tipo, ctypes.byref(buf),
                                                   ctypes.sizeof(buf), ctypes.byref(devueltos),
                                                   self.timeout_consulta)
            except Exception:
                log.debug("QueryDevState 0x%x", tipo, exc_info=True)
                return False
            if not ok:
                log.debug("QueryDevState 0x%x no soportado: %s", tipo,
                          self.netclient.GetLastErrorMessage() if self.netclient else "")
            return bool(ok)

        tapadas = None
        buf = (ctypes.c_ubyte * 16)()
        if consultar(0x0002, buf):
            tapadas = [c + 1 for c in range(min(n, 128)) if buf[c // 8] >> (c % 8) & 1]

        class _VideoLost(ctypes.Structure):
            _fields_ = [("dwSize", ctypes.c_uint32), ("channelcount", ctypes.c_int),
                        ("dwAlarmState", ctypes.c_uint32 * 64)]
        perdidas = None
        est = _VideoLost()
        est.dwSize = ctypes.sizeof(est)
        if consultar(0x003F, est):
            perdidas = [c + 1 for c in range(n) if est.dwAlarmState[c // 32] >> (c % 32) & 1]
        return _texto_alarmas_activas(tapadas, perdidas, estado_camaras)

    def _leer_almacenamiento_via_rpc(self, login_id, motivo_anterior):
        """Almacenamiento (incluida la tarjeta SD de una cámara IP) vía
        storage.getDeviceAllInfo, con el mismo formato de texto que
        _leer_almacenamiento para que _evaluar_almacenamiento_riesgo lo
        entienda igual. Algunos firmwares exigen pedir antes una instancia
        (storage.factory.instance) y mandar su id como 'object': se prueba
        directo primero y, si falla, con instancia.

        Tres resultados posibles, para no confundir "no tiene" con "no se
        pudo saber": la lista de discos/SD, "Sin tarjeta SD/disco instalado"
        si el equipo responde con la lista vacía, o "No se pudo leer..." si
        ninguna de las dos vías responde."""
        parametros, error = self._rpc_web(login_id, "storage.getDeviceAllInfo")
        if parametros is None:
            instancia, error_inst = self._rpc_web(login_id, "storage.factory.instance")
            id_objeto = None
            if instancia is not None:
                # Según firmware, el id viene en params o directamente como result.
                id_objeto = instancia.get("result") if isinstance(instancia.get("result"), int) else None
            if id_objeto:
                parametros, error = self._rpc_web(login_id, "storage.getDeviceAllInfo", objeto=id_objeto)
            else:
                error = error_inst or error

        if parametros is None:
            # Visto real 12/12/2026 (IPC de 2016, firmware 2.460): getDeviceAllInfo da
            # «Unknown error» 268959743 sin tarjeta SD, pero storage.getDeviceNames
            # responde {"list": null}: el equipo no tiene ningún almacenamiento.
            nombres, _ = self._rpc_web(login_id, "storage.getDeviceNames")
            if isinstance(nombres, dict) and "list" in nombres and not nombres.get("list"):
                return "Sin tarjeta SD/disco instalado"
            return (f"No se pudo leer (puede tener tarjeta SD/disco; "
                    f"{motivo_anterior}; vía web: {error})")

        dispositivos = parametros.get("info") or []
        partes = []
        for disp in dispositivos:
            if not isinstance(disp, dict):
                continue
            estado_disp = disp.get("State")
            for det in disp.get("Detail") or [disp]:
                if not isinstance(det, dict):
                    continue
                nombre = det.get("Path") or disp.get("Name") or "Disco"
                total = det.get("TotalBytes")
                usado = det.get("UsedBytes")
                if det.get("IsError"):
                    estado = "Error / Fuera de línea"
                elif estado_disp and str(estado_disp).lower() not in ("success", "normal"):
                    estado = "Fuera de línea"
                else:
                    estado = "Normal"
                if isinstance(total, (int, float)) and total > 0 and isinstance(usado, (int, float)):
                    gb = 1024 ** 3
                    partes.append(f"{nombre}: {(total - usado) / gb:.1f}/{total / gb:.1f} GB libres ({estado})")
                else:
                    partes.append(f"{nombre}: capacidad no informada ({estado})")
        if not partes:
            return "Sin tarjeta SD/disco instalado"
        return " | ".join(partes)

    def _leer_almacenamiento(self, login_id):
        """Discos/almacenamiento, vía CLIENT_QueryDevInfo con el tipo
        STORAGE_INFOS (confirmado que existe en EM_QUERY_DEV_INFO_TYPE).
        emVolumeType se deja en 0 (no se confirmó la lista de valores de
        NET_VOLUME_TYPE); si el equipo real lo rechaza, el mensaje de error
        de GetLastErrorMessage() dirá por qué y se ajusta desde ahí."""
        try:
            stuIn = NET_IN_STORAGE_DEV_INFOS()
            stuIn.dwSize = sizeof(NET_IN_STORAGE_DEV_INFOS)
            stuIn.emVolumeType = 0

            stuOut = NET_OUT_STORAGE_DEV_INFOS()
            stuOut.dwSize = sizeof(NET_OUT_STORAGE_DEV_INFOS)
            for i in range(len(stuOut.stuStoregeDevInfos)):
                stuOut.stuStoregeDevInfos[i].dwSize = sizeof(SDK_STORAGE_DEVICE)

            ok = self.netclient.QueryDevInfo(
                login_id, int(EM_QUERY_DEV_INFO_TYPE.STORAGE_INFOS), stuIn, stuOut,
                None, self.timeout_consulta
            )
            if not ok:
                # Visto real en cámaras IP: esta consulta no está soportada
                # aunque la cámara tenga tarjeta SD, así que no alcanza para
                # decir "sin disco". Se prueba por la vía de la interfaz web.
                return self._leer_almacenamiento_via_rpc(
                    login_id, self.netclient.GetLastErrorMessage()
                )

            partes = []
            for i in range(stuOut.nDevInfosNum):
                d = stuOut.stuStoregeDevInfos[i]
                nombre = d.szName.decode('latin-1', errors='ignore').strip('\x00').strip() or f"Disco {i + 1}"
                total_gb = d.nTotalSpace / (1024 ** 3) if d.nTotalSpace else 0.0
                libre_gb = d.nFreeSpace / (1024 ** 3) if d.nFreeSpace else 0.0
                estado = _describir_estado_disco(d.byState)
                partes.append(f"{nombre}: {libre_gb:.1f}/{total_gb:.1f} GB libres ({estado})")

            return " | ".join(partes) if partes else "Sin discos reportados"
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    def _modos_programados(self, login_id, canales):
        """'Canal 1-3 solo por eventos (movimiento); Canal 4 continua', según el
        calendario de grabación (config 'Record') de toda la semana. None si el
        equipo no lo da."""
        crudo, error = self._consultar_config_con_reintento(login_id, "Record")
        if not crudo:
            log.debug("Config Record: %s", error)
            return None
        try:
            tabla = json.loads(crudo)
        except json.JSONDecodeError:
            return None
        log.debug("Config Record: %s", crudo[:1500])
        tabla = tabla.get("params", tabla) if isinstance(tabla, dict) else tabla
        hoy = datetime.now()
        por_modo = {}
        for c in canales:
            tipos, alguno = set(), False
            for d in range(7):
                cal = _calendario_canal(tabla, c, hoy + timedelta(days=d))
                if cal is None:
                    continue
                alguno = True
                for _a, _b, t in cal:
                    tipos |= t
            if alguno:
                por_modo.setdefault(_texto_modo(tipos), []).append(c)
        if not por_modo:
            return None
        return "; ".join(f"{_rango_de_canales(cs)} {modo}" for modo, cs in por_modo.items())

    def _leer_modo_grabacion(self, login_id):
        """Canales con la grabación apagada (RecordMode.Mode=2), vía
        GetNewDevConfig 'RecordMode' (nombre de la API HTTP/CGI de Dahua: 0 =
        automática/programada, 1 = manual, 2 = apagada). Devuelve (set de
        canales apagados 1-based, None) o (None, motivo)."""
        crudo, error = self._consultar_config_con_reintento(login_id, "RecordMode")
        if crudo is None:
            return None, f"No disponible ({error})"
        try:
            data = json.loads(crudo)
        except json.JSONDecodeError:
            return None, "Respuesta no reconocida (no es JSON)"
        parametros = data.get("params", data) if isinstance(data, dict) else data
        tabla = parametros.get("table", parametros) if isinstance(parametros, dict) else parametros
        if isinstance(tabla, dict):
            tabla = [tabla]
        if not isinstance(tabla, list) or not all(isinstance(x, dict) and "Mode" in x for x in tabla):
            log.debug("RecordMode con formato inesperado: %s", crudo[:500])
            return None, "Respuesta no reconocida (formato inesperado)"
        return {i + 1 for i, x in enumerate(tabla) if str(x.get("Mode")) == "2"}, None

    def _leer_sobrescritura(self, login_id):
        """Si el equipo sobrescribe lo más antiguo cuando el disco se llena.
        El nombre exacto de la clave varía según firmware y no está confirmado
        contra un equipo real: se busca en 'StorageGlobal' y 'RecordStoragePoint'
        cualquier clave tipo Overwrite/Cover/Recycle. Si no aparece, se dice
        que el equipo no lo informa (y el contenido queda en el log)."""
        def _buscar(obj):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if re.search(r"overwrite|cover|recycle|cycle", str(k), re.I) and isinstance(v, (bool, int)):
                        return bool(v)
                    hallado = _buscar(v)
                    if hallado is not None:
                        return hallado
            elif isinstance(obj, list):
                for v in obj:
                    hallado = _buscar(v)
                    if hallado is not None:
                        return hallado
            return None

        for comando in ("StorageGlobal", "RecordStoragePoint"):
            crudo, _error = self._consultar_config_con_reintento(login_id, comando)
            if not crudo:
                continue
            try:
                data = json.loads(crudo)
            except json.JSONDecodeError:
                continue
            log.debug("Config %s: %s", comando, crudo[:1500])
            valor = _buscar(data)
            if valor is not None:
                return "Habilitada" if valor else "DESHABILITADA (deja de grabar al llenarse)"
        return "no informada por el equipo"

    def _leer_grabaciones_recientes(self, login_id, canales, hora_equipo_txt, silencioso=True):
        """Si cada canal grabó en la última hora o, si no, en las últimas 24 h,
        vía CLIENT_QueryRecordFile (la misma búsqueda que la reproducción del
        equipo). Devuelve ({canal 1-based: fin de la grabación más reciente
        hallada, None si no hay en 24 h, o _CONSULTA_FALLIDA}, hora de
        referencia). La ventana se toma respecto de la hora del propio equipo.

        Ventanas cortas a propósito: visto real en un XVR con grabación por
        movimiento, 7 días eran más de 5000 archivos por canal; el equipo
        devuelve los más antiguos primero y corta ahí (la "última" salía días
        atrás aunque seguía grabando), y cada búsqueda tardaba ~30 s por el
        túnel P2P."""
        try:
            ref = datetime.strptime(str(hora_equipo_txt).strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ref = datetime.now()

        def _net_time(dt):
            t = NET_TIME()
            t.dwYear, t.dwMonth, t.dwDay = dt.year, dt.month, dt.day
            t.dwHour, t.dwMinute, t.dwSecond = dt.hour, dt.minute, dt.second
            return t

        fin = _net_time(ref + timedelta(minutes=10))
        ventanas = [_net_time(ref - timedelta(hours=1)), _net_time(ref - timedelta(hours=24))]

        # Por un túnel relay inestable cada búsqueda puede agotar su tiempo de
        # espera: se acota el total y se corta tras 2 fallos seguidos, para que
        # un enlace caído no deje la auditoría colgada varios minutos.
        espera = min(self.timeout_consulta, 10000)
        limite = time.monotonic() + 120
        ultimas, fallos_seguidos = {}, 0
        for n, canal in enumerate(canales, 1):
            if fallos_seguidos >= 2 or time.monotonic() > limite or self._enlace_perdido():
                log.info("Búsqueda de grabaciones cortada en el canal %s (fallos: %s)",
                         canal, fallos_seguidos)
                for resto in canales[n - 1:]:
                    ultimas[resto] = _CONSULTA_FALLIDA
                break
            if not silencioso:
                print(f"\r    [i] Buscando grabaciones: canal {n}/{len(canales)}...",
                      end="", flush=True)
            resultado = None
            for inicio in ventanas:
                t0 = time.monotonic()
                ok, cantidad, infos = self.netclient.QueryRecordFile(
                    login_id, canal - 1, int(EM_QUERY_RECORD_TYPE.ALL), inicio, fin,
                    None, espera, True)
                demora = time.monotonic() - t0
                codigo = None if ok else self.netclient.GetLastError()
                log.debug("QueryRecordFile canal %s desde %s: ok=%s archivos=%s código=%s %.1fs",
                          canal, f"{inicio.dwDay:02d} {inicio.dwHour:02d}:{inicio.dwMinute:02d}",
                          ok, cantidad, codigo, demora)
                if not ok:
                    # Solo el código de "sin archivos" (24, confirmado real)
                    # cuenta como canal sin grabar. Cualquier otro error, aunque
                    # llegue al instante, es un fallo: visto real con la sesión
                    # caída, todas las búsquedas fallaban en 0 s con el código
                    # 516 y salía "grabación detenida" en los 32 canales.
                    if self._sin_archivos_de_grabacion():
                        continue
                    resultado = _CONSULTA_FALLIDA
                    self._registrar_respuesta(False)
                    break
                self._registrar_respuesta(True)
                fechas = []
                for i in range(cantidad):
                    t = infos[i].endtime
                    try:
                        fechas.append(datetime(t.dwYear, t.dwMonth, t.dwDay,
                                               t.dwHour, t.dwMinute, t.dwSecond))
                    except ValueError:
                        continue
                if fechas:
                    resultado = max(fechas)
                    break
            ultimas[canal] = resultado
            fallos_seguidos = fallos_seguidos + 1 if resultado is _CONSULTA_FALLIDA else 0
        if not silencioso:
            print()
        return ultimas, ref

    def _capturar_imagenes(self, login_id, num_canales, estado_camaras, serial, silencioso=True):
        """Una imagen (JPEG) de cada canal con cámara, vía CLIENT_SnapPictureToFile,
        para mostrar en el informe qué ve cada cámara. Se guardan reducidas
        (640 px de ancho) en %LOCALAPPDATA%\\DahuaAuditor\\capturas, fuera del
        proyecto y de MEGA. Devuelve {canal 1-based: ruta}."""
        conectados = _canales_a_revisar(estado_camaras, num_canales)
        self._imagenes_imposibles = False
        # Reanudación tras un corte del túnel: no se repiten los canales que ya
        # tienen imagen.
        hechos = {int(c) for c in ((getattr(self, "_previo_auditoria", None) or {})
                                   .get("capturas") or {})}
        conectados = [c for c in conectados if c not in hechos]
        if not conectados:
            return {}
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        nombre = re.sub(r"[^\w-]", "_", str(serial or "equipo"))
        carpeta = os.path.join(base, "DahuaAuditor", "capturas",
                               f"{nombre}_{datetime.now():%Y%m%d_%H%M%S}")
        os.makedirs(carpeta, exist_ok=True)

        rutas, fallos_seguidos, video_util, snap_util = {}, 0, True, True
        limite = time.monotonic() + 150
        espera = min(self.timeout_consulta, 8000)
        tam = 4 * 1024 * 1024
        for n, canal in enumerate(conectados, 1):
            if fallos_seguidos >= 3 or time.monotonic() > limite or self._enlace_perdido():
                log.info("Capturas cortadas en el canal %s", canal)
                break
            if not silencioso:
                print(f"\r    [i] Capturando imagen: canal {n}/{len(conectados)}...", end="", flush=True)
            entrada = NET_IN_SNAP_PIC_TO_FILE_PARAM()
            entrada.dwSize = sizeof(NET_IN_SNAP_PIC_TO_FILE_PARAM)
            entrada.stuParam.Channel = canal - 1
            entrada.stuParam.Quality = 4
            entrada.stuParam.ImageSize = 2
            entrada.stuParam.mode = 0
            entrada.stuParam.CmdSerial = n
            buffer = create_string_buffer(tam)
            salida = NET_OUT_SNAP_PIC_TO_FILE_PARAM()
            salida.dwSize = sizeof(NET_OUT_SNAP_PIC_TO_FILE_PARAM)
            salida.szPicBuf = ctypes.cast(buffer, c_char_p)
            salida.dwPicBufLen = tam
            # Visto real por relay: alguna imagen llega cortada (empieza bien
            # pero no termina) o no llega a tiempo (cámara 360 de 2560x2560 en
            # un NVR4232). Se reintenta una vez con más espera y, si sigue
            # fallando, se omite.
            datos, ok = b"", False
            # Si en un canal la captura del SDK no contestó y el video sí, se va
            # directo al video en los demás (visto real 01/11/2026 en un NVR: 24 s
            # perdidos por canal y el tope de tiempo cortaba antes del último).
            for _intento in range(2 if snap_util else 0):
                try:
                    ok = self.netclient.SnapPictureToFile(login_id, entrada, salida,
                                                          espera * (1 + _intento))
                except Exception:
                    log.debug("SnapPictureToFile falló en el canal %s", canal, exc_info=True)
                    ok = False
                datos = buffer.raw[:salida.dwPicBufRetLen] if ok else b""
                if _jpeg_completo(datos) or self._enlace_perdido():
                    break
                log.debug("Imagen %s en el canal %s; reintento",
                          f"cortada ({len(datos)} bytes)" if ok else "sin respuesta", canal)
            if not _jpeg_completo(datos) and not self._enlace_perdido() and video_util:
                # Plan B: abrir el video del canal y sacar la foto del video.
                # Visto real 31/10/2026: una cámara ITC (tráfico) en un NVR, por
                # P2P, contesta "Protocol error" a la captura pero sí da video.
                datos = self._captura_por_video(login_id, canal, carpeta)
                # Si el video tampoco da cuadro en un canal, no se insiste en los
                # demás (visto real: NVR5216 con "Render library snapshot error"
                # en todos; eran ~12 s más por canal).
                video_util = _jpeg_completo(datos)
                if video_util and snap_util and not ok:
                    snap_util = False
                elif not video_util:
                    snap_util = True  # sin video, la captura del SDK vuelve a ser la única vía
            if not _jpeg_completo(datos):
                fallos_seguidos += 1
                log.debug("Sin imagen en el canal %s (%s)", canal,
                          self.netclient.GetLastErrorMessage() if not ok else "no es JPEG")
                continue
            fallos_seguidos = 0
            ruta = os.path.join(carpeta, f"canal_{canal:02d}.jpg")
            rutas[canal] = _guardar_captura_reducida(datos, ruta)
        if not silencioso:
            print()
        # Ni la captura ni el video dieron nada con el enlace sano: reabrir el
        # túnel para reintentar imágenes no sirve (visto real: NVR5216).
        self._imagenes_imposibles = (not any(rutas.values()) and not video_util
                                     and not self._enlace_perdido())
        return {c: r for c, r in rutas.items() if r}

    def _captura_por_video(self, login_id, canal, carpeta):
        """Foto de un canal sacada de su video en vivo, para cámaras que no
        aceptan la orden de captura remota. Primero el substream en una ventana
        fuera de pantalla; si no da cuadro, el stream principal en una ventana
        en pantalla pero transparente (visto real 01/11/2026: un NVR5216 daba
        "Render library snapshot error" con el primero)."""
        datos = self._captura_por_video_tipo(login_id, canal, carpeta, SDK_RealPlayType.Realplay_1,
                                             fuera_de_pantalla=True, espera=12.0)
        if not _jpeg_completo(datos) and not self._enlace_perdido():
            datos = self._captura_por_video_tipo(login_id, canal, carpeta,
                                                 SDK_RealPlayType.Realplay_0,
                                                 fuera_de_pantalla=False, espera=10.0)
        return datos

    def _captura_por_video_tipo(self, login_id, canal, carpeta, tipo, fuera_de_pantalla, espera):
        """RealPlayEx sobre una ventanita para que play.dll decodifique, y
        CapturePictureEx2 a un JPEG. Devuelve los bytes del JPEG o b""."""
        if not TKINTER_DISPONIBLE:
            return b""
        ruta = os.path.join(carpeta, f"video_{canal:02d}.jpg")
        raiz = realplay = None
        try:
            raiz = tk.Tk()
            raiz.overrideredirect(True)
            if fuera_de_pantalla:
                raiz.geometry("352x288-4000-4000")
            else:
                raiz.geometry("352x288+0+0")
                try:
                    raiz.attributes("-alpha", 0.01)  # casi invisible pero dibujada
                    raiz.attributes("-topmost", False)
                except Exception:
                    pass
            raiz.update()
            realplay = self.netclient.RealPlayEx(login_id, canal - 1, raiz.winfo_id(), tipo)
            if not realplay:
                log.debug("RealPlayEx canal %s: %s", canal, self.netclient.GetLastErrorMessage())
                return b""
            entrada = NET_IN_CAPTURE_PICTURE()
            entrada.dwSize = sizeof(NET_IN_CAPTURE_PICTURE)
            entrada.emFormat = int(NET_CAPTURE_FORMATS.CAPTURE_JPEG)
            entrada.szPicFilePath = ruta.encode("mbcs", errors="replace")
            salida = NET_OUT_CAPTURE_PICTURE()
            salida.dwSize = sizeof(NET_OUT_CAPTURE_PICTURE)
            limite = time.monotonic() + espera
            time.sleep(1.5)  # el primer cuadro completo tarda en llegar
            while time.monotonic() < limite and not self._enlace_perdido():
                raiz.update()
                # play.dll imprime por su cuenta "correct_quant_table..." al
                # armar el JPEG: se calla la salida C mientras dura la captura.
                with _salida_c_silenciada():
                    capturado = self.netclient.CapturePictureEx2(realplay, entrada, salida)
                if capturado:
                    try:
                        with open(ruta, "rb") as f:
                            datos = f.read()
                    except OSError:
                        datos = b""
                    if _jpeg_completo(datos):
                        log.info("Imagen del canal %s sacada del video (%s)", canal, tipo.name)
                        return datos
                time.sleep(0.7)
            log.debug("Sin cuadro del video del canal %s (%s): %s", canal, tipo.name,
                      self.netclient.GetLastErrorMessage())
            return b""
        except Exception:
            log.debug("Captura por video falló en el canal %s", canal, exc_info=True)
            return b""
        finally:
            if realplay:
                try:
                    self.netclient.StopRealPlayEx(realplay)
                except Exception:
                    pass
            if raiz is not None:
                try:
                    raiz.destroy()
                except Exception:
                    pass
            try:
                os.remove(ruta)
            except OSError:
                pass

    def _sin_almacenamiento(self):
        """True si el almacenamiento leído en esta auditoría dice que el equipo no
        tiene tarjeta SD ni disco (lo deja _leer_almacenamiento en
        self._almacenamiento_leido)."""
        return str(getattr(self, "_almacenamiento_leido", "") or "").startswith(
            ("Sin tarjeta SD/disco", "Sin discos reportados"))

    def _sin_archivos_de_grabacion(self):
        """True si el último error del SDK es 'no hay archivos' (búsqueda vacía)
        y no un fallo de la consulta. Según el dhnetsdk.h, NET_NO_RECORD_FOUND
        es el código 13 (la tabla del wrapper lo traduce mal); 1147/1148 son
        'no record' / 'no more records'. Sin confirmar contra un equipo real:
        la mayoría devuelve éxito con 0 archivos, que no pasa por acá."""
        try:
            codigo = self.netclient.GetLastError()
        except Exception:
            codigo = None
        texto = str(self.netclient.GetLastErrorMessage() or "").lower()
        # 24: confirmado real (XVR5116H por túnel P2P, 18/10/2026) para un canal
        # sin archivos en la ventana pedida.
        return codigo in (13, 24, 1147, 1148) or "no record" in texto

    def _leer_estado_grabacion(self, login_id, num_canales, estado_camaras, hora_equipo_txt,
                               silencioso=True):
        """Responde "¿está grabando de verdad?": canales con grabación en las
        últimas 24 h, los que no, los que tienen la grabación apagada y si el
        equipo sobrescribe al llenarse el disco. Solo se revisan los canales
        con cámara conectada (o todos, si no se pudo leer su estado)."""
        try:
            conectados = _canales_a_revisar(estado_camaras, num_canales)
            if not conectados and _ninguna_camara_conectada(estado_camaras):
                return "No aplica: ninguna cámara conectada (no hay nada que grabar)"
            if not conectados:
                return "No disponible (el equipo no informa canales)"

            apagados, error_modo = self._leer_modo_grabacion(login_id)
            ultimas, ref = self._leer_grabaciones_recientes(login_id, conectados, hora_equipo_txt,
                                                            silencioso=silencioso)
            sobrescritura = self._leer_sobrescritura(login_id)

            fallidos = [c for c, dt in ultimas.items() if dt is _CONSULTA_FALLIDA]
            if len(fallidos) == len(ultimas) and self._sin_almacenamiento():
                # Sin SD/disco la búsqueda falla (visto real: código 21, «Error occurs
                # when verify returned data»): no es que no responda, es que no hay dónde.
                return _NO_APLICA_SIN_ALMACENAMIENTO
            if len(fallidos) == len(ultimas):
                return (f"No disponible (el equipo no respondió a la búsqueda de grabaciones: "
                        f"{self.netclient.GetLastErrorMessage()}) | "
                        f"Sobrescritura al llenarse el disco: {sobrescritura}")
            ultimas = {c: dt for c, dt in ultimas.items() if dt is not _CONSULTA_FALLIDA}
            con_grabacion = [c for c, dt in ultimas.items() if dt is not None]
            en_ultima_hora = [c for c in con_grabacion if ref - ultimas[c] <= timedelta(hours=1)]
            sin_grabacion = []
            for c in sorted(c for c, dt in ultimas.items() if dt is None):
                detalle = "ninguna en 24 h"
                if apagados and c in apagados:
                    detalle += ", grabación apagada"
                sin_grabacion.append(f"Canal {c} ({detalle})")

            partes = [f"Con grabación en las últimas 24 h: {len(con_grabacion)} de "
                      f"{len(ultimas)} canal(es) revisado(s) ({len(en_ultima_hora)} en la "
                      f"última hora)"]
            if sin_grabacion:
                partes.append("SIN GRABACIÓN EN 24 H: " + ", ".join(sin_grabacion))
            if fallidos:
                partes.append("no revisados (sin respuesta o tiempo agotado): " +
                              _rango_de_canales(fallidos))
            if apagados:
                otros = sorted(c for c in apagados if c not in ultimas)
                if otros:
                    partes.append("grabación apagada también en: " +
                                  ", ".join(f"Canal {c}" for c in otros))
            elif error_modo:
                log.debug("RecordMode: %s", error_modo)
            modos = self._modos_programados(login_id, conectados)
            if modos:
                partes.append("Modo programado: " + modos)
            partes.append(f"Sobrescritura al llenarse el disco: {sobrescritura}")
            return " | ".join(partes)
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            return f"No disponible ({e})"

    # El wrapper oficial de NetSDK trae algunos mensajes de error fijos en
    # chino (no son códigos, son texto plano tal cual los imprime la propia
    # librería). Se tradujeron los que se confirmaron en pruebas reales
    # contra equipos remotos; si aparece uno nuevo se agrega acá.
    _TRADUCCION_ERRORES_SDK = {
        "主连接失败": "Fallo de conexión principal (no se pudo establecer "
                      "la conexión TCP con el equipo: IP/puerto incorrecto, "
                      "equipo apagado, o bloqueado por firewall/router)",
        "登录超时": "Tiempo de espera del login agotado (la conexión TCP se "
                    "abrió pero el equipo no completó el login a tiempo)",
        "账号或密码错误": "Usuario o contraseña incorrectos (el equipo rechazó "
                          "las credenciales; cuidado, tras varios intentos se bloquea)",
    }

    def _traducir_error_sdk(self, texto):
        if not texto:
            return texto
        return self._TRADUCCION_ERRORES_SDK.get(texto.strip(), texto)

    def _login_antiguo(self, ip, puerto, usuario, password, silencioso=False, espera=30):
        """CLIENT_LoginEx2 (login anterior al 'high level security'), en un hilo
        con tope de tiempo. Devuelve (login_id, device_info, segundos)."""
        if not silencioso:
            print("[i] Pruebo el método de login antiguo del SDK...")
        resultado = {}

        def _hacer():
            try:
                resultado["v"] = self.netclient.LoginEx2(ip, puerto, usuario, password,
                                                         EM_LOGIN_SPAC_CAP_TYPE.TCP)
            except Exception:
                log.debug("LoginEx2 falló", exc_info=True)
        sdk_login = getattr(self.netclient, "sdk", None)
        if sdk_login is not None and hasattr(sdk_login, "CLIENT_SetConnectTime"):
            sdk_login.CLIENT_SetConnectTime(espera * 1000, 1)  # por el túnel
        t0 = time.time()
        hilo = threading.Thread(target=_hacer, daemon=True)
        hilo.start()
        hilo.join(espera + 5)
        dt = time.time() - t0
        if sdk_login is not None and hasattr(sdk_login, "CLIENT_SetConnectTime"):
            sdk_login.CLIENT_SetConnectTime(5000, 1)
        v = resultado.get("v")
        login_id = v[0] if isinstance(v, tuple) and v else 0
        if not login_id:
            mensaje = v[2] if isinstance(v, tuple) and len(v) > 2 else "sin respuesta"
            if not silencioso:
                print(f"[-] El login antiguo tampoco entró ({mensaje}).")
            return 0, None, dt
        if not silencioso:
            print(f"[✔] Entró con el login antiguo en {dt:.1f}s.")
        return login_id, v[1], dt

    def _es_fallo_de_contrasena(self, error_msg):
        texto = str(error_msg or self.netclient.GetLastErrorMessage() or "")
        return any(p in texto.lower() for p in ("密码", "password", "contraseña", "账号"))

    def _reportar_login_fallido(self, dt, error_msg, silencioso=False):
        # LoginWithHighLevelSecurity ya imprime error_msg por su cuenta (viene
        # del código fuente del wrapper), pero lo repetimos aquí junto al
        # tiempo transcurrido y GetLastErrorMessage() por si error_msg viene
        # vacío (por ejemplo, timeout de red antes de que el equipo responda
        # con un código de error propio).
        if silencioso:
            return
        detalle = self._traducir_error_sdk(error_msg or self.netclient.GetLastErrorMessage())
        print(f"[-] Login fallido en {dt:.1f}s. Motivo: {detalle}")

    def conectar_y_extraer_configuracion(self, ip, puerto, usuario, password, silencioso=False):
        """Auditoría por IP:puerto y, si el equipo tiene el P2P activo, la misma
        prueba de p2pwn que en las auditorías por número de serie (pedido
        10/11/2026)."""
        res = self._conectar_y_extraer_configuracion(ip, puerto, usuario, password, silencioso)
        if res and not str(ip).startswith("127."):
            try:
                _p2pwn_auditoria_ip(res, silencioso)
            except Exception:
                log.info("Prueba p2pwn por IP de %s falló", ip, exc_info=True)
        return res

    def _conectar_y_extraer_configuracion(self, ip, puerto, usuario, password, silencioso=False):
        """Login TCP directo (IP:puerto) con el wrapper oficial NetClient.

        silencioso=True se usa al escanear un segmento en paralelo (varios
        hilos a la vez): calla los avisos internos de conexión/HTTP de cada
        intento para no entrelazar la consola, igual que hace
        comprobar_dahua_http(silencioso=True) en las opciones 1/2."""
        if not self.netclient_listo:
            print("[-] NetClient no está inicializado (revisa el paquete 'NetSDK').")
            return None

        clave_fallos = f"{ip}:{puerto}"
        aviso = _aviso_fallos_login(clave_fallos)
        if aviso and not silencioso:
            print(f"[!] {aviso}.")
        login_id, device_info, error_msg, dt = self._login_alto_nivel(
            ip, puerto, usuario, password, EM_LOGIN_SPAC_CAP_TYPE.TCP,
            f"Conectando (TCP directo, NetSDK oficial) a {ip}:{puerto}",
            silencioso=silencioso
        )

        if not login_id:
            self._reportar_login_fallido(dt, error_msg, silencioso=silencioso)
            if self._es_fallo_de_contrasena(error_msg):
                _registrar_login(clave_fallos, ok=False)
                return None
            # Por el túnel, firmwares viejos a veces no completan el login
            # moderno (visto real 01/11/2026, XVR5116HS-I3 de 2022: timeout a los
            # 30 s). Se prueba una vez el login antiguo del SDK (CLIENT_LoginEx2).
            if str(ip).startswith("127.") and dt >= 25:
                login_id, device_info, dt = self._login_antiguo(ip, puerto, usuario, password,
                                                                 silencioso)
            if not login_id:
                return None

        _registrar_login(clave_fallos, ok=True)
        self._timeouts_seguidos = 0
        self._nombre_maquina = None
        self._mac_red = None
        if not silencioso:
            print(f"[✔] Conexión establecida en {dt:.1f}s (login_id={login_id}).")

        serial = device_info.sSerialNumber.decode('latin-1', errors='ignore').strip('\x00').strip()
        canales = device_info.nChanNum
        dvr_type = device_info.nDVRType
        discos = device_info.nDiskNum
        alarm_in = device_info.nAlarmInPortNum
        alarm_out = device_info.nAlarmOutPortNum

        # NET_DEVICEINFO_Ex (lo que trae el login) no incluye el nombre de
        # modelo real, solo S/N y un código de tipo genérico. El modelo real
        # (p.ej. "IPC-HDW1239T1-A-LED") sí viene en la consulta HTTP/CGI que
        # ya usan las opciones 1/2 (magicBox.cgi -> version.Hardware). Se
        # intenta acá también, en el puerto 80 estándar, con las mismas
        # credenciales; si no responde (puerto distinto, sin HTTP habilitado,
        # etc.) se cae de vuelta al texto genérico, sin romper nada.
        modelo_real = None
        por_tunel = str(ip).startswith("127.")
        # Por túnel P2P, cada consulta tarda más (latencia de la nube) y en un
        # NVR grande las respuestas son pesadas; se amplía el tiempo de espera.
        self.timeout_consulta = 20000 if por_tunel else 5000
        try:
            if por_tunel:
                # Por el túnel P2P solo viaja el 37777: no hay HTTP que consultar.
                raise RuntimeError("destino es el túnel P2P (sin HTTP)")
            # Con una sola IP, que se vea por qué falló (puerto 80 no expuesto
            # hacia afuera es lo más común en equipos remotos con solo el
            # puerto NetSDK reenviado) en vez de fallar en silencio sin dejar
            # rastro de que se intentó. Al escanear un segmento en paralelo,
            # en cambio, se calla para no entrelazar la consola entre hilos.
            info_http = comprobar_dahua_http(ip, 80, usuario, password, silencioso=silencioso)
            if info_http and _modelo_valido(info_http.get("modelo")):
                modelo_real = info_http["modelo"]
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            if not silencioso:
                print(f"[i] No se pudo obtener el modelo real por HTTP: {e}")

        # Plan B si el HTTP no dio el modelo real: pasa seguido cuando el
        # puerto 80 de la IP pública llega a un router/panel del ISP en vez
        # de al propio equipo (solo el 37777 está reenviado). Esta consulta
        # va por la misma conexión NetSDK ya autenticada, sin depender de
        # otro puerto. Primero la misma consulta que hace la web
        # (magicBox.getDeviceType) pero por NetSDK; después las de antes.
        if not modelo_real:
            modelo_real = self._leer_modelo_via_rpc(login_id)
        if not modelo_real:
            modelo_real = self._leer_modelo_real(login_id)

        # Plan C: CLIENT_QueryDevState (plan B) no está soportado en cámaras
        # IP standalone (confirmado con GetLastError=0x80000004 contra un
        # equipo real) - se intenta por la config general del equipo.
        if not modelo_real:
            modelo_real = self._leer_modelo_via_config_general(login_id)

        modelo = modelo_real or "Dahua Genérico"
        tipo_dispositivo = _describir_tipo_dispositivo(dvr_type) if dvr_type > 0 else "N/D"

        # Por un túnel relay cada consulta puede tardar mucho: se muestra en qué
        # paso va para que no parezca colgado (y queda en el log).
        def paso(texto):
            log.info("Leyendo %s de %s", texto, ip)
            if not silencioso:
                print(f"    [i] Leyendo {texto}...", flush=True)

        # Reanudación: si el túnel se cortó en una pasada anterior, lo que ya se
        # leyó bien se reutiliza y solo se pide lo que faltó (antes se bajaba
        # todo de nuevo; por relay eran varios minutos perdidos).
        previo = getattr(self, "_previo_auditoria", None) or {}

        def ya(*claves):
            """Valores previos de esas claves si están todos completos, o None."""
            valores = [previo.get(c) for c in claves]
            if previo and all(not _dato_falta(v) for v in valores):
                return valores if len(claves) > 1 else valores[0]
            return None

        if previo:
            print("    [i] Se reutiliza lo ya leído en la pasada anterior; solo se pide lo que faltó.")
        paso("hora y estado de cámaras")
        hora_txt, estado_camaras = self._leer_info_extra(login_id, canales)
        paso("firmware y usuarios")
        firmware = ya("firmware") or self._leer_firmware(login_id)
        self._usuarios_lista = previo.get("_usuarios_lista") or []
        # Solo en memoria y solo para comparar (ver _formato_clave_entregada).
        self._credencial_actual = (usuario, password)
        usuarios_txt = ya("usuarios_detalle") or self._leer_usuarios(login_id)
        usuarios_onvif_txt = ya("usuarios_onvif") or self._leer_usuarios_onvif(login_id)
        paso("canales")
        canales_detalle = ya("canales_detalle") or self._leer_canales_detalle(login_id, canales)
        titulos_canal = ya("titulos_canal") or self._leer_titulos_canal(login_id)
        resolucion_canal = ya("resolucion_canal")
        if not resolucion_canal:
            resolucion_canal = self._leer_resolucion_canal(login_id, canales)
            resolucion_canal = _combinar_resolucion(
                resolucion_canal, self._leer_resolucion_entrada(login_id, canales, estado_camaras))
        camaras_ip, canales_tipo = (ya("camaras_ip", "canales_tipo")
                                    or self._leer_camaras_ip(login_id))
        estado_camaras = _sin_camara_a_empty(estado_camaras, camaras_ip, canales_tipo)
        if canales_tipo and "configurada" in canales_tipo and "conectada" not in canales_tipo \
                and re.search(r"Canal \d+: \w+", str(estado_camaras or "")):
            n_ok = len(re.findall(r"Canal \d+: CONNECTED\b", str(estado_camaras)))
            canales_tipo += f", {n_ok} conectada{'s' if n_ok != 1 else ''}"
        credenciales_camaras_txt = (ya("credenciales_camaras")
                                    or self._auditar_credenciales_camaras(login_id, password))
        paso("configuración de seguridad y red")
        access_filter_txt = ya("access_filter") or self._leer_access_filter(login_id)
        onvif_login_check_txt = ya("onvif_login_check") or self._leer_onvif_login_check(login_id)
        sshd_txt = ya("sshd_estado") or self._leer_sshd_config(login_id)
        upnp_txt = ya("upnp_estado") or self._leer_upnp_config(login_id)
        p2p_clasico_txt = ya("p2p_clasico_estado") or self._leer_estado_p2p_clasico(login_id)
        # Visto real 26/11/2026 (XVR5104H-X1): el SDK no da 'T2UServer' en ese
        # firmware, pero la web sí; por el túnel P2P no hay web (127.x).
        if not _dato_real(p2p_clasico_txt) and not str(ip).startswith("127."):
            # El 37777 es el puerto del SDK (protocolo propio, no HTTP): pedirle la web
            # solo esperaba 10 s hasta dar error.
            puertos_web = (80,) if puerto == 37777 else (80, puerto)
            p2p_clasico_txt = (_p2p_clasico_por_web(ip, puertos_web, usuario, password)
                               or "No disponible (este firmware no da la configuración del "
                                  "P2P clásico ni por el SDK ni por la web; el estado real lo "
                                  "dice 'P2P sin contraseña')")
        paas_txt = ya("paas_estado") or self._leer_estado_paas(login_id)
        recuperacion_txt = ya("recuperacion_clave") or self._leer_recuperacion_clave(login_id)
        audio_txt = ya("audio_grabacion") or self._leer_audio_grabacion(login_id)
        marca_agua_txt = ya("marca_agua") or self._leer_marca_agua(login_id)
        registro_txt = ya("registro_plataformas") or self._leer_registro_plataformas(login_id)
        mantenimiento_txt = ya("mantenimiento_estado") or self._leer_mantenimiento(login_id)
        snmp_txt = ya("snmp_estado") or self._leer_snmp_config(login_id)
        multicast_txt = ya("multicast_estado") or self._leer_multicast_config(login_id)
        bloqueo_login_txt = ya("bloqueo_login_estado") or self._leer_politica_bloqueo_login(login_id)
        telnet_txt = previo.get("telnet_estado") if previo else self._leer_telnet_config(login_id)
        if previo and "ddns_estado" in previo:
            ddns_txt, ip_publica_equipo, fuente_ip_equipo = (
                previo.get("ddns_estado"), previo.get("_ip_publica_equipo"),
                previo.get("_fuente_ip_equipo"))
        else:
            ddns_txt, ip_publica_equipo, fuente_ip_equipo = self._leer_ip_publica_equipo(login_id)
        if previo and "ubicacion_equipo" in previo:
            ubicacion_txt, coordenadas_txt = (previo.get("ubicacion_equipo"),
                                              previo.get("coordenadas_equipo"))
        else:
            ubicacion_txt, coordenadas_txt = self._leer_ubicacion(login_id)
        if previo and "salidas_datos" in previo:
            salidas_txt = previo.get("salidas_datos")
        else:
            cfg = {n: self._leer_config_json_global(login_id, n)[0] for n in ("Email", "NAS", "Network")}
            salidas_txt, _ = _resumir_salidas(*(_aplanar(cfg[n]) if cfg[n] else None
                                                for n in ("Email", "NAS", "Network")), None)
        # Consultas livianas antes que grabaciones e imágenes: por un túnel
        # inestable el enlace suele caerse durante esas dos (las más pesadas).
        ntp_txt = ya("ntp_estado") or self._leer_config_ntp(login_id)
        red_txt = ya("red_estado", "mac") or None
        if red_txt:
            red_txt, mac_txt = red_txt
        else:
            red_txt = self._leer_config_red(login_id)
            mac_txt = getattr(self, "_mac_red", None)
        hora_ipc_txt, ubic_hora_ipc = (self._leer_sincronizacion_hora_camaras(login_id)
                                       if camaras_ip else (None, None))
        paso("almacenamiento")
        almacenamiento_txt = ya("almacenamiento") or self._leer_almacenamiento(login_id)
        self._almacenamiento_leido = almacenamiento_txt
        alarmas_activas_txt = self._leer_alarmas_activas(login_id, canales, estado_camaras)
        paso("grabaciones recientes")
        grabacion_txt = ya("grabacion_estado")
        if not grabacion_txt or "no revisados" in grabacion_txt:
            grabacion_txt = self._leer_estado_grabacion(login_id, canales, estado_camaras, hora_txt,
                                                        silencioso=silencioso)
        paso("días de grabación guardados y registro de eventos")
        retencion_txt = _anotar_disco_llenandose(
            ya("retencion") or self._leer_retencion(login_id, canales, estado_camaras, hora_txt),
            almacenamiento_txt)
        if ya("eventos_log"):
            eventos_txt, usuarios_con_login = previo["eventos_log"], previo.get("_usuarios_con_login")
            salud_disco_txt = previo.get("salud_disco")
            usuarios_auditoria = previo.get("usuarios_auditoria")
        else:
            self._smart_ultimo, self._ultimos_logins, self._log_completo = {}, None, False
            self._log_crudo = []
            eventos_txt, usuarios_con_login = self._leer_log_eventos(login_id, hora_txt)
            altas_web = {}
            # Equipos que no contestan QueryDeviceLog (visto real 12/11/2026: IPC
            # HDW1439V da "Protocol error" siempre, pero su web sí da el registro).
            if str(eventos_txt).startswith("No disponible") and not str(ip).startswith("127."):
                for puerto_web in dict.fromkeys((80, puerto)):
                    ev_web = _leer_log_http(ip, puerto_web, usuario, password)
                    if ev_web:
                        self._log_crudo = ev_web
                        eventos_txt, altas_web = _analizar_log_http(
                            ev_web, [u["nombre"] for u in (self._usuarios_lista or [])])
                        eventos_txt = f"{eventos_txt} (leído por la web: el SDK no lo da)"
                        break
            # El SDK no tiene consulta de SMART, pero el equipo anota el
            # resultado de cada chequeo en su registro (visto real 01/11/2026).
            salud_disco_txt = _resumir_smart(getattr(self, "_smart_ultimo", None))
            creados = (self._buscar_creacion_usuarios(
                login_id, [u["nombre"] for u in self._usuarios_lista], hora_txt)
                if self._usuarios_lista else {})
            for n, (fecha_txt, desde) in (altas_web or {}).items():
                if n not in creados:
                    try:
                        creados[n] = (datetime.strptime(str(fecha_txt)[:19], "%Y-%m-%d %H:%M:%S"),
                                      desde)
                    except ValueError:
                        pass
            usuarios_auditoria = _auditar_usuarios(self._usuarios_lista, self._ultimos_logins,
                                                   self._log_completo, creados) or None
        # Sesiones abiertas ahora (con su IP): solo por la web, así que solo por
        # IP directa; por el túnel P2P no hay acceso a la web del equipo.
        sesiones_txt = None
        if not str(ip).startswith("127."):
            for puerto_web in dict.fromkeys((80, puerto)):
                sesiones_txt = _leer_sesiones_activas_http(ip, puerto_web, usuario, password)
                if sesiones_txt:
                    break
        capturas = {}
        if getattr(self, "capturar_imagenes", False):
            paso("imágenes de las cámaras")
            capturas = self._capturar_imagenes(login_id, canales, estado_camaras, serial,
                                               silencioso=silencioso)
            # Equipos que no contestan la captura del SDK (visto real 31/10/2026:
            # ITC413 da "Protocol error" siempre): se pide por la web
            # (snapshot.cgi), en el mismo puerto (web y NetSDK compartidos) o en el 80.
            if not capturas and not str(ip).startswith("127."):
                capturas = _capturar_imagenes_http(ip, (puerto, 80), usuario, password,
                                                   canales, estado_camaras, serial)
        revision_imagenes = revisar_capturas(capturas)
        if getattr(self, "capturar_imagenes", False) and not capturas:
            revision_imagenes = ("Ninguna imagen: las cámaras no la entregaron a tiempo "
                                 "(conexión con el equipo lenta o cortada)")
        correcciones = []
        if getattr(self, "ofrecer_correcciones", False) and not silencioso:
            nombre_eq = getattr(self, "_nombre_maquina", None)
            correcciones = self._ofrecer_correcciones(login_id, {
                "upnp_estado": upnp_txt, "snmp_estado": snmp_txt,
                "multicast_estado": multicast_txt, "hora_camaras_estado": hora_ipc_txt,
                "_ubicacion_hora_ipc": ubic_hora_ipc, "onvif_login_check": onvif_login_check_txt,
                "marca_agua": marca_agua_txt, "_serial": serial, "_mac": mac_txt,
                "ntp_estado": ntp_txt,
                # Ubicación propuesta: el nombre del equipo si no es el de fábrica (ej. PATIO).
                "_nombre_equipo": None if _es_nombre_de_fabrica(nombre_eq, {"serial": serial})
                else nombre_eq})
            if correcciones:
                # Se vuelve a leer para que el informe muestre el estado final.
                upnp_txt = self._leer_upnp_config(login_id)
                snmp_txt = self._leer_snmp_config(login_id)
                multicast_txt = self._leer_multicast_config(login_id)
                onvif_login_check_txt = self._leer_onvif_login_check(login_id)
                marca_agua_txt = self._leer_marca_agua(login_id)
                ntp_txt = self._leer_config_ntp(login_id)
                if camaras_ip:
                    hora_ipc_txt, _ = self._leer_sincronizacion_hora_camaras(login_id)
        canales_detalle, estado_camaras = _no_aplica_si_camara_individual(
            canales, canales_detalle, estado_camaras
        )

        self.netclient.Logout(login_id)
        self._credencial_actual = None

        return {
            "salidas_datos": salidas_txt,
            "registro_plataformas": registro_txt,
            "mantenimiento_estado": mantenimiento_txt,
            "_evidencia_log": (previo.get("_evidencia_log") if ya("eventos_log")
                               else [e if isinstance(e, dict) else list(e)
                                     for e in getattr(self, "_log_crudo", None) or []]),
            "_usuarios_lista": self._usuarios_lista,
            "usuarios_auditoria": usuarios_auditoria,
            "_imagenes_imposibles": getattr(self, "_imagenes_imposibles", False) and not capturas,
            "salud_disco": salud_disco_txt,
            "_usuarios_con_login": usuarios_con_login,
            "ddns_estado": ddns_txt,
            "ubicacion_equipo": ubicacion_txt,
            "coordenadas_equipo": coordenadas_txt,
            "_ip_publica_equipo": ip_publica_equipo,
            "_fuente_ip_equipo": fuente_ip_equipo,
            "telnet_estado": telnet_txt,
            "eventos_log": eventos_txt,
            "retencion": retencion_txt,
            "sesiones_activas": sesiones_txt,
            "permisos_usuarios": _resumir_permisos_usuarios(usuarios_txt, usuarios_con_login),
            "hora_camaras_estado": hora_ipc_txt,
            "correcciones": " | ".join(correcciones) or None,
            "revision_imagenes": revision_imagenes,
            "nombre_equipo": getattr(self, "_nombre_maquina", None),
            "destino": ip,
            "puerto": str(puerto),
            "modelo": modelo,
            "serial": serial or "N/D",
            "tipo_dispositivo": tipo_dispositivo,
            "firmware": firmware,
            "ip_lan": ip,
            "ip_wan": ip,
            "usuarios": usuario,
            # Descripción corta y genérica (columna "Descripción" del CSV);
            # el detalle numérico real va todo en campos propios más abajo,
            # cada uno en su propia columna, en vez de un solo texto con "|".
            "camaras": "Login NetSDK (TCP directo)",
            "metodo": ("NetSDK oficial (LoginWithHighLevelSecurity, TCP vía túnel P2P)" if por_tunel
                       else "NetSDK oficial (LoginWithHighLevelSecurity, TCP)"),
            "usuarios_detalle": usuarios_txt,
            "usuarios_onvif": usuarios_onvif_txt,
            "canales_detalle": canales_detalle,
            "titulos_canal": titulos_canal,
            "resolucion_canal": resolucion_canal,
            "camaras_ip": camaras_ip,
            "credenciales_camaras": credenciales_camaras_txt,
            "canales_tipo": canales_tipo,
            "num_canales_txt": (f"{canales} ({canales_tipo})" if canales_tipo else f"{canales}"),
            "access_filter": access_filter_txt,
            "onvif_login_check": onvif_login_check_txt,
            "sshd_estado": sshd_txt,
            "upnp_estado": upnp_txt,
            "p2p_clasico_estado": p2p_clasico_txt,
            "paas_estado": paas_txt,
            "recuperacion_clave": recuperacion_txt,
            "audio_grabacion": audio_txt,
            "marca_agua": marca_agua_txt,
            "snmp_estado": snmp_txt,
            "multicast_estado": multicast_txt,
            "bloqueo_login_estado": bloqueo_login_txt,
            "almacenamiento": almacenamiento_txt,
            "alarmas_activas": alarmas_activas_txt,
            "grabacion_estado": grabacion_txt,
            "capturas": capturas,
            "ntp_estado": ntp_txt,
            "red_estado": red_txt,
            "mac": mac_txt,
            "num_canales": canales,
            "discos_hdd": discos,
            "alarmas_in": alarm_in,
            "alarmas_out": alarm_out,
            "hora_equipo": hora_txt,
            "_hora_pc": getattr(self, "_hora_pc_lectura", None),
            "estado_camaras": estado_camaras,
            "alerta_credenciales": _evaluar_credenciales_debiles(usuario, password),
            "clave_admin": _veredicto_clave_admin(
                usuario, password, (serial, getattr(self, "_nombre_maquina", None))),
        }

    def conectar_p2p(self, numero_serie, usuario, password):
        """Login P2P/Cloud por número de serie con el wrapper oficial NetClient.
        Confirmado en SDK_Struct.py: con emSpecCap=19 (P2P) el número de serie
        va en el campo szIP (no una IP real) y pCapParam debe ser None."""
        if not self.netclient_listo:
            print("[-] NetClient no está inicializado (revisa el paquete 'NetSDK').")
            return None

        # Diagnóstico: mientras dura el login, un hilo aparte va sondeando qué
        # conexiones de red abre este mismo proceso, para poder mostrarlas
        # después si el login falla (no cambia nada del login en sí).
        destinos_contactados = set()
        evento_parar = threading.Event()
        hilo_sondeo = threading.Thread(
            target=_muestrear_conexiones_propias,
            args=(evento_parar, destinos_contactados),
            daemon=True,
        )
        hilo_sondeo.start()

        login_id, device_info, error_msg, dt = self._login_alto_nivel(
            numero_serie, 0, usuario, password, EM_LOGIN_SPAC_CAP_TYPE.P2P,
            f"Estableciendo enlace P2P (NetSDK oficial) con S/N: {numero_serie}"
        )

        evento_parar.set()
        hilo_sondeo.join(timeout=1)

        if not login_id:
            self._reportar_login_fallido(dt, error_msg)
            # El diagnóstico por caché DNS ya no se usa acá: la propia
            # consulta a la nube deja www.easy4ipcloud.com en la caché, así
            # que siempre concluía "el SDK contactó la nube" aunque no fuera
            # cierto. La respuesta de la nube es la evidencia directa.
            diagnosticar_nube_p2p(numero_serie)
            _mostrar_destinos_contactados(destinos_contactados)
            return None

        self._timeouts_seguidos = 0
        print(f"[✔] Conexión P2P establecida en {dt:.1f}s (login_id={login_id}).")

        serial = device_info.sSerialNumber.decode('latin-1', errors='ignore').strip('\x00').strip()
        canales = device_info.nChanNum
        dvr_type = device_info.nDVRType
        discos = device_info.nDiskNum
        alarm_in = device_info.nAlarmInPortNum
        alarm_out = device_info.nAlarmOutPortNum

        # En P2P no hay IP directa para probar HTTP/CGI, así que esta
        # consulta (misma conexión NetSDK ya autenticada) es la única forma
        # de sacar el modelo real acá; si falla, se cae al texto genérico.
        modelo = (self._leer_modelo_via_rpc(login_id)
                  or self._leer_modelo_real(login_id)
                  or self._leer_modelo_via_config_general(login_id)
                  or "Dahua P2P")
        tipo_dispositivo = _describir_tipo_dispositivo(dvr_type) if dvr_type > 0 else "N/D"

        hora_txt, estado_camaras = self._leer_info_extra(login_id, canales)
        firmware = self._leer_firmware(login_id)
        usuarios_txt = self._leer_usuarios(login_id)
        usuarios_onvif_txt = self._leer_usuarios_onvif(login_id)
        canales_detalle = self._leer_canales_detalle(login_id, canales)
        titulos_canal = self._leer_titulos_canal(login_id)
        resolucion_canal = self._leer_resolucion_canal(login_id, canales)
        camaras_ip, canales_tipo = self._leer_camaras_ip(login_id)
        estado_camaras = _sin_camara_a_empty(estado_camaras, camaras_ip, canales_tipo)
        credenciales_camaras_txt = self._auditar_credenciales_camaras(login_id, password)
        access_filter_txt = self._leer_access_filter(login_id)
        onvif_login_check_txt = self._leer_onvif_login_check(login_id)
        sshd_txt = self._leer_sshd_config(login_id)
        upnp_txt = self._leer_upnp_config(login_id)
        p2p_clasico_txt = self._leer_estado_p2p_clasico(login_id)
        paas_txt = self._leer_estado_paas(login_id)
        recuperacion_txt = self._leer_recuperacion_clave(login_id)
        audio_txt = self._leer_audio_grabacion(login_id)
        marca_agua_txt = self._leer_marca_agua(login_id)
        snmp_txt = self._leer_snmp_config(login_id)
        multicast_txt = self._leer_multicast_config(login_id)
        bloqueo_login_txt = self._leer_politica_bloqueo_login(login_id)
        almacenamiento_txt = self._leer_almacenamiento(login_id)
        self._almacenamiento_leido = almacenamiento_txt
        alarmas_activas_txt = self._leer_alarmas_activas(login_id, canales, estado_camaras)
        grabacion_txt = self._leer_estado_grabacion(login_id, canales, estado_camaras, hora_txt)
        capturas = (self._capturar_imagenes(login_id, canales, estado_camaras, serial)
                    if getattr(self, "capturar_imagenes", False) else {})
        ntp_txt = self._leer_config_ntp(login_id)
        red_txt = self._leer_config_red(login_id)
        mac_txt = getattr(self, "_mac_red", None)
        canales_detalle, estado_camaras = _no_aplica_si_camara_individual(
            canales, canales_detalle, estado_camaras
        )

        self.netclient.Logout(login_id)

        return {
            "destino": f"P2P [{numero_serie}]", "puerto": "Cloud", "modelo": modelo,
            "serial": serial or numero_serie,
            "tipo_dispositivo": tipo_dispositivo,
            "firmware": firmware,
            "ip_lan": "Remota P2P", "ip_wan": numero_serie,
            "usuarios": usuario,
            "camaras": "Login NetSDK (P2P)",
            "metodo": "NetSDK oficial (LoginWithHighLevelSecurity, P2P)",
            "usuarios_detalle": usuarios_txt,
            "usuarios_onvif": usuarios_onvif_txt,
            "canales_detalle": canales_detalle,
            "titulos_canal": titulos_canal,
            "resolucion_canal": resolucion_canal,
            "camaras_ip": camaras_ip,
            "credenciales_camaras": credenciales_camaras_txt,
            "canales_tipo": canales_tipo,
            "num_canales_txt": (f"{canales} ({canales_tipo})" if canales_tipo else f"{canales}"),
            "access_filter": access_filter_txt,
            "onvif_login_check": onvif_login_check_txt,
            "sshd_estado": sshd_txt,
            "upnp_estado": upnp_txt,
            "p2p_clasico_estado": p2p_clasico_txt,
            "paas_estado": paas_txt,
            "recuperacion_clave": recuperacion_txt,
            "audio_grabacion": audio_txt,
            "marca_agua": marca_agua_txt,
            "snmp_estado": snmp_txt,
            "multicast_estado": multicast_txt,
            "bloqueo_login_estado": bloqueo_login_txt,
            "almacenamiento": almacenamiento_txt,
            "alarmas_activas": alarmas_activas_txt,
            "grabacion_estado": grabacion_txt,
            "capturas": capturas,
            "ntp_estado": ntp_txt,
            "red_estado": red_txt,
            "mac": mac_txt,
            "num_canales": canales,
            "discos_hdd": discos,
            "alarmas_in": alarm_in,
            "alarmas_out": alarm_out,
            "hora_equipo": hora_txt,
            "_hora_pc": getattr(self, "_hora_pc_lectura", None),
            "estado_camaras": estado_camaras,
            "alerta_credenciales": _evaluar_credenciales_debiles(usuario, password),
            "clave_admin": _veredicto_clave_admin(
                usuario, password, (serial, getattr(self, "_nombre_maquina", None))),
        }

    def cerrar(self):
        compartida = self.sdk_compartido and self.netclient and self.netclient_listo
        if self.sdk and self.inicializado and not compartida:
            try:
                self.sdk.CLIENT_Cleanup()
            except Exception:
                pass
        if self.netclient and self.netclient_listo:
            try:
                self.netclient.Cleanup()
            except Exception:
                pass


# ==========================================
# CHEQUEOS DE SEGURIDAD (credenciales débiles, puertos de riesgo)
# ==========================================

# Lista general de contraseñas débiles/típicas de fábrica en equipos IoT y
# DVR/NVR (no específica de Dahua, es una lista genérica de las más comunes
# en este tipo de dispositivos). No pretende ser exhaustiva; es un chequeo
# rápido, no un diccionario de fuerza bruta.
_PASSWORDS_DEBILES_CONOCIDAS = {
    "admin", "admin123", "admin12345", "123456", "12345", "1234", "0000",
    "888888", "666666", "password", "12345678", "123456789", "",
}


# Lista de contraseñas débiles del propio fabricante: la que DSS Express
# Server (V8.8) usa para rechazar contraseñas al crearlas
# (WEBCLIENT\...\webapps-conf\brms\weakPwdLib.ini, una por línea). Va en
# datos\weakPwdLib_dahua.txt. Si no está, la comprobación se salta sin error.
# Solo se compara la contraseña con la que el auditor YA entra; nunca se
# prueban estas contraseñas contra los equipos, ni se escribe la contraseña
# en el informe o en el log.
_ARCHIVO_DEBILES_DAHUA = "weakPwdLib_dahua.txt"
_DEBILES_DAHUA = None  # (set exacto, set en minúsculas) una vez cargada


def _cargar_debiles_dahua():
    global _DEBILES_DAHUA
    if _DEBILES_DAHUA is None:
        exactas = set()
        carpetas = [_carpeta_programa()]
        if hasattr(sys, "_MEIPASS"):
            carpetas.append(sys._MEIPASS)
        for carpeta in carpetas:
            ruta = os.path.join(carpeta, "datos", _ARCHIVO_DEBILES_DAHUA)
            try:
                with open(ruta, encoding="utf-8", errors="replace") as f:
                    exactas = {l.rstrip("\r\n") for l in f if l.strip()}
                break
            except OSError:
                continue
        _DEBILES_DAHUA = (exactas, {p.lower() for p in exactas})
    return _DEBILES_DAHUA


def _motivo_lista_debiles_dahua(password, cual="usada"):
    """Texto del motivo si la contraseña está en la lista de débiles de Dahua
    (igual, o igual sin distinguir mayúsculas); None si no está o si la
    lista no se pudo cargar."""
    detalle = _detalle_lista_debiles_dahua(password, cual)
    if not detalle:
        return None
    # El informe NO dice de qué lista sale ni cuántas entradas tiene: quien lo
    # lea y tenga el instalador de DSS sabría que la clave es una de esas 271
    # (pedido 18/11/2026). El detalle va solo a la consola de quien audita.
    # Un aviso por contraseña distinta (no uno por canal con la misma clave).
    # Solo se guarda su SHA-256 en memoria, nunca la contraseña.
    import hashlib
    huella = hashlib.sha256(password.encode("utf-8", "replace")).digest()
    if huella not in _AVISADOS_LISTA_DAHUA:
        _AVISADOS_LISTA_DAHUA.add(huella)
        print(f"[!] {detalle} (en el informe sale solo como 'contraseña débil conocida').")
    return "contraseña débil conocida"


_AVISADOS_LISTA_DAHUA = set()


def _detalle_lista_debiles_dahua(password, cual="usada"):
    """Texto para la consola si la contraseña está en la lista de Dahua, o
    None. Nunca incluye la contraseña."""
    exactas, minusculas = _cargar_debiles_dahua()
    if not exactas or not password:
        return None
    total = len(exactas)
    if password in exactas:
        return (f"La contraseña {cual} figura en la lista de contraseñas débiles del "
                f"propio fabricante (Dahua, {total} entradas)")
    if password.lower() in minusculas:
        return (f"La contraseña {cual} coincide, sin contar mayúsculas, con la lista de "
                f"contraseñas débiles del propio fabricante (Dahua, {total} entradas)")
    return None


def _evaluar_credenciales_debiles(usuario, password, cual="usada"):
    """Devuelve un texto de alerta si las credenciales que funcionaron para
    el login son débiles/por defecto, o None si no hay nada raro. Esto NO
    es una lista de contraseñas de fábrica confirmadas de Dahua (eso
    variaría por modelo/firmware); es un chequeo genérico de higiene de
    contraseñas que cualquier auditor haría igual: contraseña vacía, igual
    al usuario, o dentro de las más comunes a nivel mundial."""
    pw = (password or "").strip()
    user = (usuario or "").strip().lower()
    motivos = []
    if pw == "":
        motivos.append("contraseña vacía")
    if pw.lower() == user:
        motivos.append("contraseña igual al usuario")
    if pw.lower() in _PASSWORDS_DEBILES_CONOCIDAS:
        motivos.append("contraseña dentro de las más comunes/débiles conocidas")
    motivo_dahua = _motivo_lista_debiles_dahua(pw, cual)
    if motivo_dahua and not motivos:
        motivos.append(motivo_dahua)
    if pw and len(pw) < 8 and not motivos:
        motivos.append("contraseña de menos de 8 caracteres")
    if not motivos:
        return None
    return "CREDENCIALES DÉBILES (" + ", ".join(motivos) + ")"


_CLAVE_ROBUSTA_MIN = 12
_SECUENCIAS_FACILES = ("1234", "2345", "3456", "4567", "5678", "6789", "abcd", "qwer", "asdf",
                       "zxcv", "0000", "1111", "aaaa", "dahua", "admin", "password", "pass")


def _veredicto_clave(usuario, password, extras=()):
    """'robusta', 'mejorable: <qué falta>' o 'débil' para la contraseña con
    que se entró (pedido 27/11/2026: si admin tiene contraseña robusta, que
    no reste puntos). Solo el veredicto, sin largo ni tipos exactos, para que
    el informe no dé pistas; la contraseña no se guarda en ningún sitio.
    'extras' = nombres que no debería contener (serie, nombre del equipo)."""
    pw = password or ""
    if _evaluar_credenciales_debiles(usuario, pw):
        return "débil"
    faltan = []
    if len(pw) < _CLAVE_ROBUSTA_MIN:
        faltan.append(f"tiene menos de {_CLAVE_ROBUSTA_MIN} caracteres")
    tipos = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if tipos < 3:
        faltan.append("no mezcla suficientes tipos de caracteres (minúsculas, mayúsculas, "
                      "números, símbolos)")
    bajo = pw.lower()
    nombres = [str(n).lower() for n in (usuario, *extras) if n and len(str(n)) >= 4]
    if any(n in bajo for n in nombres) or any(s in bajo for s in _SECUENCIAS_FACILES):
        faltan.append("contiene el nombre de la cuenta o del equipo, o una secuencia fácil")
    return "mejorable: " + "; ".join(faltan) if faltan else "robusta"


def _clave_admin_legible(veredicto):
    """Texto del informe para el veredicto (sin datos de la contraseña)."""
    v = str(veredicto or "")
    if v == "robusta":
        return "Robusta: admin es la cuenta de fábrica, pero su contraseña es difícil de adivinar"
    if v.startswith("mejorable: "):
        return "Mejorable: " + v.split(": ", 1)[1]
    if v == "débil":
        return "DÉBIL: ver la alerta de credenciales"
    return v


def _veredicto_clave_admin(usuario, password, extras=()):
    """Veredicto solo si se entró con la cuenta de fábrica 'admin' (si no, no
    se sabe cuál es su contraseña)."""
    if str(usuario or "").strip().lower() != "admin":
        return None
    return _veredicto_clave(usuario, password, extras)


# Puertos que un auditor revisaría primero en un DVR/NVR/cámara: los que
# suelen quedar abiertos de fábrica y son vectores de ataque conocidos
# (Telnet/SSH sin necesidad real, RTSP sin autenticar, ONVIF), más los
# puertos propios del protocolo Dahua (DHIP/NetSDK) que tienen vulnerabilidades
# documentadas específicas de la marca:
#   - 37777 (DHIP/NetSDK): el mismo protocolo que usa este script para
#     conectarse. Tiene antecedentes documentados: el "backdoor" de 2013
#     (auth bypass vía comando especial), CVE-2021-33044 (bypass de
#     autenticación en la implementación del protocolo DHIP) y ha sido
#     blanco de botnets tipo Mirai orientadas a Dahua. Que esté alcanzable
#     desde una red no confiable es tan o más grave que Telnet/SSH.
#   - 37778: puerto secundario del mismo protocolo (a veces usado para
#     transmisión de video), expuesto junto con 37777 en la mayoría de
#     los equipos Dahua.
#   - 9000: puerto de gestión/keep-alive alternativo usado por algunos
#     NVR/DVR Dahua y clones OEM.
#   - 1900 (UPnP/SSDP, UDP): si el router tiene UPnP activo, el propio
#     equipo puede auto-abrir su puerto hacia internet sin que el dueño
#     lo sepa; es una vía frecuente por la que aparecen cámaras Dahua
#     expuestas públicamente.
# No incluye el puerto de la propia consulta (80/37777) usado para llegar
# al equipo, salvo que se quiera confirmar igual que sigue expuesto.
_PUERTOS_DE_RIESGO = [
    (23, "Telnet"),
    (22, "SSH"),
    (554, "RTSP"),
    (3702, "ONVIF (WS-Discovery)"),
    (8000, "Puerto alternativo Dahua/DVR"),
    (37777, "Dahua DHIP/NetSDK"),
    (37778, "Dahua DHIP/NetSDK secundario (video)"),
    (9000, "Dahua/OEM puerto de gestión alternativo"),
    (1900, "UPnP/SSDP (auto-apertura de puertos en el router)"),
]


# Con una IP pública sin permiso para toda la IP: solo los de riesgo que son del propio
# Dahua (los demás pueden ser de otros aparatos detrás del router; decisión 10/12/2026).
_PUERTOS_DE_RIESGO_DEL_EQUIPO = (23, 22, 554, 37777, 37778)
_PUERTOS_WEB_DEL_EQUIPO = (80, 443, 8080, 8443)


def _escanear_puertos_riesgo(ip, timeout=1.5, solo=None):
    """Chequeo simple de conectividad TCP (no un scan de vulnerabilidades)
    contra puertos que en un DVR/NVR/cámara suelen quedar abiertos sin
    necesidad y son vectores de ataque conocidos (ej. Telnet/SSH de fábrica,
    explotados históricamente por botnets tipo Mirai en cámaras IP)."""
    abiertos = []
    for puerto, nombre in _PUERTOS_DE_RIESGO:
        if solo is not None and puerto not in solo:
            continue
        try:
            with socket.create_connection((ip, puerto), timeout=timeout):
                abiertos.append(f"{nombre}({puerto})")
        except Exception:
            pass
    if not abiertos:
        return "Ninguno de los puertos de riesgo revisados está abierto"
    return "ABIERTOS: " + ", ".join(abiertos)


def _evaluar_puertos_criticos(puertos_riesgo_txt, ip=None, p2p_sin_auth=None):
    """Si el escaneo de puertos de riesgo encontró Telnet, SSH o el puerto
    propietario Dahua DHIP/NetSDK (37777/37778) abiertos, eso pasa de ser
    informativo a ser una alerta real:
      - Telnet/SSH: vectores clásicos de las botnets tipo Mirai en
        dispositivos IoT, no deberían estar habilitados de fábrica.
      - 37777/37778 (DHIP/NetSDK): protocolo propietario de Dahua con
        vulnerabilidades documentadas específicas de la marca (CVE-2021-33044
        de bypass de autenticación en firmware antiguo).
    Dice desde dónde está abierto: el escaneo se hace contra la IP auditada,
    así que con una IP privada es la red local, no internet (visto real
    26/11/2026: un XVR salía 'expuesto' sin estar en internet; solo se
    llegaba desde fuera por su túnel P2P sin contraseña)."""
    if not puertos_riesgo_txt:
        return None
    encontrados = [n for n in ("Telnet", "SSH", "37777", "37778")
                   if n in puertos_riesgo_txt]
    if not encontrados:
        return None
    lista = ", ".join(encontrados)
    motivo = "vector histórico de ataques en cámaras/DVR IP, incluyendo CVEs específicos de Dahua"
    try:
        ip_obj = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        ip_obj = None
    if ip_obj is None or ip_obj.is_loopback:
        return f"PUERTO CRÍTICO EXPUESTO: {lista} abierto ({motivo})"
    if not (ip_obj.is_private or ip_obj.is_link_local):
        return f"PUERTO CRÍTICO EXPUESTO A INTERNET: {lista} abierto en la IP pública {ip} ({motivo})"
    texto = f"PUERTO CRÍTICO EXPUESTO EN LA RED LOCAL: {lista} abierto en {ip}"
    if str(p2p_sin_auth or "").startswith("SÍ"):
        texto += "; además se llega a él desde internet por el túnel P2P sin contraseña"
    return texto + f" ({motivo})"


def _recomendacion_puertos(alerta_texto):
    """Solo lo que corresponde a lo que se encontró abierto y desde dónde."""
    m = re.search(r"PUERTO CRÍTICO EXPUESTO[^:]*: ([^(;]+?) abierto", alerta_texto)
    abiertos = m.group(1) if m else alerta_texto
    pasos = []
    if "Telnet" in abiertos:
        pasos.append("deshabilitar Telnet (Sistema > Servicios)")
    if "SSH" in abiertos:
        pasos.append("deshabilitar SSH y encenderlo solo durante un mantenimiento")
    if "3777" in abiertos:
        if "A INTERNET" in alerta_texto:
            pasos.append("quitar en el router el reenvío del 37777/37778 (y el UPnP)")
        elif "túnel P2P" in alerta_texto:
            pasos.append("el 37777 es el que usan SmartPSS/DMSS en la red local, pero por el P2P "
                         "sin contraseña se llega a él desde internet: actualizar el firmware o "
                         "entrar por VPN en vez de por P2P")
        else:
            pasos.append("el 37777 es el que usan SmartPSS/DMSS en la red local: no reenviarlo en "
                         "el router ni dejarlo alcanzable desde redes no confiables")
    pasos.append("para administración remota, usar una VPN")
    texto = "; ".join(pasos)
    return texto[0].upper() + texto[1:] + "."


def _evaluar_exposicion_publica(ip):
    """Marca cuando la IP del equipo es pública (no privada/loopback), es
    decir, alcanzable directamente desde internet sin VPN/NAT selectivo de
    por medio. No aplica a resultados P2P (ahí no hay una IP real, solo el
    número de serie que resuelve la nube de Dahua)."""
    try:
        ip_obj = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return None
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return None
    return "EXPUESTO DIRECTAMENTE A INTERNET (IP pública, sin VPN/NAT de por medio)"


# Firmware con más de esta antigüedad se marca como candidato a revisión.
# Es un umbral genérico y objetivo (tiempo transcurrido), no una lista de
# CVEs específicos de Dahua - eso variaría por modelo y habría que
# cruzarlo aparte contra los avisos de seguridad del fabricante.
_UMBRAL_FIRMWARE_ANIOS = 2.0
# A partir de esta antigüedad se avisa de que el modelo puede estar descatalogado
# (visto real 26/11/2026: XVR5104H-X1 con firmware de 2020, sin actualizaciones).
_UMBRAL_FIRMWARE_DESCATALOGADO_ANIOS = 5.0


def _evaluar_firmware_antiguo(firmware_txt):
    """Extrae la fecha de build del texto de firmware (formato confirmado:
    "... (build AAAA-MM-DD) ...") y avisa si superó el umbral de antigüedad.
    Devuelve None si no hay fecha reconocible (ej. "Desconocido") o si el
    firmware es reciente."""
    if not firmware_txt:
        return None
    m = re.search(r"build (\d{4})-(\d{2})-(\d{2})", firmware_txt)
    if not m:
        return None
    try:
        fecha_build = date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
    anios = (date.today() - fecha_build).days / 365.25
    if anios < _UMBRAL_FIRMWARE_ANIOS:
        return None
    texto = (f"FIRMWARE DESACTUALIZADO (build de {fecha_build.isoformat()}, "
             f"~{anios:.1f} años sin actualizar - revisar avisos de seguridad "
             f"del fabricante para esa versión)")
    if anios >= _UMBRAL_FIRMWARE_DESCATALOGADO_ANIOS:
        # No hay lista de modelos descatalogados: solo se avisa de que es probable.
        texto += ("; con esa antigüedad es probable que el modelo esté descatalogado y Dahua "
                  "ya no publique firmware nuevo para él")
    return texto


# Diferencia mínima para considerar el reloj del equipo desincronizado.
_UMBRAL_RELOJ_MINUTOS = 10


def _desfase_reloj_min(hora_equipo_txt, hora_pc_txt=None):
    """Minutos que el equipo va adelantado (+) o atrasado (-) respecto a esta
    PC, o None si no se sabe la hora del equipo."""
    try:
        equipo = datetime.strptime(str(hora_equipo_txt).strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    try:
        pc = datetime.strptime(str(hora_pc_txt).strip(), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        pc = datetime.now()
    return (equipo - pc).total_seconds() / 60


def _texto_desfase_reloj(dev):
    """Para el informe: cuánto se aparta el reloj del equipo del de esta PC."""
    m = _desfase_reloj_min(dev.get("hora_equipo"), dev.get("_hora_pc"))
    if m is None:
        return None
    if abs(m) < 1:
        return "En hora (menos de 1 minuto de diferencia con esta PC)"
    cuanto = f"{abs(m):.0f} min" if abs(m) < 120 else f"{abs(m) / 60:.1f} h"
    texto = f"El equipo va {cuanto} {'adelantado' if m > 0 else 'atrasado'} respecto a esta PC"
    if abs(m) >= _UMBRAL_RELOJ_MINUTOS:
        texto += ("; las fechas de sus registros y grabaciones hay que corregirlas en esa "
                  "cantidad para saber la hora real")
    return texto


def _evaluar_reloj_desincronizado(hora_equipo_txt, hora_pc_txt=None):
    """Compara la hora que reportó el equipo (vía GetDevConfig/TIMECFG,
    formato "AAAA-MM-DD HH:MM:SS") contra la hora de esta PC. Importa para
    una auditoría porque si el reloj del equipo está mal, los timestamps de
    sus grabaciones/logs no sirven como evidencia forense. Ojo: una
    diferencia de horas "redondas" puede ser solo que el equipo está en
    otra zona horaria, no necesariamente un reloj mal calibrado - se avisa
    igual porque en ambos casos conviene revisarlo."""
    desfase = _desfase_reloj_min(hora_equipo_txt, hora_pc_txt) if hora_equipo_txt else None
    if desfase is None:
        return None
    diferencia_min = abs(desfase)
    if diferencia_min < _UMBRAL_RELOJ_MINUTOS:
        return None
    return (f"RELOJ DESINCRONIZADO (~{diferencia_min:.0f} minutos de diferencia "
            f"con esta PC; puede ser mala calibración o solo otra zona horaria)")


def _evaluar_onvif_expuesto(usuarios_onvif_txt):
    """Reutiliza el aviso que ya arma _leer_usuarios_onvif (contraseña
    visible en la propia consulta ONVIF) pero lo eleva a alerta separada,
    para que entre en el resumen ejecutivo junto con las demás."""
    if usuarios_onvif_txt and "contraseña visible" in usuarios_onvif_txt:
        return "USUARIO ONVIF CON CONTRASEÑA EXPUESTA EN LA CONSULTA"
    return None


# Nombres de usuario que Dahua (y clones OEM) traen habilitados de fábrica.
# El nombre de usuario expuesto ya es la mitad de la credencial: aunque la
# contraseña se haya cambiado, dejar el usuario "admin"/"888888"/etc. activo
# facilita cualquier intento de acceso dirigido a ese equipo.
_USUARIOS_POR_DEFECTO_CONOCIDOS = {"admin", "888888", "666666", "default", "root"}


def _extraer_nombres_usuarios(usuarios_detalle_txt):
    """Saca la lista de nombres de usuario del texto ya formateado, sin
    volver a consultar nada. Devuelve [] si el texto no tiene ninguno de los
    formatos esperados (ej. "No disponible (...)"). Contempla dos formatos:
    - NetSDK (una sola línea): "2 usuario(s): admin (admin), prueba (admin)"
    - HTTP/CGI (cascada, una línea por usuario, con su detalle de permisos
      abajo): la primera línea es solo el encabezado ("3 usuario(s) con
      detalle de permisos:") y cada línea siguiente empieza con
      "nombre (grupo) - ...", que puede tener sus propios ":" más adelante
      (ej. "cuenta de fábrica: true"), por eso no se puede aplicar el mismo
      split por ":" a esas líneas."""
    if not usuarios_detalle_txt or ":" not in usuarios_detalle_txt:
        return []
    nombres = []
    lineas = usuarios_detalle_txt.split("\n")
    resto_header = lineas[0].split(":", 1)[1]
    for item in resto_header.split(","):
        m = re.match(r"^\s*(.*?)\s\(", item)
        if m:
            nombres.append(m.group(1).strip())
    for linea in lineas[1:]:
        m = re.match(r"^\s*(.*?)\s\(", linea)
        if m:
            nombres.append(m.group(1).strip())
    return nombres


def _evaluar_usuario_default_presente(usuarios_detalle_txt, clave_admin=None):
    """Avisa si alguno de los usuarios de fábrica sigue existiendo en el
    equipo. 'clave_admin' = veredicto de la contraseña de admin si se auditó
    con esa cuenta: robusta -> admin no cuenta (Dahua casi nunca deja
    borrarlo; lo que importa es su contraseña); mejorable -> se dice qué falta."""
    nombres = _extraer_nombres_usuarios(usuarios_detalle_txt)
    encontrados = sorted({n for n in nombres if n.lower() in _USUARIOS_POR_DEFECTO_CONOCIDOS})
    if clave_admin == "robusta":
        encontrados = [n for n in encontrados if n.lower() != "admin"]
    if not encontrados:
        return None
    con_admin = any(n.lower() == "admin" for n in encontrados)
    texto = (f"USUARIO POR DEFECTO PRESENTE: {', '.join(encontrados)} sigue existiendo "
             f"en el equipo (es el primer nombre que prueba un atacante; "
             + ("muchos equipos Dahua no dejan borrar ni renombrar admin, así que lo importante "
                "es su contraseña)" if con_admin else "conviene borrarla o deshabilitarla)"))
    if str(clave_admin or "").startswith("mejorable: ") and con_admin:
        texto += "; la contraseña de admin es mejorable: " + clave_admin.split(": ", 1)[1]
    return texto


# Umbral de espacio libre por debajo del cual se avisa (independientemente
# de si hay algún disco reportado como fuera de línea, que se avisa siempre).
_UMBRAL_ALMACENAMIENTO_LIBRE_PCT = 5.0


def _graba_al_dia(grabacion_txt):
    """True si todos los canales revisados grabaron en las últimas 24 h, sin
    canales detenidos. Si quedaron canales sin revisar (enlace lento), alcanza
    con que haya grabación en la última hora: con el disco lleno eso prueba
    que está sobrescribiendo."""
    m = re.search(r"Con grabación en las últimas 24 h: (\d+) de (\d+)", str(grabacion_txt or ""))
    hora = re.search(r"\((\d+) en la última hora\)", str(grabacion_txt or ""))
    # Con el disco lleno, que algún canal haya grabado en la última hora ya
    # prueba que sobrescribe (los canales detenidos tienen su propia alerta).
    if hora and int(hora.group(1)) > 0:
        return True
    if not (m and m.group(1) == m.group(2) and int(m.group(2)) > 0) \
            or "SIN GRABACIÓN" in grabacion_txt:
        return False
    return "no revisados" not in grabacion_txt


def _evaluar_almacenamiento_riesgo(almacenamiento_txt, grabacion_txt=None):
    """A partir del mismo texto que ya arma _leer_almacenamiento (ej.
    "Disco 1: 12.3/500.0 GB libres (Normal)"), avisa si algún disco está
    fuera de línea o casi lleno. No es solo un dato de capacidad: un
    grabador sin espacio o con el disco caído deja de grabar evidencia
    sin que nadie se entere hasta que hace falta revisar algo.

    Un grabador que sobrescribe siempre está "lleno": si la búsqueda de
    grabaciones confirma que todos los canales grabaron en las últimas 24 h,
    el disco casi lleno no se marca (visto real: XVR al 0% libre grabando
    bien). Un disco fuera de línea se marca siempre."""
    if not almacenamiento_txt or almacenamiento_txt.startswith("No disponible") \
            or almacenamiento_txt == "Sin discos reportados":
        return None
    problemas = []
    if "Fuera de línea" in almacenamiento_txt:
        problemas.append("hay un disco reportado fuera de línea")
    # Con varios discos el grabador los llena de a uno: un disco al 0% con otro
    # con espacio es normal (visto real: NVR4232 con sda lleno y sdb con 2 TB).
    discos = [(float(a), float(b)) for a, b in
              re.findall(r"([\d.]+)/([\d.]+)\s*GB libres", almacenamiento_txt)]
    libre_total = sum(libre for libre, _ in discos)
    capacidad = sum(total for _, total in discos)
    queda_espacio = capacidad > 0 and libre_total / capacidad * 100 >= _UMBRAL_ALMACENAMIENTO_LIBRE_PCT
    if not queda_espacio and not _graba_al_dia(grabacion_txt):
        for libre, total in discos:
            if total > 0 and (libre / total) * 100 < _UMBRAL_ALMACENAMIENTO_LIBRE_PCT:
                problemas.append(f"disco casi lleno ({libre:.1f}/{total:.1f} GB libres)")
    if not problemas:
        return None
    return (f"ALMACENAMIENTO EN RIESGO: {'; '.join(problemas)} "
            f"(compromete la disponibilidad de grabaciones como evidencia)")


def _es_grabador(dev):
    """True si el equipo es un grabador (DVR/XVR/NVR), que sin disco no graba
    nada; en una cámara el disco (tarjeta SD) es opcional."""
    tipo = str(dev.get("tipo_dispositivo") or "").lower()
    modelo = _normalizar_modelo(str(dev.get("modelo") or "").split(",")[0])
    return ("grabador" in tipo or any(t in tipo for t in ("nvr", "dvr", "xvr"))
            or modelo.startswith(("nvr", "dvr", "xvr", "hcvr")))


def _evaluar_sin_disco(dev):
    """Un grabador sin disco no guarda nada. Antes no era un hallazgo propio:
    solo salían sus consecuencias sueltas (visto real 26/11/2026: XVR5104H-X1
    con 'Discos 0' y solo 'grabación detenida' en el informe)."""
    if dev.get("almacenamiento") != "Sin discos reportados" or not _es_grabador(dev):
        return None
    return ("SIN DISCO: el grabador no tiene disco instalado o no lo detecta, así que no "
            "guarda ninguna grabación")


def _agrupar_consecuencias(alertas):
    """Deja dicho qué alertas salen de otra, para que el cliente no lea como
    problemas aparte lo que tiene una sola causa."""
    sin_disco = any(a.startswith("SIN DISCO") for a in alertas)
    sin_video = next((a for a in alertas if a.startswith("CÁMARA TAPADA O SIN VÍDEO AHORA")), None)
    nuevas = []
    for a in alertas:
        if sin_disco and a.startswith("GRABACIÓN DETENIDA") and "no tiene disco" not in a:
            a += "; causa: el grabador no tiene disco"
        elif sin_video and a.startswith("CÁMARAS CON IMAGEN DUDOSA") and "pérdida de vídeo" not in a:
            a += "; coincide con la pérdida de vídeo o cámara tapada que marca el propio equipo"
        nuevas.append(a)
    if sin_disco:  # la causa justo antes de su consecuencia
        nuevas.sort(key=lambda a: 0 if a.startswith("SIN DISCO") else 1)
    return nuevas


def _verificar_https(ip, timeout=3.0, puerto=443):
    """Chequeo pasivo de conectividad TLS al puerto 443 (no valida el
    certificado a propósito, solo si el equipo ofrece HTTPS o no): si la
    interfaz web solo responde por HTTP, toda la sesión (no solo el login)
    viaja sin cifrar en la red. Informa también la versión de TLS y si el
    certificado es autofirmado (el de fábrica del equipo)."""
    try:
        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexto.check_hostname = False
        contexto.verify_mode = ssl.CERT_NONE
        try:
            # Para poder ver (y avisar) si el equipo solo habla TLS 1.0/1.1.
            import warnings
            with warnings.catch_warnings():  # el aviso "TLSv1 is deprecated" salía en consola
                warnings.simplefilter("ignore", DeprecationWarning)
                contexto.minimum_version = ssl.TLSVersion.TLSv1
            contexto.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            pass
        with socket.create_connection((ip, puerto), timeout=timeout) as sock:
            with contexto.wrap_socket(sock) as ssock:
                texto = f"HTTPS disponible (TLS {ssock.version()})"
                if puerto != 443:
                    texto = f"HTTPS disponible en el puerto {puerto} (TLS {ssock.version()})"
                cifrado = ssock.cipher()  # (nombre, versión, bits)
                if cifrado:
                    texto += f", cifrado {cifrado[0]} de {cifrado[2]} bits"
                der = ssock.getpeercert(binary_form=True)
        try:
            from cryptography import x509
            cert = x509.load_der_x509_certificate(der)
            if cert.issuer == cert.subject:
                texto += f", certificado autofirmado ({cert.subject.rfc4514_string()[:60]})"
        except Exception:
            log.debug("Certificado no legible en %s", ip, exc_info=True)
        if der:
            # Huella del certificado: se guarda en el historial y, si en la próxima
            # auditoría el equipo presenta otro, se avisa (ver _cambios_datos).
            texto += f", huella {hashlib.sha256(der).hexdigest()[:16].upper()}"
        return texto
    except Exception:
        return "Sin HTTPS (puerto 443 no responde o no ofrece TLS)"


def _evaluar_https(https_txt):
    if https_txt and https_txt.startswith("Sin HTTPS"):
        return "SIN HTTPS: la interfaz web del equipo solo está disponible por HTTP sin cifrar"
    if https_txt and re.search(r"TLS ?v?1(\.[01])?\)", https_txt) and "TLSv1.2" not in https_txt \
            and "TLSv1.3" not in https_txt:
        return "TLS ANTIGUO: el HTTPS del equipo usa TLS 1.0/1.1, que ya no se considera seguro"
    return None


def _evaluar_cifrado(https_txt):
    m = re.search(r"cifrado (\S+) de (\d+) bits", str(https_txt or ""))
    if not m:
        return None
    nombre, bits = m.group(1), int(m.group(2))
    debil = [x for x in ("RC4", "3DES", "DES-CBC", "NULL", "EXP", "MD5", "anon") if x in nombre]
    if bits < 128 or debil:
        return (f"CIFRADO DÉBIL EN HTTPS: el equipo eligió {nombre} ({bits} bits), que se puede "
                f"romper; actualizar el firmware o desactivar los cifrados antiguos")
    return None


def _evaluar_certificado(https_txt):
    if https_txt and "certificado autofirmado" in https_txt:
        return ("CERTIFICADO DE FÁBRICA/AUTOFIRMADO: el navegador no puede comprobar que "
                "habla con el equipo real (riesgo de suplantación en la red)")
    return None


# Certificados TLS que vienen de fábrica en el instalador de DSS Express
# Server V8.8 (revisado 18/11/2026). El de DMS lleva la clave privada en claro
# dentro del instalador y el instalador no la borra: cualquiera que tenga el
# instalador tiene esa clave. Al instalar se genera una cadena propia
# ("System CA" -> "System CA VMS Service"), que es lo correcto.
_HUELLAS_CERT_FABRICA_DSS = {
    "5352996d1c2e52a623f574e74e0f7f9158eaf2704487bbf0688829ef4d40dba6":
        "certificado de fábrica de DMS (CN=10.80.16.77), cuya clave privada va en claro "
        "en el instalador de DSS",
    "0768c3770a0bc0fdbea45c4e6ad2b31734d2a0503020953d2ac6c63d118cc99b":
        "certificado de fábrica de SMS (O=DAHUA), igual en todas las instalaciones",
}
_PUERTOS_CERT_DSS = (443, 9200, 9201, 8082, 9901)


def _clasificar_cert_dss(der):
    """('fabrica', descripción) si el certificado (DER) es uno de fábrica de
    DSS, ('propio', emisor) si lo emitió la CA que DSS crea al instalarse
    ("System CA"), o None si no tiene que ver con DSS."""
    if not der:
        return None
    import hashlib
    huella = hashlib.sha256(der).hexdigest()
    if huella in _HUELLAS_CERT_FABRICA_DSS:
        return ("fabrica", _HUELLAS_CERT_FABRICA_DSS[huella])
    try:
        from cryptography import x509
        emisor = x509.load_der_x509_certificate(der).issuer.rfc4514_string()
    except Exception:
        return None
    if "System CA" in emisor:
        return ("propio", emisor)
    return None


def _cert_tls_der(ip, puerto, timeout):
    """Certificado (DER) que presenta ip:puerto, sin validarlo; None si el
    puerto no responde o no habla TLS."""
    try:
        contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        contexto.check_hostname = False
        contexto.verify_mode = ssl.CERT_NONE
        with socket.create_connection((ip, puerto), timeout=timeout) as sock:
            sock.settimeout(timeout)
            with contexto.wrap_socket(sock) as ssock:
                return ssock.getpeercert(binary_form=True)
    except Exception:
        return None


def _verificar_certificado_dss(ip, timeout=1.5, puertos=_PUERTOS_CERT_DSS):
    """Mira si ip es un servidor DSS y con qué certificado: prueba los puertos
    TLS de DSS en paralelo (como mucho ~timeout en total). Devuelve un texto
    para el informe, o None si ningún puerto presenta un certificado de DSS
    (lo normal en grabadores y cámaras)."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=len(puertos)) as hilos:
        ders = list(hilos.map(lambda p: _cert_tls_der(ip, p, timeout), puertos))
    fabrica, propio = [], []
    for puerto, der in zip(puertos, ders):
        clase = _clasificar_cert_dss(der)
        if clase and clase[0] == "fabrica":
            fabrica.append(f"puerto {puerto}: {clase[1]}")
        elif clase:
            propio.append(str(puerto))
    if fabrica:
        return "Servidor DSS con certificado de fábrica (" + "; ".join(fabrica) + ")"
    if propio:
        return ("Servidor DSS con certificado propio generado al instalar, correcto "
                f"(puertos {', '.join(propio)})")
    return None


def _evaluar_certificado_dss(cert_dss_txt):
    if cert_dss_txt and "certificado de fábrica" in cert_dss_txt:
        detalle = cert_dss_txt.split("(", 1)[-1].rstrip(")")
        return ("CLAVE PRIVADA DE FÁBRICA DE DSS: el servidor DSS presenta un certificado "
                f"que viene en el instalador ({detalle}); cualquiera con el instalador "
                "puede hacerse pasar por él en la red (ataque de intermediario)")
    return None


def _ip_es_publica(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _huella_clave(campo):
    """Código corto y estable para una contraseña, sin poder sacar la clave: HMAC
    con un secreto aleatorio que se crea una vez en esta PC (config.json). La
    misma clave da la misma huella en cualquier equipo auditado desde acá."""
    import hashlib
    import hmac
    import secrets
    config = _leer_config_usuario()
    secreto = config.get("secreto_huellas")
    if not secreto:
        secreto = secrets.token_hex(32)
        config["secreto_huellas"] = secreto
        _guardar_config_usuario(config)
    return hmac.new(bytes.fromhex(secreto), campo.encode("latin-1", errors="replace"),
                    hashlib.sha256).hexdigest()[:10].upper()


def _formato_clave_entregada(campo, usuario, credencial_actual):
    """En qué forma entrega el equipo la contraseña de un usuario, sin mostrarla:
    - igual a la que se usó para entrar (mismo usuario) -> texto plano, seguro;
    - 8 letras/números -> parece el hash corto de Dahua (o una clave de 8);
    - otra cosa legible -> probablemente texto plano.
    El campo del SDK tiene 16 bytes: no entra un MD5 completo (32)."""
    if not campo or not campo.strip():
        return None
    if credencial_actual and credencial_actual[0] == usuario:
        return ("en texto plano (coincide con la contraseña usada para entrar)"
                if campo == credencial_actual[1]
                else "no coincide con la contraseña usada para entrar (cifrada o vieja)")
    if re.fullmatch(r"[A-Za-z0-9]{8}", campo):
        return "8 letras/números: hash corto de Dahua o una clave de 8 caracteres"
    if all(32 <= ord(c) < 127 for c in campo):
        return f"legible, de {len(campo)} caracteres: probablemente texto plano"
    return f"{len(campo)} bytes no legibles: probablemente cifrada"


def _resumir_permisos(permisos):
    """Nombres de permisos del SDK ('Monitor_01', 'Replay_03', 'Account',
    'Shutdown'...) -> resumen legible de lo que puede hacer el usuario."""
    p = [str(x).lower() for x in permisos]
    canales = lambda pref: sum(1 for x in p if x.startswith(pref))
    partes = []
    if any(k in x for x in p for k in ("account", "user")):
        partes.append("gestionar usuarios")
    if any(k in x for x in p for k in ("sysinfo", "config", "setup", "system", "upgrade",
                                       "default", "shutdown", "reboot")):
        partes.append("configurar el equipo")
    if any(k in x for x in p for k in ("clear", "delete", "format", "hdd")):
        partes.append("borrar/formatear grabaciones")
    if any(k in x for x in p for k in ("backup",)):
        partes.append("exportar grabaciones")
    n = canales("monitor")
    if n:
        partes.append(f"ver en vivo ({n} canal{'es' if n != 1 else ''})")
    n = canales("replay") or canales("playback")
    if n:
        partes.append(f"reproducir ({n} canal{'es' if n != 1 else ''})")
    if not partes and permisos:
        partes.append(f"{len(permisos)} permiso(s)")
    return ", ".join(partes) or "sin permisos"


def _auditar_usuarios(lista, ultimos_logins, log_completo, creados=None):
    """Una fila por usuario: grupo, permisos, cuándo se creó (si el registro de
    eventos lo conserva), último acceso y observaciones. 'log_completo' = se
    leyó toda la semana."""
    filas = []
    for u in lista or []:
        ultimo = (ultimos_logins or {}).get(u["nombre"])
        obs = []
        if u["nombre"].lower() in ("admin", "default", "888888", "666666", "system"):
            obs.append("cuenta de fábrica")
        if u.get("clave_visible"):
            obs.append("su contraseña aparece en la consulta"
                       + (f" ({u['clave_formato']})" if u.get("clave_formato") else ""))
        es_admin = "admin" in u["grupo"].lower()
        # Solo se afirma "sin accesos" si se leyó toda la semana y el registro
        # trae inicios de sesión de alguien (un registro sin ninguno no sirve
        # para saberlo: el propio verificador acaba de entrar).
        se_sabe = ultimos_logins is not None and log_completo and bool(ultimos_logins)
        if se_sabe and not ultimo:
            obs.append("administrador sin accesos en 7 días" if es_admin else "sin accesos en 7 días")
        if u.get("multisesion"):
            obs.append("permite sesiones simultáneas")
        if u.get("nota"):
            obs.append(f"nota: {u['nota']}")
        alta = (creados or {}).get(u["nombre"])
        filas.append({
            "usuario": u["nombre"], "grupo": u["grupo"], "permisos": u["permisos"],
            "creado": (f"{alta[0]:%d/%m/%Y %H:%M}" + (f" desde {alta[1]}" if alta[1] else "")
                       if alta and alta[0] else "no figura en el registro"),
            "ultimo": (f"{ultimo[0]:%d/%m %H:%M}" + (f" desde {ultimo[1]}" if ultimo[1] else "")
                       if ultimo else ("—" if se_sabe else
                                       "no se pudo determinar" if ultimos_logins is not None
                                       else "no leído")),
            "obs": "; ".join(obs) or "—",
        })
    return filas


# Cuentas que vienen con el equipo o que suelen crear instaladores y centrales.
_CUENTAS_NORMALES = {"admin", "default", "888888", "666666", "cra", "user", "operador",
                     "operator", "guest", "invitado", "onvif", "monitor", "vigilante"}
# Nombres vistos en equipos comprometidos (reales, 01/11/2026) y en herramientas
# de ataque a Dahua; y patrones típicos de esas campañas.
_CUENTAS_DE_ATAQUE = {"p2pwin", "p2pwn", "nimda", "wffygnc", "lxbztam", "system06",
                      "user020", "update", "firmwared"}
# Incluye nombres que imitan procesos del sistema (visto real 02/11/2026:
# "firmwared", admin con 28 accesos de madrugada en un XVR de 2019).
_PATRONES_ATAQUE = (r"system\d+", r"user\d{2,}", r"update\d*", r"p2p\w*", r"support\d*", r"sysadmin\d*", r"admin\d+",
                    r"test\d+", r"backup\d+", r"firmware?d?\d*", r"daemon\w*", r"service\d*",
                    r"debug\w*", r"root\d*")
_NOTAS_SOSPECHOSAS = ("cisa", "fbi", "nsa", "hack", "pwn", "owned", "botnet", "mirai")


def _extraer_cuentas(dev):
    """[{nombre, grupo, nota, huella}] de las cuentas del equipo, venga la
    lista del SDK (_usuarios_lista) o del texto de usuarios (web)."""
    lista = dev.get("_usuarios_lista") or []
    if lista:
        return [{"nombre": u["nombre"], "grupo": u.get("grupo", ""), "nota": u.get("nota", ""),
                 "huella": u.get("clave_huella")} for u in lista]
    texto = str(dev.get("usuarios_detalle") or "")
    if ":" not in texto or "No disponible" in texto:
        return []
    cuentas = []
    for nombre, grupo in re.findall(r"(?:^|[,\n:])\s*([^\s,():]+) \(([^)]+)\)", texto.split(":", 1)[1]):
        if nombre not in {c["nombre"] for c in cuentas}:
            cuentas.append({"nombre": nombre, "grupo": grupo, "nota": "", "huella": None})
    return cuentas


def _parece_al_azar(nombre):
    """Nombre de 6 a 9 letras casi sin vocales (lxbztam, wffygnc): típico de
    cuentas generadas por scripts."""
    n = nombre.lower()
    if not re.fullmatch(r"[a-z]{6,9}", n):
        return False
    vocales = sum(c in "aeiou" for c in n)
    return vocales / len(n) <= 0.2


def _cuentas_sospechosas(dev):
    """[(nombre, motivo)] de las cuentas con señales de haber sido creadas por
    un atacante."""
    sospechosas = []
    # Administradores dados de alta en los últimos 30 días según el registro: es
    # lo primero que hace un intruso (visto en prueba real 12/11/2026: una cuenta
    # 'support' creada a mano no se marcaba).
    altas_recientes = {}
    for f in dev.get("usuarios_auditoria") or []:
        m = re.match(r"(\d{2}/\d{2}/\d{4} \d{2}:\d{2})(.*)", str(f.get("creado") or ""))
        if m and "admin" in str(f.get("grupo") or "").lower():
            try:
                cuando = datetime.strptime(m.group(1), "%d/%m/%Y %H:%M")
            except ValueError:
                continue
            if timedelta(0) <= datetime.now() - cuando <= timedelta(days=30) \
                    and f.get("usuario") != "admin":
                altas_recientes[f["usuario"]] = f"{m.group(1)}{m.group(2)}".strip()
    for c in _extraer_cuentas(dev):
        n = c["nombre"].lower()
        if n in _CUENTAS_NORMALES:
            continue
        motivos = []
        if n in _CUENTAS_DE_ATAQUE:
            motivos.append("nombre visto en equipos atacados")
        elif any(re.fullmatch(p, n) for p in _PATRONES_ATAQUE):
            motivos.append("nombre típico de cuentas creadas por ataques")
        if n == "admin"[::-1] or (n != "admin" and sorted(n) == sorted("admin")):
            motivos.append("'admin' disfrazado")
        if _parece_al_azar(n):
            motivos.append("nombre al azar")
        if any(p in str(c.get("nota") or "").lower() for p in _NOTAS_SOSPECHOSAS):
            motivos.append(f"nota sospechosa ('{c['nota']}')")
        reciente = altas_recientes.get(c["nombre"])
        if reciente:
            motivos.append(f"administrador creado hace poco ({reciente})")
        if motivos:
            sospechosas.append((c["nombre"], ", ".join(dict.fromkeys(motivos))))
    return sospechosas


def _accesos_por_cuenta(dev):
    """{cuenta: último acceso (texto)} de lo que se leyó del registro: tabla de
    usuarios (SDK, 7 días) o el resumen 'entraron:' del registro por la web."""
    accesos = {}
    for f in dev.get("usuarios_auditoria") or []:
        if f.get("ultimo") and f["ultimo"] not in ("—", "no leído"):
            accesos[f["usuario"]] = f["ultimo"]
    m = re.search(r"entraron: ([^|]+)", str(dev.get("eventos_log") or ""))
    if m:
        cuentas = [c["nombre"] for c in _extraer_cuentas(dev)]
        for nombre, ultimo in re.findall(r"(\S+) \(\d+ veces, último ([^)]+)\)", m.group(1)):
            # Algunos registros cortan el nombre (visto real: "firmwa" por
            # "firmwared"): si es el comienzo de una sola cuenta, es esa.
            if nombre not in cuentas and len(nombre) >= 5:
                completas = [c for c in cuentas if c.startswith(nombre)]
                if len(completas) == 1:
                    nombre = completas[0]
            accesos.setdefault(nombre, ultimo)
    return accesos


def _registrar_y_cruzar_iocs(dev, sospechosas, guardar=True):
    """Guarda en esta PC las cuentas sospechosas vistas (y la huella de su
    clave, si se leyó) y devuelve en qué otros equipos ya se vieron."""
    ruta = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                        "DahuaAuditor", "cuentas_sospechosas.json")
    try:
        with open(ruta, encoding="utf-8") as f:
            vistos = json.load(f)
    except (OSError, json.JSONDecodeError):
        vistos = {}
    equipo = str(dev.get("serial") or dev.get("destino") or "?")
    cliente = str(dev.get("_cliente") or "").strip().upper()
    # Cliente de los equipos guardados antes de que se anotara en este archivo.
    clientes_hist = {clave.replace("SN:", "").replace("DEST:", ""):
                     str(((reg.get("datos") or {}).get("_inventario") or {}).get("cliente") or "").upper()
                     for clave, reg in _cargar_historial().items()}
    huellas = {c["nombre"]: c.get("huella") for c in _extraer_cuentas(dev)}
    cruces = []
    for nombre, _motivo in sospechosas:
        otros = [v for v in vistos.get(nombre, []) if v.get("equipo") != equipo]
        h = huellas.get(nombre)

        def del_cliente(v):
            otro = str(v.get("cliente") or clientes_hist.get(v.get("equipo"), "")).upper()
            return bool(cliente) and otro == cliente
        # Los seriales solo si son del mismo cliente: el informe de un cliente
        # no debe mostrar equipos de otros (pedido del usuario, 04/11/2026).
        propios = sorted({v["equipo"] for v in otros if del_cliente(v)})
        ajenos = {v["equipo"] for v in otros if not del_cliente(v)}
        misma_propia = [v["equipo"] for v in otros if h and v.get("huella") == h and del_cliente(v)]
        misma_ajena = {v["equipo"] for v in otros if h and v.get("huella") == h and not del_cliente(v)}
        partes = []
        if propios:
            partes.append(f"también en {', '.join(propios)} (mismo cliente)"
                          + (f", misma contraseña en {', '.join(misma_propia)}" if misma_propia else ""))
        if ajenos:
            partes.append(f"cuenta maliciosa ya vista en {len(ajenos)} equipo(s) de otros clientes"
                          + (f", {len(misma_ajena)} con la misma contraseña" if misma_ajena else ""))
        if partes:
            cruces.append(f"{nombre}: " + "; ".join(partes))
        if guardar:
            lista = [v for v in vistos.get(nombre, []) if v.get("equipo") != equipo]
            lista.append({"equipo": equipo, "fecha": f"{datetime.now():%Y-%m-%d}", "huella": h,
                          "cliente": cliente or None})
            vistos[nombre] = lista
    if guardar and sospechosas:
        try:
            os.makedirs(os.path.dirname(ruta), exist_ok=True)
            with open(ruta, "w", encoding="utf-8") as f:
                json.dump(vistos, f, ensure_ascii=False, indent=2)
        except OSError:
            log.debug("No se pudo guardar cuentas_sospechosas.json", exc_info=True)
    return cruces


def _evaluar_cuentas_sospechosas(texto):
    if texto:
        return (f"CUENTAS CON SEÑALES DE ATAQUE: {texto}; si el cliente no las reconoce, el "
                f"equipo fue comprometido")
    return None


def _evaluar_camaras_internet(texto):
    if not texto:
        return None
    abiertas = [p for p in texto.split(" | ") if "ABIERTO" in p]
    if abiertas:
        return (f"LOGIN DE CÁMARAS ABIERTO EN INTERNET: {'; '.join(abiertas)}; el grabador se "
                f"conecta a esas cámaras por IP pública y cualquiera puede intentar entrar en ellas")
    return (f"CÁMARAS CONECTADAS POR INTERNET: {texto} (el grabador las alcanza por IP pública; "
            f"mejor por VPN o limitando el acceso a la IP del grabador)")


def _evaluar_registro_plataformas(texto):
    if texto and re.search(r"HABILITAD[OA]", texto):
        return (f"REGISTRO AUTOMÁTICO A UNA PLATAFORMA EXTERNA: {texto}; confirmar que el servidor "
                f"es del cliente o de su central (un atacante puede usarlo para conservar el acceso)")
    return None


def _evaluar_mantenimiento(texto):
    if texto and ("depuración ACTIVO" in texto
                  or re.search(r"Registro remoto \(\w+\) ACTIVO", texto)):
        activos = [p for p in texto.split(" | ") if "ACTIVO" in p]
        return (f"SERVICIOS DE DEPURACIÓN O REGISTRO REMOTO ACTIVOS: {'; '.join(activos)} "
                f"(confirmar que los activó el instalador)")
    return None


def _cuentas_onvif_sospechosas(dev):
    """[(cuenta ONVIF, motivo)]: las que parecen de un atacante y las que no
    son cuentas normales del equipo (ONVIF suele tener solo 'admin')."""
    texto = str(dev.get("usuarios_onvif") or "")
    if ":" not in texto or texto.startswith("No disponible"):
        return []
    nombres = [re.sub(r"\s*\[.*?\]", "", n).strip() for n in texto.split(":", 1)[1].split(",")]
    nombres = [n for n in nombres if n and n != "(sin nombre)"]
    normales = set(re.findall(r"([^\s,:()]+) \(", str(dev.get("usuarios_detalle") or "")))
    por_patron = dict(_cuentas_sospechosas({"usuarios_detalle": "\n".join(f"{n} (onvif)" for n in nombres)}))
    salida = []
    for n in nombres:
        if n in por_patron:
            salida.append((n, por_patron[n]))
        elif normales and n not in normales and n.lower() != "admin":
            salida.append((n, "solo existe como cuenta ONVIF"))
    return salida


def _evaluar_onvif_sospechosas(texto):
    if texto:
        return (f"CUENTAS ONVIF SOSPECHOSAS: {texto}; dan acceso al vídeo aunque se borren las "
                f"cuentas normales")
    return None


def _evaluar_p2p_camaras(texto):
    partes = str(texto or "").split(" | ")
    abiertas = [p for p in partes if "SIN CONTRASEÑA" in p]
    if abiertas:
        return (f"CÁMARA CON P2P SIN CONTRASEÑA: {'; '.join(abiertas)}; con el número de serie de "
                f"la cámara se llega a ella desde internet")
    en_linea = [p for p in partes if "P2P en línea" in p]
    if en_linea:
        return (f"CÁMARAS CON P2P PROPIO: {'; '.join(en_linea)}; otra entrada desde internet "
                f"además del grabador (si se ven por el grabador, conviene apagar el P2P de la cámara)")
    return None


def _evaluar_cuentas_en_uso(texto):
    if texto:
        return (f"CUENTAS SOSPECHOSAS EN USO: {texto}; alguien sigue entrando con ellas")
    return None


def _evaluar_claves_usuarios_visibles(filas):
    visibles = [f["usuario"] for f in (filas or []) if "contraseña aparece" in f.get("obs", "")]
    if visibles:
        return (f"CONTRASEÑAS DE USUARIOS VISIBLES EN LA CONSULTA: {', '.join(visibles)} (el equipo "
                f"las entrega a quien tenga acceso de administrador por la red)")
    return None


def _resumir_permisos_usuarios(usuarios_txt, usuarios_con_login=None):
    """Del texto de usuarios ('N usuario(s): a (admin), b (user)'): cuántos
    están en el grupo admin y, si se pudo leer el registro de eventos, cuáles
    no entraron en ese período (cuentas que quizá sobran)."""
    if not usuarios_txt or ":" not in str(usuarios_txt) or "No disponible" in str(usuarios_txt):
        return None
    cuentas = re.findall(r"([^,:]+?) \(([^)]+)\)", str(usuarios_txt).split(":", 1)[1])
    if not cuentas:
        return None
    admins = [n.strip() for n, g in cuentas if "admin" in g.lower()]
    partes = [f"{len(admins)} de {len(cuentas)} con grupo administrador"
              + (f" ({', '.join(admins)})" if admins else "")]
    if usuarios_con_login is not None:
        sin_uso = [n.strip() for n, _ in cuentas if n.strip() not in usuarios_con_login]
        if sin_uso:
            partes.append(f"sin logins en el registro reciente: {', '.join(sin_uso)}")
    return " | ".join(partes)


def _evaluar_permisos(permisos_txt):
    m = re.match(r"(\d+) de (\d+) con grupo administrador", str(permisos_txt or ""))
    if m and int(m.group(1)) >= 2:
        return (f"VARIOS ADMINISTRADORES: {m.group(1)} cuentas con permisos de administrador; "
                f"cada persona debería tener su cuenta con los permisos mínimos que necesita")
    return None


def _evaluar_telnet(telnet_txt):
    if telnet_txt and telnet_txt.startswith("Telnet Habilitado"):
        return "TELNET HABILITADO: el servicio Telnet envía usuario y contraseña sin cifrar"
    return None


def _evaluar_ssh(sshd_txt):
    """SSH activo en la config del equipo (no solo el puerto 22 abierto, que ya
    cubre PUERTO CRÍTICO EXPUESTO): da consola del sistema del grabador."""
    if sshd_txt and str(sshd_txt).startswith("SSH Habilitado"):
        return (f"SSH HABILITADO: {sshd_txt}; da acceso a la consola del equipo y las botnets "
                f"lo prueban con contraseñas de fábrica (dejarlo apagado salvo en un mantenimiento)")
    return None


def _evaluar_eventos_log(eventos_txt):
    """Alertas del registro de eventos: intentos fallidos desde internet (o
    muchos en general) y registro borrado."""
    texto = str(eventos_txt or "")
    alertas = []
    m = re.search(r"LOGINS FALLIDOS: (\d+) \((desde [^|]*)\)", texto)
    if m:
        n = int(m.group(1))
        desde_internet = "[internet]" in m.group(2)
        if desde_internet or n >= 5:
            alertas.append(f"INTENTOS DE ACCESO FALLIDOS: {n} en el registro reciente"
                           + (", algunos desde IPs de internet" if desde_internet else "")
                           + f" ({m.group(2)})")
    b = re.search(r"CUENTAS BLOQUEADAS POR CONTRASEÑA ERRÓNEA: ([^|]*)", texto)
    if b:
        # Se pone bajo el mismo tipo de alerta: el equipo solo anota el bloqueo,
        # que ya implica varios intentos seguidos con contraseña errónea.
        detalle = b.group(1).strip()
        if alertas and alertas[0].startswith("INTENTOS DE ACCESO FALLIDOS"):
            alertas[0] += f"; además, el equipo bloqueó cuentas: {detalle}"
        else:
            alertas.insert(0, "INTENTOS DE ACCESO FALLIDOS: el equipo bloqueó cuentas tras varias "
                              f"contraseñas erróneas seguidas: {detalle} (si no fue alguien que "
                              "la olvidó, es un intento de adivinar la contraseña)")
    if "REGISTRO BORRADO" in texto:
        alertas.append("REGISTRO DE EVENTOS BORRADO: alguien borró el log del equipo hace poco "
                       "(si no fue el instalador, puede ocultar un acceso)")
    return " | ".join(alertas) or None


def _resumir_smart(smart):
    """{atributo: (estado, valor, umbral, modelo)} del último chequeo SMART del
    registro -> texto. Un atributo está mal si el equipo no lo da por bueno o
    si su valor bajó al umbral."""
    if not smart:
        return None
    buenos = ("bueno", "good", "normal", "ok")
    malos = [f"{a} ({e}, valor {v}, umbral {u})" for a, (e, v, u, _m) in smart.items()
             if e.lower() not in buenos or (u and v <= u)]
    modelo = next((m for _e, _v, _u, m in smart.values() if m), None)
    cabeza = f"Disco {modelo}: " if modelo else "Disco: "
    if malos:
        return cabeza + "SMART CON PROBLEMAS: " + ", ".join(malos)
    return cabeza + f"SMART bien ({len(smart)} atributos revisados)"


def _evaluar_salud_disco(salud_txt):
    if salud_txt and "SMART CON PROBLEMAS" in salud_txt:
        return ("DISCO CON PROBLEMAS (SMART): " + salud_txt.split("SMART CON PROBLEMAS: ", 1)[1]
                + "; conviene reemplazarlo antes de que falle y se pierdan grabaciones")
    return None


def _evaluar_reinicios_anomalos(eventos_txt):
    m = re.search(r"REINICIOS ANÓMALOS: (\d+) \(([^)]*)\)", str(eventos_txt or ""))
    if m:
        return (f"REINICIOS ANÓMALOS: el equipo se apagó sin avisar {m.group(1)} vez/veces en la "
                f"última semana ({m.group(2)}); suele ser un corte de luz")
    return None


_BUCLE_PICO = 20      # logins por minuto de una cuenta para hablar de bucle
_BUCLE_RAFAGA = 10    # minutos con al menos esto cuentan como parte de las ráfagas
_BUCLE_SIGUE_MIN = 10  # si el último login de la ráfaga fue hace menos, sigue activo
_BUCLE_YA_PARO = "ya paró"


def _origen_bucle(desde):
    if desde == "P2P/local":
        return "por P2P (127.0.0.x: DMSS/SmartPSS por la nube o un túnel)"
    if _ip_es_publica(desde):
        return f"desde {desde} [internet]"
    return f"desde {desde} (red local)"


def _resumir_bucle(logins, ref):
    """[(fecha, usuario, desde)] de los logins correctos -> 'CONEXIONES EN
    BUCLE: ...' con la cuenta, desde dónde entró, entre qué horas fueron las
    ráfagas y si sigue o ya paró; None si ningún minuto llega al pico.
    Visto real 27/11/2026 (XVR PATIO): 29/min de admin desde 127.0.0.2 en
    ráfagas 12:32-13:24 durante la instalación, paradas 47 min antes de auditar."""
    por_minuto = {}
    for fecha, usuario, _desde in logins:
        clave = (fecha.replace(second=0, microsecond=0), usuario)
        por_minuto[clave] = por_minuto.get(clave, 0) + 1
    pico = max(por_minuto.items(), key=lambda x: x[1], default=None)
    if not pico or pico[1] < _BUCLE_PICO:
        return None
    (minuto_pico, usuario), n_pico = pico
    rafagas = {m for (m, u), n in por_minuto.items() if u == usuario and n >= _BUCLE_RAFAGA}
    de_rafaga = [(f, d) for f, u, d in logins
                 if u == usuario and f.replace(second=0, microsecond=0) in rafagas]
    origenes = {}
    for _f, d in de_rafaga:
        if d:
            origenes[d] = origenes.get(d, 0) + 1
    primero, ultimo = min(rafagas), max(f for f, _d in de_rafaga)
    fmt = "%H:%M" if primero.date() == ultimo.date() == minuto_pico.date() else "%d/%m %H:%M"
    texto = (f"CONEXIONES EN BUCLE: hasta {n_pico} logins por minuto de '{usuario}' "
             f"({minuto_pico:%Y-%m-%d %H:%M})")
    if origenes:
        texto += ", " + ", ".join(_origen_bucle(d) for d, _n in
                                  sorted(origenes.items(), key=lambda x: -x[1])[:3])
    if len(rafagas) > 1:
        texto += f"; ráfagas entre las {primero:{fmt}} y las {ultimo:{fmt}}"
    hace = int((ref - ultimo).total_seconds() // 60)
    if hace >= _BUCLE_SIGUE_MIN:
        # Ya paró: queda como dato del registro (en minúsculas, como los demás
        # datos), sin alerta ni puntos menos (pedido 27/11/2026).
        return (texto.replace("CONEXIONES EN BUCLE:", "conexiones en bucle:", 1)
                + f"; {_BUCLE_YA_PARO}: la última hace {_hace_txt(hace)}")
    return texto + f"; SIGUE: la última hace {max(hace, 0)} min"


def _hace_txt(minutos):
    if minutos < 120:
        return f"{minutos} min"
    if minutos < 48 * 60:
        return f"{minutos // 60} h"
    return f"{minutos // 1440} días"


def _evaluar_conexiones_bucle(eventos_txt):
    m = re.search(r"CONEXIONES EN BUCLE: ([^|]+)", str(eventos_txt or ""))
    if not m:
        return None
    detalle = m.group(1).strip()
    if f"; {_BUCLE_YA_PARO}:" in detalle:
        return None  # ya paró: solo dato en el registro de eventos, no hallazgo
    return (f"CONEXIONES EN BUCLE: {detalle}; una app o software se conecta y "
            f"desconecta sin parar, llena el registro y puede tapar eventos importantes")


_UMBRAL_DISCO_LLENANDOSE_PCT = 20.0


def _disco_llenandose(almacenamiento_txt):
    """True si a los discos les queda bastante espacio libre: el grabador aún
    no ha empezado a sobrescribir, así que la grabación más antigua marca
    cuándo empezó a grabar, no cuántos días puede guardar (visto real
    27/11/2026: XVR recién instalado, 0 días y el disco al 99 % libre)."""
    discos = [(float(a), float(b)) for a, b in
              re.findall(r"([\d.]+)/([\d.]+)\s*GB libres", str(almacenamiento_txt or ""))]
    capacidad = sum(total for _, total in discos)
    return capacidad > 0 and (sum(libre for libre, _ in discos) / capacidad * 100
                              >= _UMBRAL_DISCO_LLENANDOSE_PCT)


_NOTA_DISCO_LLENANDOSE = "el disco aún se está llenando"


def _anotar_disco_llenandose(retencion_txt, almacenamiento_txt):
    """Añade a 'Guarda N día(s)...' que el disco aún no se ha llenado, para
    que el informe no lo lea como lo máximo que puede guardar."""
    r = str(retencion_txt or "")
    if (not r.startswith("Guarda ") or _NOTA_DISCO_LLENANDOSE in r
            or not _disco_llenandose(almacenamiento_txt)):
        return retencion_txt
    discos = re.findall(r"([\d.]+)/([\d.]+)\s*GB libres", str(almacenamiento_txt))
    pct = (sum(float(a) for a, _ in discos) / sum(float(b) for _, b in discos) * 100)
    return (f"{r}; {_NOTA_DISCO_LLENANDOSE} ({pct:.0f} % libre), así que todavía no se "
            f"sabe cuántos días podrá guardar")


def _evaluar_retencion(retencion_txt, almacenamiento_txt=None):
    """RGPD/LOPDGDD (España): las imágenes de videovigilancia no deben
    conservarse más de un mes salvo para acreditar un incidente."""
    m = re.match(r"Guarda (\d+) día", str(retencion_txt or ""))
    if not m:
        return None
    dias = int(m.group(1))
    if dias > 31:
        return (f"CONSERVACIÓN SUPERIOR A 30 DÍAS (RGPD): el equipo guarda {dias} días de "
                f"imágenes; la normativa fija un máximo de un mes salvo incidente")
    if dias < 7 and not _disco_llenandose(almacenamiento_txt):
        return (f"CONSERVACIÓN MUY CORTA: solo {dias} día(s) de grabación; puede no "
                f"alcanzar para revisar un incidente")
    return None


def _evaluar_audio(audio_txt):
    """RGPD/LOPDGDD: la AEPD considera la grabación de sonido en
    videovigilancia, por regla general, desproporcionada."""
    m = re.match(r"Audio GRABÁNDOSE en .*?: (.+)$", str(audio_txt or ""))
    if not m:
        return None
    return (f"GRABACIÓN DE AUDIO ACTIVADA (RGPD): canal(es) {m.group(1)}; grabar sonido en "
            f"videovigilancia casi nunca es proporcionado según la AEPD")


def _evaluar_marca_agua(marca_txt):
    m = re.match(r"Marca de agua DESACTIVADA en .*?: (.+)$", str(marca_txt or ""))
    if not m:
        return None
    return (f"MARCA DE AGUA DESACTIVADA: canal(es) {m.group(1)}; sin ella no se puede "
            f"comprobar que un video exportado no fue alterado")


_MARCA_AGUA_MAX = 40  # el tope del campo cambia según el firmware: corto por si acaso


# Campos con el texto de la marca de agua según el firmware ('String' confirmado
# real 27/11/2026 en un XVR5116H; los demás no): solo se cambia el que ya venga
# en la configuración leída.
_CAMPOS_TEXTO_MARCA_AGUA = ("String", "Text", "Content", "Characters", "Character",
                            "WaterMarkString", "Info")


def _verificar_rtsp_sin_auth(ip, puerto=554, timeout=3.0):
    """Chequeo pasivo (un único DESCRIBE de RTSP, sin credenciales, a la
    ruta típica de Dahua) para ver si el equipo exige autenticación antes
    de entregar el stream de video o no. No decodifica video ni prueba
    ninguna contraseña, solo lee el código de estado de la respuesta."""
    try:
        with socket.create_connection((ip, puerto), timeout=timeout) as s:
            solicitud = (
                f"DESCRIBE rtsp://{ip}:{puerto}/cam/realmonitor?channel=1&subtype=0 RTSP/1.0\r\n"
                f"CSeq: 1\r\n\r\n"
            )
            s.sendall(solicitud.encode('ascii', errors='ignore'))
            respuesta = s.recv(1024).decode('latin-1', errors='ignore')
        primera_linea = respuesta.splitlines()[0].strip() if respuesta else ""
        if " 200 " in primera_linea:
            return "RTSP RESPONDE SIN PEDIR CREDENCIALES (200 OK a un DESCRIBE anónimo)"
        if " 401 " in primera_linea:
            return "RTSP exige autenticación (401), como corresponde"
        if primera_linea:
            return f"Respuesta RTSP inesperada: {primera_linea}"
        return "Sin respuesta RTSP"
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        return f"No se pudo verificar RTSP ({e})"


def _evaluar_rtsp_expuesto(rtsp_txt):
    if rtsp_txt and rtsp_txt.startswith("RTSP RESPONDE SIN PEDIR"):
        return ("STREAM DE VIDEO SIN AUTENTICAR: cualquiera en la red puede ver el "
                "video en vivo por RTSP sin usuario/contraseña")
    return None


def _evaluar_ntp_desactivado(ntp_txt):
    """Un equipo sin NTP tiende a desincronizar su reloj solo con el tiempo,
    lo que arruina el valor de los timestamps de sus grabaciones/logs como
    evidencia. No se marca nada si la respuesta no se pudo interpretar (para
    no generar una alerta falsa mientras se termina de confirmar el formato
    real de esta consulta)."""
    if ntp_txt and ntp_txt.startswith("NTP Deshabilitado"):
        return ("NTP DESHABILITADO: el equipo no sincroniza su reloj automáticamente "
                "(afecta la validez de los timestamps de grabaciones/logs como evidencia)")
    return None


def _evaluar_onvif_sin_login(onvif_login_txt):
    """Más grave que solo ver la contraseña ONVIF expuesta en la consulta
    (alerta ya existente): esto confirma que el servicio ONVIF ni siquiera
    exige usuario/contraseña, así que cualquiera en la red puede usarlo."""
    if onvif_login_txt and onvif_login_txt.startswith("ONVIF NO exige autenticación"):
        return ("ONVIF SIN AUTENTICACIÓN OBLIGATORIA: el servicio ONVIF del equipo "
                "acepta conexiones sin usuario ni contraseña")
    return None


def _evaluar_sin_filtro_acceso(access_filter_txt, expuesto_a_internet):
    """Solo se marca como alerta si el equipo está expuesto directamente a
    Internet (IP pública, sin VPN/NAT de por medio): un firewall/lista
    blanca deshabilitada en un equipo puramente local es normal y no
    amerita alerta."""
    if not expuesto_a_internet:
        return None
    if access_filter_txt and access_filter_txt.startswith("Filtro de acceso Deshabilitado"):
        return ("SIN FILTRO DE ACCESO / LISTA BLANCA: el equipo está expuesto a Internet "
                "sin restringir qué IPs pueden conectarse")
    return None


def _evaluar_upnp_habilitado(upnp_txt):
    """UPnP habilitado en el propio equipo significa que puede auto-abrir
    puertos en el router sin que el dueño de la red se entere, además de lo
    que ya se detecta indirectamente por el puerto 1900 abierto."""
    if upnp_txt and upnp_txt.startswith("UPnP Habilitado"):
        return ("UPNP HABILITADO EN EL EQUIPO: puede auto-abrir puertos en el router "
                "sin aviso, exponiéndose a Internet sin que se note")
    return None


def _evaluar_snmp_habilitado(snmp_txt):
    """Dahua recomienda en su propia guía de ciberseguridad deshabilitar
    SNMP si no se usa, o usarlo solo de forma temporal para diagnóstico -
    dejarlo siempre habilitado expone información del equipo (y, si usa
    SNMP v1/v2 con la comunidad por defecto 'public', permite consultarlo
    sin autenticación real)."""
    if snmp_txt and snmp_txt.startswith("SNMP Habilitado"):
        return ("SNMP HABILITADO: si no se usa activamente para monitoreo, "
                "conviene deshabilitarlo (Dahua lo recomienda en su propia guía "
                "de ciberseguridad)")
    return None


def _evaluar_sin_bloqueo_login(bloqueo_login_txt):
    """Si el equipo no bloquea la cuenta tras intentos fallidos (límite en
    0, o no configurado), un atacante puede probar contraseñas sin límite
    ni demora - la protección contra fuerza bruta más básica que puede
    tener un equipo."""
    if bloqueo_login_txt and "SIN límite de intentos fallidos" in bloqueo_login_txt:
        return ("SIN BLOQUEO POR INTENTOS DE LOGIN FALLIDOS: el equipo no limita "
                "cuántas veces se puede probar una contraseña, lo que facilita un "
                "ataque de fuerza bruta")
    return None


def _no_revisados(grabacion_txt):
    """Cuántos canales quedaron 'no revisados' en el estado de grabación
    (0 si ninguno; 999 si no hay dato de grabación)."""
    if _dato_falta(grabacion_txt):
        return 999
    m = re.search(r"no revisados \([^)]*\): Canal ([\d, -]+)", str(grabacion_txt))
    if not m:
        return 0
    total = 0
    for tramo in m.group(1).split(","):
        a, _sep, b = tramo.strip().partition("-")
        if a.isdigit():
            total += (int(b) - int(a) + 1) if b.isdigit() else 1
    return total


def _rango_de_canales(canales):
    """[4, 5, 6, 9] -> 'Canal 4-6, 9'."""
    canales = sorted(canales)
    tramos, ini = [], None
    for i, c in enumerate(canales):
        if ini is None:
            ini = c
        if i + 1 == len(canales) or canales[i + 1] != c + 1:
            tramos.append(f"{ini}-{c}" if c != ini else f"{c}")
            ini = None
    return "Canal " + ", ".join(tramos)


# ==========================================
# VULNERABILIDADES CONOCIDAS (CVE) POR MODELO Y FIRMWARE
# ==========================================
# cve_dahua.json lo genera tools\actualizar_cve.py desde NVD y CISA KEV. En
# NVD, Dahua publica los modelos afectados como familias con comodines
# ("xvr5x16", "ipc-hdw1xxx") y el límite de versión como versión completa
# ("4.003.0000000.0.r.240312", con la fecha de build al final) o como fecha
# ("2022-04"). Se compara por fecha de build, que es lo que trae el firmware
# de todos los equipos ("... (build 2025-01-23)").
_BASE_CVE = None
# De dónde salió la lista en uso: {"ruta": ..., "generado": "AAAA-MM-DD"}.
_CVE_EN_USO = {}
# Huellas de las listas bajadas en esta ejecución (opción 4 del verificador).
_CVE_DE_ESTA_SESION = set()


def _rutas_cve():
    carpetas = [_carpeta_programa()]
    if _modo_portable() and _carpeta_datos_portable() != _carpeta_programa():
        carpetas.insert(0, _carpeta_datos_portable())   # la actualizada junto al .exe
    if hasattr(sys, "_MEIPASS"):
        carpetas.append(sys._MEIPASS)
    return [os.path.join(c, "cve_dahua.json") for c in dict.fromkeys(carpetas)]


def _cve_de_confianza(ruta):
    """En el verificador, una lista de CVE de fuera solo vale si es la que va dentro
    (misma huella) o la bajó él mismo en esta ejecución: una cve_dahua.json editada en
    el USB haría que equipos vulnerables salieran limpios en el informe."""
    h = _huellas_internas()
    if h is None or not getattr(h, "CVE_SHA256", None):
        return True
    try:
        actual = _sha256_archivo(ruta)
    except OSError:
        return False
    if actual == h.CVE_SHA256 or actual in _CVE_DE_ESTA_SESION:
        return True
    log.warning("Lista de CVE %s descartada: huella %s, la interna es %s", ruta, actual,
                h.CVE_SHA256)
    print(f"[!] La lista de CVE de {ruta} no es la que va dentro del verificador (¿la "
          "cambió alguien?): se usa la interna. Para usar una más nueva, actualízala con "
          "la opción 5 en esta misma sesión.")
    return False


def _cargar_base_cve():
    global _BASE_CVE, _CVE_EN_USO
    if _BASE_CVE is None:
        _BASE_CVE = []
        _CVE_EN_USO = {}
        for ruta in _rutas_cve():
            if not os.path.isfile(ruta) or not _cve_de_confianza(ruta):
                continue
            try:
                with open(ruta, encoding="utf-8") as f:
                    datos = json.load(f)
                _BASE_CVE = datos.get("vulnerabilidades") or []
                _CVE_EN_USO = {"ruta": ruta, "generado": datos.get("generado")}
                break
            except (OSError, json.JSONDecodeError, AttributeError):
                continue
        for v in _BASE_CVE:
            for p in v.get("productos") or []:
                p["_patron"] = _patron_modelo(p.get("modelo") or "")
    return _BASE_CVE


_NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CONSULTAS_NVD = [
    "virtualMatchString=cpe:2.3:*:dahuasecurity&resultsPerPage=2000",
    "keywordSearch=dahua&resultsPerPage=2000",
]
_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _cve_bajar_json(url):
    r = requests.get(url, timeout=120, headers={"User-Agent": "dahua-auditor"})
    r.raise_for_status()
    return r.json()


def _cve_cvss(metricas):
    for clave in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metricas.get(clave) or []:
            datos = m.get("cvssData") or {}
            if "baseScore" in datos:
                return datos["baseScore"]
    return None


def _cve_productos(cve):
    """Modelos afectados (firmware o hardware) con sus límites de versión."""
    productos = []
    for conf in cve.get("configurations") or []:
        for nodo in conf.get("nodes") or []:
            for m in nodo.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                partes = m["criteria"].split(":")
                if len(partes) < 6 or "dahua" not in partes[3]:
                    continue
                if partes[2] == "a":  # software de PC (DSS, SmartPSS...), no equipos
                    continue
                modelo = partes[4].replace("\\/", "/").replace("_firmware", "")
                version = partes[5] if partes[5] not in ("*", "-") else None
                productos.append({
                    "modelo": modelo,
                    "version": version,
                    "hasta_excl": m.get("versionEndExcluding"),
                    "hasta_incl": m.get("versionEndIncluding"),
                    "desde": m.get("versionStartIncluding"),
                })
    # Sin duplicados (hardware y firmware del mismo modelo suelen venir los dos).
    vistos, unicos = set(), []
    for p in productos:
        clave = tuple(sorted(p.items()))
        if clave not in vistos:
            vistos.add(clave)
            unicos.append(p)
    return unicos

def actualizar_base_cve(ruta=None, avisar=print):
    """Descarga de NVD y CISA KEV las vulnerabilidades con equipos Dahua y las
    guarda en cve_dahua.json (por defecto, junto al programa). Devuelve
    (cantidad, explotadas). Lo usan la opción 8 del menú y
    tools\\actualizar_cve.py."""
    global _BASE_CVE
    ruta = ruta or os.path.join(_carpeta_datos_portable() if _modo_portable()
                                else _carpeta_programa(), "cve_dahua.json")
    cves = {}
    for n, consulta in enumerate(_CONSULTAS_NVD, 1):
        avisar(f"[i] Descargando de NVD ({n}/{len(_CONSULTAS_NVD)})...")
        for item in _cve_bajar_json(f"{_NVD_API}?{consulta}").get("vulnerabilities") or []:
            cves[item["cve"]["id"]] = item["cve"]
        time.sleep(6)  # límite de la API pública de NVD sin clave
    avisar("[i] Descargando el catálogo de vulnerabilidades explotadas de CISA...")
    kev = {v["cveID"] for v in _cve_bajar_json(_KEV_URL).get("vulnerabilities") or []}

    salida = []
    for id_cve, cve in sorted(cves.items()):
        productos = _cve_productos(cve)
        if not productos:
            continue
        descripcion = next((d["value"] for d in cve.get("descriptions") or []
                            if d.get("lang") == "en"), "")
        salida.append({"cve": id_cve, "publicado": (cve.get("published") or "")[:10],
                       "cvss": _cve_cvss(cve.get("metrics") or {}), "kev": id_cve in kev,
                       "resumen": descripcion[:240], "productos": productos})
    if not salida:
        raise RuntimeError("NVD no devolvió ninguna vulnerabilidad de Dahua; se conserva la lista actual")
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump({"generado": date.today().isoformat(), "fuentes": ["NVD", "CISA KEV"],
                   "vulnerabilidades": salida}, f, ensure_ascii=False, indent=1)
    try:
        _CVE_DE_ESTA_SESION.add(_sha256_archivo(ruta))   # la bajó este programa
    except OSError:
        pass
    _BASE_CVE = None  # que la próxima auditoría lea la lista nueva
    return len(salida), sum(v["kev"] for v in salida)


def fecha_base_cve():
    """Fecha en que se generó la lista de CVE en uso, o None si no hay. La de la lista
    que de verdad se usa (mismas carpetas, mismo orden y mismo control que
    _cargar_base_cve), no la de otra."""
    _cargar_base_cve()
    return _CVE_EN_USO.get("generado")


# ---------------------------------------------------------------------------
# Reputación de IPs (OSINT): AbuseIPDB y GreyNoise Community. Solo se consultan
# la IP pública del equipo auditado y las IPs de internet de su propio registro
# (logins fallidos y correctos), nunca listas ni barridos. Las claves van en el
# config.json del usuario; sin claves, esta parte se salta sin error.
# ---------------------------------------------------------------------------
_CACHE_REPUTACION = {}
_MAX_IPS_REPUTACION = 10      # por equipo: las cuentas gratuitas tienen cupo diario
_UMBRAL_ABUSO = 25            # % de confianza de AbuseIPDB a partir del que se avisa


def _claves_osint():
    """Claves de AbuseIPDB y GreyNoise. Van cifradas con DPAPI en config.json (solo
    este usuario de Windows las puede leer); una clave vieja en claro se cifra al
    leerla."""
    import avisos  # proteger/desproteger (DPAPI), lo mismo que el token de Telegram
    cfg = _leer_config_usuario()
    claves, migrar = {}, False
    for k in ("abuseipdb", "greynoise"):
        guardada = str(cfg.get(f"clave_{k}") or "").strip()
        if guardada and not guardada.startswith(("dpapi:", "plano:")):
            cfg[f"clave_{k}"] = avisos.proteger(guardada)
            migrar = migrar or cfg[f"clave_{k}"].startswith("dpapi:")
        claves[k] = avisos.desproteger(guardada).strip()
    if migrar:
        _guardar_config_usuario(cfg)
    return claves


def reputacion_ip(ip, claves=None, espera=8.0):
    """Lo que dicen AbuseIPDB y GreyNoise de una IP pública. Devuelve un dict
    (país, operador, % de abuso, reportes, clasificación de GreyNoise...) o
    None si no hay claves configuradas o la IP no es de internet."""
    claves = claves if claves is not None else _claves_osint()
    if not any(claves.values()):
        return None
    try:
        if not ipaddress.ip_address(str(ip).strip()).is_global:
            return None
    except ValueError:
        return None
    ip = str(ip).strip()
    if ip in _CACHE_REPUTACION:
        return _CACHE_REPUTACION[ip]
    r = {"ip": ip}
    if claves.get("abuseipdb"):
        try:
            resp = requests.get("https://api.abuseipdb.com/api/v2/check",
                                params={"ipAddress": ip, "maxAgeInDays": 90},
                                headers={"Key": claves["abuseipdb"], "Accept": "application/json"},
                                timeout=espera)
            if resp.status_code == 200:
                d = (resp.json() or {}).get("data") or {}
                r.update(pais=d.get("countryCode") or "", operador=d.get("isp") or "",
                         uso=d.get("usageType") or "", abuso=d.get("abuseConfidenceScore"),
                         reportes=d.get("totalReports") or 0,
                         ultimo=str(d.get("lastReportedAt") or "")[:10], tor=bool(d.get("isTor")))
            else:
                r["error"] = f"AbuseIPDB respondió {resp.status_code}"
                log.info("AbuseIPDB %s: HTTP %s %s", ip, resp.status_code, resp.text[:200])
        except (requests.RequestException, ValueError) as ex:
            r["error"] = f"AbuseIPDB: {str(ex)[:80]}"
    if claves.get("greynoise"):
        try:
            resp = requests.get(f"https://api.greynoise.io/v3/community/{ip}",
                                headers={"key": claves["greynoise"], "Accept": "application/json"},
                                timeout=espera)
            if resp.status_code == 200:
                g = resp.json() or {}
                r["gn_clase"] = "riot" if g.get("riot") else (g.get("classification") or "")
                r["gn_nombre"] = g.get("name") or ""
                r["gn_visto"] = g.get("last_seen") or ""
            elif resp.status_code == 404:
                r["gn_clase"] = "no_visto"
            else:
                log.info("GreyNoise %s: HTTP %s %s", ip, resp.status_code, resp.text[:200])
        except (requests.RequestException, ValueError) as ex:
            log.info("GreyNoise %s: %s", ip, ex)
    _CACHE_REPUTACION[ip] = r
    return r


def _es_maliciosa(r):
    return bool(r) and ((r.get("abuso") or 0) >= _UMBRAL_ABUSO or r.get("gn_clase") == "malicious"
                        or r.get("tor"))


def _texto_reputacion(r):
    """'1.2.3.4 (CN, China Telecom): AbuseIPDB 100 % (154 reportes, último
    2026-11-09); GreyNoise: escáner malicioso'."""
    donde = ", ".join(x for x in (r.get("pais"), r.get("operador")) if x)
    partes = []
    if "abuso" in r:
        if r.get("reportes"):
            partes.append(f"AbuseIPDB {r['abuso']} % ({r['reportes']} reportes"
                          + (f", último {r['ultimo']}" if r.get("ultimo") else "") + ")")
        else:
            partes.append("AbuseIPDB sin reportes")
    if r.get("tor"):
        partes.append("nodo de salida Tor")
    clases = {"malicious": "escáner malicioso", "benign": "escáner conocido inofensivo",
              "unknown": "escanea internet (sin clasificar)", "riot": "servicio conocido",
              "no_visto": "no se le ve escaneando internet"}
    if r.get("gn_clase"):
        partes.append("GreyNoise: " + clases.get(r["gn_clase"], r["gn_clase"])
                      + (f" ({r['gn_nombre']})" if r.get("gn_nombre") and r["gn_nombre"] != "unknown"
                         else ""))
    if r.get("error") and not partes:
        partes.append(f"sin datos ({r['error']})")
    return f"{r['ip']}" + (f" ({donde})" if donde else "") + ": " + ("; ".join(partes) or "sin datos")


def _ips_del_registro(eventos_txt):
    """IPs de internet del resumen del registro: ({ip: intentos fallidos},
    [ips con login correcto])."""
    texto = str(eventos_txt or "")
    fallidas = {}
    m = re.search(r"LOGINS FALLIDOS: \d+ \(desde ([^|]*)\)", texto)
    if m:
        for ip, n in re.findall(r"(\d{1,3}(?:\.\d{1,3}){3}) \[internet\] x(\d+)", m.group(1)):
            fallidas[ip] = fallidas.get(ip, 0) + int(n)
    # Equipos que solo anotan el bloqueo de la cuenta (no cada intento).
    m = re.search(r"CUENTAS BLOQUEADAS POR CONTRASEÑA ERRÓNEA: ([^|]*)", texto)
    if m:
        for ip in re.findall(r"(\d{1,3}(?:\.\d{1,3}){3}) \[internet\]", m.group(1)):
            fallidas[ip] = fallidas.get(ip, 0) + 1
    m = re.search(r"logins desde IPs de internet: ([^|]*)", texto)
    correctas = re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", m.group(1)) if m else []
    return fallidas, correctas


def reputacion_equipo(dev, claves=None):
    """Texto para el informe con la reputación de la IP pública del equipo y de
    las IPs de internet de su registro. None si no hay claves o nada que mirar."""
    claves = claves if claves is not None else _claves_osint()
    if not any(claves.values()):
        return None
    propia = dev.get("ip_publica")
    if not propia:
        try:
            if ipaddress.ip_address(str(dev.get("destino") or "")).is_global:
                propia = dev.get("destino")
        except ValueError:
            pass
    fallidas, correctas = _ips_del_registro(dev.get("eventos_log"))
    if not (propia or fallidas or correctas):
        return None
    partes = []
    por_ip = dev.setdefault("_reputacion_por_ip", {})  # para la tabla de inicios de sesión
    if propia:
        r = reputacion_ip(propia, claves)
        if r:
            marca = (" — REPORTADA COMO ATACANTE: algo en esa red (posiblemente el grabador) "
                     "ataca a otros equipos de internet") if _es_maliciosa(r) else ""
            partes.append("IP pública del equipo " + _texto_reputacion(r) + marca)
    vistas = 0
    for ip in correctas:
        if vistas >= _MAX_IPS_REPUTACION:
            break
        r = reputacion_ip(ip, claves)
        vistas += 1
        if r:
            por_ip[ip] = r
            partes.append("Login CORRECTO desde " + _texto_reputacion(r)
                          + (" — IP MALICIOSA" if _es_maliciosa(r) else ""))
    escaneres = []
    for ip, n in sorted(fallidas.items(), key=lambda x: -x[1]):
        if vistas >= _MAX_IPS_REPUTACION:
            partes.append(f"{len(fallidas) - len(escaneres)} IP(s) más de logins fallidos sin consultar")
            break
        r = reputacion_ip(ip, claves)
        vistas += 1
        if r:
            por_ip[ip] = r
            escaneres.append(ip)
            partes.append(f"Login fallido x{n} desde " + _texto_reputacion(r))
    return " | ".join(partes) or None


def _evaluar_reputacion(texto):
    alertas = []
    for parte in str(texto or "").split(" | "):
        if parte.startswith("IP pública del equipo") and "REPORTADA COMO ATACANTE" in parte:
            alertas.append("IP PÚBLICA REPORTADA COMO ATACANTE: " + parte.split(" — ")[0]
                           .replace("IP pública del equipo ", "")
                           + "; posible grabador infectado (botnet tipo Mirai) u otro equipo de "
                             "esa red")
        elif parte.startswith("Login CORRECTO") and "IP MALICIOSA" in parte:
            alertas.append("ACCESO DESDE IP MALICIOSA: " + parte.split(" — ")[0]
                           .replace("Login CORRECTO desde ", "")
                           + "; alguien entró al equipo desde una IP con historial de ataques")
    return " | ".join(alertas) or None


# --- Qué ve internet del equipo: Shodan InternetDB (gratis, sin clave) -------
_CACHE_SHODAN = {}


def shodan_internetdb(ip, espera=8.0):
    """Lo que Shodan tiene fichado de una IP pública (puertos, CVE, etiquetas).
    Sin clave. None si la IP no es de internet o no hubo respuesta; {} si
    Shodan no tiene nada de ella."""
    try:
        if not ipaddress.ip_address(str(ip).strip()).is_global:
            return None
    except ValueError:
        return None
    ip = str(ip).strip()
    if ip in _CACHE_SHODAN:
        return _CACHE_SHODAN[ip]
    try:
        resp = requests.get(f"https://internetdb.shodan.io/{ip}", timeout=espera)
        if resp.status_code == 404:
            datos = {}
        elif resp.status_code == 200:
            datos = resp.json() or {}
        else:
            log.info("Shodan InternetDB %s: HTTP %s", ip, resp.status_code)
            return None
    except (requests.RequestException, ValueError) as ex:
        log.info("Shodan InternetDB %s: %s", ip, ex)
        return None
    _CACHE_SHODAN[ip] = datos
    return datos


def _texto_shodan(ip, datos):
    if datos is None:
        return None
    if not datos.get("ports"):
        return f"{ip}: Shodan no la tiene fichada (no la ha visto con servicios abiertos)"
    partes = ["puertos " + ", ".join(str(p) for p in sorted(datos["ports"]))]
    if datos.get("vulns"):
        v = sorted(datos["vulns"])
        partes.append("CVE " + ", ".join(v[:8]) + (f" y {len(v) - 8} más" if len(v) > 8 else ""))
    if datos.get("tags"):
        partes.append("etiquetas " + ", ".join(datos["tags"]))
    if datos.get("hostnames"):
        partes.append("nombres " + ", ".join(datos["hostnames"][:3]))
    return f"{ip}: Shodan la tiene FICHADA con " + "; ".join(partes)


def _ip_publica_de(dev):
    propia = dev.get("ip_publica")
    if not propia:
        try:
            if ipaddress.ip_address(str(dev.get("destino") or "")).is_global:
                propia = dev.get("destino")
        except ValueError:
            pass
    return propia


def _ip_para_ubicacion(dev):
    """(ip pública, marca) del equipo para ubicarlo, o (None, False). La marca es
    False (IP del equipo), True (sin confirmar) o el texto de la marca (IP de la
    red del PC). Nunca una IP privada."""
    red_pc = str(dev.get("ip_publica_red_pc") or "").split(" ")[0]
    for ip, dudosa in ((_ip_publica_de(dev), False), (dev.get("_ip_publica_equipo"), True),
                       (dev.get("ip_publica_sin_confirmar"), True),
                       (red_pc, _MARCA_IP_RED_PC)):
        ip = str(ip or "").strip()
        if ip and _ip_es_publica(ip):
            return ip, dudosa
    return None, False


# --- IP pública de la red del PC (respaldo para equipos de la red local) -----
# Pedido 15/11/2026: al buscar en la red y auditar el XVR local, el informe no
# traía IP pública (dh-fwd no la da si el equipo no tiene P2P, y sin DDNS/UPnP el
# equipo no la conoce). Un equipo de la misma subred que el PC sale a internet,
# normalmente, por el mismo router, así que se usa la del PC, marcada como tal.
# La consulta HTTPS solo revela la IP del propio PC al servicio (no se envía
# nada del equipo ni del cliente). Se desactiva con
# "ip_publica_del_pc_por_internet": false en %LOCALAPPDATA%\DahuaAuditor\config.json.
_MARCA_IP_RED_PC = ("IP pública de la red del PC (el equipo está en la misma red local; "
                    "no verificada desde el equipo)")
_SERVICIOS_IP_PUBLICA = ("https://api.ipify.org", "https://checkip.amazonaws.com",
                         "https://icanhazip.com")
_CACHE_IP_PC = {}


def _ip_publica_del_pc(timeout=5.0):
    """IP pública con la que este PC sale a internet, o None (desactivado en
    config, sin red o respuesta rara). Se pregunta una vez por sesión."""
    if _leer_config_usuario().get("ip_publica_del_pc_por_internet", True) is False:
        return None
    if "ip" in _CACHE_IP_PC:
        return _CACHE_IP_PC["ip"]
    ip = None
    for url in _SERVICIOS_IP_PUBLICA:
        try:
            r = requests.get(url, timeout=timeout, headers={"User-Agent": "curl/8"})
            candidata = r.text.strip() if r.status_code == 200 else ""
        except Exception:
            log.debug("IP pública del PC: %s no respondió", url, exc_info=True)
            continue
        if _ip_es_publica(candidata):
            ip = candidata
            break
        log.debug("IP pública del PC: %s devolvió %r", url, candidata[:60])
    _CACHE_IP_PC["ip"] = ip
    return ip


def _misma_subred_que_pc(ip, mascara=None):
    """¿La IP (privada) del equipo está en la misma subred que este PC? Usa la
    máscara del equipo si se conoce; si no, /24."""
    try:
        dir_ip = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    if not dir_ip.is_private or dir_ip.is_loopback:
        return False
    try:
        red = ipaddress.ip_network(f"{ip}/{mascara or 24}", strict=False)
    except ValueError:
        red = ipaddress.ip_network(f"{ip}/24", strict=False)
    propia = _ip_local_hacia(str(ip))
    try:
        return bool(propia) and ipaddress.ip_address(propia) in red and propia != str(ip)
    except ValueError:
        return False


def _ip_lan_del_equipo(dev):
    for clave in ("ip_lan", "destino"):
        ip = str(dev.get(clave) or "").strip()
        try:
            if ipaddress.ip_address(ip).is_private and not ipaddress.ip_address(ip).is_loopback:
                return ip
        except ValueError:
            continue
    return None


def _completar_ip_publica_red_pc(resultados, avisar=print):
    """A los equipos de la red local del PC sin ninguna IP pública conocida les
    pone dev['ip_publica_red_pc'] = "<ip> (marca)". No toca los que ya tienen
    una (del equipo, P2P, DDNS/UPnP)."""
    for dev in resultados:
        if (_ip_publica_de(dev) or dev.get("_ip_publica_equipo") or dev.get("ip_publica_sin_confirmar")
                or dev.get("ip_publica_red_pc")):
            continue
        ip = _ip_lan_del_equipo(dev)
        if not ip or not _misma_subred_que_pc(ip, dev.get("submask")):
            continue
        ip_pc = _ip_publica_del_pc()
        if not ip_pc:
            return
        dev["ip_publica_red_pc"] = f"{ip_pc} ({_MARCA_IP_RED_PC})"
        avisar(f"[i] {ip}: sin IP pública propia; se usa la de la red del PC ({ip_pc}), "
               f"marcada como no verificada desde el equipo.")


def _agregar_ubicacion_ip(resultados, avisar=print):
    """Pone dev['ubicacion_ip'] con la base local DB-IP (la IP no sale del PC).
    Descarga la base solo si falta o es vieja; sin red, sigue sin el dato."""
    pendientes = []
    for dev in resultados:
        if dev.get("ubicacion_ip"):
            continue
        ip, dudosa = _ip_para_ubicacion(dev)
        if ip:
            pendientes.append((dev, ip, dudosa))
    if not pendientes:
        return
    try:
        ruta = _ubic.asegurar_base(avisar=avisar)
    except Exception:
        log.info("Base DB-IP no disponible", exc_info=True)
        ruta = None
    if not ruta:
        return
    for dev, ip, dudosa in pendientes:
        try:
            texto = _ubic.texto_ubicacion_ip(ip, ruta, sin_confirmar=dudosa)
        except Exception:
            log.debug("Ubicación por IP de %s falló", ip, exc_info=True)
            texto = None
        if texto:
            dev["ubicacion_ip"] = texto


def _linea_ubicacion(dev):
    """Una línea con la ubicación: la configurada en el equipo si la hay, si
    no la aproximada por IP. None si no hay ninguna."""
    partes = []
    if dev.get("ubicacion_equipo"):
        partes.append(re.sub(r"\s*\(config [^)]*\)$", "", str(dev["ubicacion_equipo"])))
    par = _ubic.par_de_texto(dev.get("coordenadas_equipo"))
    if par:
        partes.append(f"{par[0]:.6f}, {par[1]:.6f}")
    if partes:
        return " · ".join(partes)
    if dev.get("ubicacion_ip"):
        return str(dev["ubicacion_ip"])
    return None


def _evaluar_shodan(texto):
    if not texto or "FICHADA" not in texto:
        return None
    if " CVE " in texto or "con CVE" in texto:
        return ("EQUIPO FICHADO EN SHODAN CON VULNERABILIDADES: " + texto
                + " (cualquiera puede encontrarlo buscando equipos vulnerables)")
    return ("EQUIPO FICHADO EN SHODAN: " + texto
            + " (está en los buscadores de equipos expuestos que usan los atacantes)")


# --- DNS del equipo ------------------------------------------------------------
_DNS_CONOCIDOS = {
    "8.8.8.8": "Google", "8.8.4.4": "Google", "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9", "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS", "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
    "4.2.2.1": "Level3", "4.2.2.2": "Level3", "185.228.168.9": "CleanBrowsing",
    "80.58.61.250": "Movistar", "80.58.61.254": "Movistar",
    "114.114.114.114": "114DNS (China, de fábrica)", "114.114.115.115": "114DNS (China, de fábrica)",
    "223.5.5.5": "AliDNS (China)", "223.6.6.6": "AliDNS (China)", "119.29.29.29": "DNSPod (China)",
    "180.76.76.76": "Baidu (China)",
}


def _dns_del_equipo(red_txt):
    """(lista de DNS, puertas de enlace) sacados del texto de 'Red'."""
    texto = str(red_txt or "")
    dns = []
    for grupo in re.findall(r"DNS ((?:\d{1,3}(?:\.\d{1,3}){3}(?:, )?)+)", texto):
        for d in re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", grupo):
            if d not in dns:
                dns.append(d)
    puertas = re.findall(r"puerta de enlace (\d{1,3}(?:\.\d{1,3}){3})", texto)
    return dns, puertas


def revisar_dns(dev, claves=None):
    """Texto con cada DNS del equipo y de quién es. Los que no son la red
    local, ni un DNS público conocido, ni del mismo operador que la IP
    pública del equipo salen como DESCONOCIDO (o MALICIOSO si AbuseIPDB lo
    tiene reportado)."""
    dns, puertas = _dns_del_equipo(dev.get("red_estado"))
    if not dns:
        return None
    claves = claves if claves is not None else _claves_osint()
    operador_propio = ""
    propia = _ip_publica_de(dev)
    if propia and any(claves.values()):
        r = reputacion_ip(propia, claves)
        operador_propio = (r or {}).get("operador", "")
    partes = []
    for d in dns:
        try:
            privada = not ipaddress.ip_address(d).is_global
        except ValueError:
            continue
        if d in puertas:
            partes.append(f"{d} (el router)")
        elif privada:
            partes.append(f"{d} (red local)")
        elif d in _DNS_CONOCIDOS:
            partes.append(f"{d} ({_DNS_CONOCIDOS[d]})")
        else:
            r = reputacion_ip(d, claves) if any(claves.values()) else None
            if r and _es_maliciosa(r):
                partes.append(f"{d} (MALICIOSO: {_texto_reputacion(r).split(': ', 1)[-1]})")
            elif r and r.get("operador") and operador_propio and \
                    r["operador"].split()[0].lower() == operador_propio.split()[0].lower():
                partes.append(f"{d} (del operador, {r['operador']})")
            else:
                quien = f", {r['operador']}" if r and r.get("operador") else ""
                partes.append(f"{d} (DESCONOCIDO{quien})")
    return "DNS: " + ", ".join(partes) if partes else None


def _evaluar_dns(texto):
    if not texto:
        return None
    if "MALICIOSO" in texto:
        return ("DNS MALICIOSO: " + texto + "; el equipo pregunta las direcciones a un servidor "
                "con historial de ataques (puede desviar sus conexiones o actualizaciones)")
    if "DESCONOCIDO" in texto:
        return ("DNS NO HABITUAL: " + texto + "; confirmar que es del operador o del cliente "
                "(un DNS cambiado es una técnica típica para desviar las conexiones del equipo)")
    return None


# --- CCTV en la misma red que PCs / impresoras / NAS -------------------------
_PUERTOS_OFICINA = {445: "PC o servidor Windows", 3389: "escritorio remoto",
                    9100: "impresora", 548: "Mac o NAS", 631: "impresora"}
_CACHE_RED_OFICINA = {}


def _ip_local_hacia(ip):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((ip, 9))
            return s.getsockname()[0]
    except OSError:
        return None


def revisar_aislamiento(ip, espera=0.4):
    """Si este PC está en la misma red (/24) que el grabador, mira qué otros
    equipos de oficina responden en ella (compartir archivos, escritorio
    remoto, impresoras, NAS). Devuelve texto o None si no se puede mirar."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    return None


def _evaluar_aislamiento(texto):
    if texto and "COMPARTIDA" in texto:
        return ("CCTV SIN AISLAR DE LA RED DE OFICINA: " + texto + " (quien entre por una "
                "cámara llega a esos equipos, y al revés)")
    return None


# Alertas que son una puerta de entrada al grabador desde fuera: junto con
# "CCTV SIN AISLAR", dan un camino hasta los PCs del cliente.
_PUERTAS_DE_ENTRADA = (
    ("TÚNEL P2P SIN CONTRASEÑA", "P2P sin contraseña"),
    ("CÁMARA CON P2P SIN CONTRASEÑA", "cámara con P2P sin contraseña"),
    ("CÁMARAS CON P2P PROPIO", "cámaras con P2P propio"),
    ("PUERTO CRÍTICO EXPUESTO", "puerto crítico expuesto"),
    ("PUERTOS ABIERTOS EN INTERNET", "puertos abiertos en internet"),
    ("LOGIN DEL EQUIPO ABIERTO EN INTERNET", "login del equipo abierto en internet"),
    ("LOGIN DE CÁMARAS ABIERTO EN INTERNET", "login de cámaras abierto en internet"),
    ("EXPUESTO DIRECTAMENTE", "IP pública sin VPN"),
    ("CÁMARAS CONECTADAS POR INTERNET", "cámaras conectadas por internet"),
    ("VULNERABILIDADES CONOCIDAS EN EL FIRMWARE", "vulnerabilidades conocidas (CVE)"),
    ("POSIBLES VULNERABILIDADES CONOCIDAS", "posibles vulnerabilidades (CVE)"),
    ("EQUIPO FICHADO EN SHODAN", "fichado en Shodan"),
    ("CREDENCIALES", "contraseña débil o de fábrica"),
)


def _evaluar_camino_a_oficina(alertas, dev):
    """CCTV en la red de oficina + una puerta de entrada al grabador (P2P, puerto
    expuesto, CVE...): se dice claro que por el grabador se puede llegar a los PCs
    y servidores del cliente, que es lo que de verdad le importa.
    Si la única puerta es el P2P normal (con contraseña; casi todos los equipos se
    auditan así), el aviso sale igual pero como riesgo medio: si no, todos los
    equipos en la red de oficina salían en ALTO y el ALTO dejaba de distinguir
    lo urgente (decidido 20/11/2026)."""
    if not any(a.startswith("CCTV SIN AISLAR") for a in alertas):
        return None
    puertas = [nombre for prefijo, nombre in _PUERTAS_DE_ENTRADA
               if any(prefijo in a and _es_puerta_desde_fuera(a) for a in alertas)]
    if puertas:
        return ("CAMINO HASTA LOS PCS DE LA OFICINA: el grabador comparte red con los equipos "
                f"de oficina y además tiene una puerta de entrada ({', '.join(puertas)}); quien "
                "entre al grabador por ahí puede llegar a los PCs y servidores del cliente")
    if str(dev.get('destino', '')).startswith('P2P'):  # se auditó por P2P: lo tiene encendido
        return ("CAMINO HASTA LOS PCS POR P2P: el grabador comparte red con los equipos de "
                "oficina y tiene el P2P activo, una puerta remota que solo depende de la "
                "contraseña del equipo y de la nube del fabricante; si alguien entra por ahí, "
                "puede llegar a los PCs y servidores del cliente (conviene separar la red)")
    return None


# --- Puntuación de seguridad ------------------------------------------------
def puntuacion_seguridad(alertas):
    """0-100: se resta 15 por cada tipo de problema grave y 5 por cada leve
    (cada categoría cuenta una vez, aunque salga en varios canales)."""
    graves, leves = set(), set()
    for a in alertas or []:
        cat = _categoria_alerta(a)
        (graves if _es_alerta_grave(a) else leves).add(cat)
    leves -= graves
    return max(0, 100 - 15 * len(graves) - 5 * len(leves))


def _texto_puntuacion(dev):
    if dev.get("puntuacion") is None:
        return ""
    antes = dev.get("puntuacion_anterior")
    return f"{dev['puntuacion']}/100" + (f" (antes {antes})" if antes is not None else "")


def _normalizar_modelo(modelo):
    m = str(modelo or "").lower().strip()
    m = re.sub(r"^dh[-_]", "", m)
    return re.sub(r"[-/_\s]", "", m)


def _patron_modelo(modelo_cpe):
    """'xvr5x16' -> regex que acepta 'xvr5116...'; una 'x' junto a un dígito u
    otra 'x' es comodín, el resto se compara literal (sin guiones)."""
    m = re.sub(r"^dh[-_]", "", modelo_cpe.lower())
    partes = []
    for i, ch in enumerate(m):
        if ch in "-/_ ":
            continue
        vecinos = (m[i - 1] if i else "") + (m[i + 1] if i + 1 < len(m) else "")
        if ch == "x" and any(c.isdigit() or c == "x" for c in vecinos):
            partes.append(r"\w")
        else:
            partes.append(re.escape(ch))
    return re.compile("".join(partes)) if partes else None


def _familia_cpe(modelo_cpe):
    """'xvr-5x04' -> 'XVR-5x04' si el modelo de NVD es una familia (lleva
    comodines), o None si es un modelo concreto. Visto real 26/11/2026: NVD da
    la versión que corrige para toda la familia XVR 5x04, pero para el
    XVR5104H-X1 (descatalogado) Dahua no la publicó."""
    m = str(modelo_cpe or "")
    comodin = any(ch.lower() == "x" and any(c.isdigit() or c.lower() == "x"
                                            for c in m[max(i - 1, 0):i] + m[i + 1:i + 2])
                  for i, ch in enumerate(m))
    if not comodin:
        return None
    m = re.sub(r"^dh[-_]", "", m, flags=re.I).upper()
    return re.sub(r"(?<=[\dX])X|X(?=[\dX])", "x", m)


def _fecha_build(firmware_txt):
    m = re.search(r"build (\d{4})-(\d{2})-(\d{2})", str(firmware_txt or ""))
    try:
        return date(int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None
    except ValueError:
        return None


def _fecha_de_limite(texto, incluido=False):
    """Fecha de un límite de NVD: '….r.240312', '….r.20150311', '2022-04',
    '2019-08-18' o '2021-7'. Un mes suelto vale su primer día (excluido) o
    su último (incluido)."""
    t = str(texto or "").lower()
    m = re.search(r"\.r\.(\d{6}|\d{8})\b", t)
    try:
        if m:
            s = m.group(1)
            return date(2000 + int(s[:2]), int(s[2:4]), int(s[4:6])) if len(s) == 6 \
                else date(int(s[:4]), int(s[4:6]), int(s[6:8]))
        m = re.fullmatch(r"(\d{4})-(\d{1,2})(?:-(\d{1,2}))?", t)
        if m:
            anio, mes = int(m.group(1)), int(m.group(2))
            if m.group(3):
                return date(anio, mes, int(m.group(3)))
            return date(anio, mes, 28) if incluido else date(anio, mes, 1)
    except ValueError:
        return None
    return None


def _estado_cve_producto(producto, build, publicado):
    """'afectado', 'posible' o None para un equipo con esa fecha de build."""
    if producto.get("version"):
        limite = _fecha_de_limite(producto["version"], incluido=True)
        if build and limite:
            return "afectado" if build <= limite else None
        return "posible"
    tope = producto.get("hasta_excl") or producto.get("hasta_incl")
    if tope:
        limite = _fecha_de_limite(tope, incluido=bool(producto.get("hasta_incl")))
        desde = _fecha_de_limite(producto.get("desde")) if producto.get("desde") else None
        if build and limite:
            if desde and build < desde:
                return None
            fuera = build >= limite if producto.get("hasta_excl") else build > limite
            return None if fuera else "afectado"
        return "posible"
    # "Todas las versiones": solo si el firmware es anterior a la publicación.
    pub = _fecha_de_limite(publicado)
    if build and pub:
        return "posible" if build < pub else None
    return "posible"


def _version_que_corrige(producto):
    """Versión de firmware que corrige el fallo según NVD, legible y sin paréntesis
    (va dentro del texto del CVE): '4.001.0000000.1.r.210710' -> '4.001.0000000.1.R
    de 2021-07-10'. None si NVD no la da (solo fecha o 'todas las versiones')."""
    if producto.get("hasta_excl"):
        tope, prefijo = str(producto["hasta_excl"]), ""
    elif producto.get("hasta_incl"):
        tope, prefijo = str(producto["hasta_incl"]), "posterior a "
    else:
        return None
    if not re.match(r"\d+\.\d+", tope):  # solo una fecha ('2022-04'): no es una versión
        return None
    fecha = _fecha_de_limite(tope)
    version = re.sub(r"\.r\.\d{6,8}$", ".R", tope, flags=re.I).upper()
    return prefijo + version + (f" de {fecha:%Y-%m-%d}" if fecha else "")


def vulnerabilidades_de(modelo, firmware_txt, base=None):
    """CVE que afectan (o pueden afectar) a un modelo con ese firmware.
    Devuelve una lista de dicts {cve, cvss, kev, estado}, lo más grave primero."""
    base = _cargar_base_cve() if base is None else base
    norm = _normalizar_modelo(modelo)
    if not norm or not base:
        return []
    build = _fecha_build(firmware_txt)
    hallados = {}
    for v in base:
        for p in v.get("productos") or []:
            patron = p.get("_patron") or _patron_modelo(p.get("modelo") or "")
            if not patron or not patron.match(norm):
                continue
            estado = _estado_cve_producto(p, build, v.get("publicado"))
            if estado and (hallados.get(v["cve"], {}).get("estado") != "afectado"):
                hallados[v["cve"]] = {"cve": v["cve"], "cvss": v.get("cvss"),
                                      "kev": v.get("kev"), "estado": estado,
                                      "corrige": _version_que_corrige(p),
                                      "familia": _familia_cpe(p.get("modelo"))}
    orden = {"afectado": 0, "posible": 1}
    return sorted(hallados.values(), key=lambda h: (not h["kev"], orden[h["estado"]],
                                                    -(h["cvss"] or 0), h["cve"]))


def _texto_cves(hallados):
    partes = []
    for h in hallados:
        datos = [f"CVSS {h['cvss']}"] if h.get("cvss") is not None else []
        if h.get("kev"):
            datos.append("EXPLOTADA ACTIVAMENTE")
        if h["estado"] == "posible":
            datos.insert(0, "posible")
        if h.get("corrige"):
            datos.append(f"corregido en {h['corrige']}"
                         + (f" para la familia {h['familia']}" if h.get("familia") else ""))
        partes.append(f"{h['cve']} ({', '.join(datos)})" if datos else h["cve"])
    return ", ".join(partes)


def _tiene_usuarios_no_admin(dev):
    txt = str(dev.get("usuarios_detalle") or "")
    grupos = re.findall(r"[^,:]+? \(([^)]+)\)", txt.split(":", 1)[1]) if ":" in txt else []
    return any("admin" not in g.lower() for g in grupos)


# Avisos de Dahua que NVD publica sin modelos ni versiones (sin CPE), así que el
# cruce por modelo de cve_dahua.json no puede encontrarlos. Se evalúan con lo que
# se sabe del equipo y salen siempre como "posible".
_AVISOS_SIN_CPE = (
    {
        "cve": "CVE-2025-31702", "cvss": 6.8,
        # NVD (15/10/2025): un usuario normal puede leer datos de administrador y
        # cambiar su contraseña; "los equipos con solo cuentas admin no están
        # afectados". Fecha de corte (~mediados de 2025) sin confirmar en el aviso.
        "aplica": lambda dev: ((_fecha_build(dev.get("firmware")) or date.max) < date(2025, 7, 1)
                               and _tiene_usuarios_no_admin(dev)),
        "nota": "un usuario normal podría cambiar la clave del administrador; aplica porque "
                "hay cuentas no administradoras y el firmware es anterior a mediados de 2025",
    },
)


def resumen_vulnerabilidades(dev):
    """Texto para el informe: grabador y cámaras IP con CVE conocidos."""
    base = _cargar_base_cve()
    if not base:
        return "No disponible (falta cve_dahua.json; generarlo con tools\\actualizar_cve.py)"
    lineas = []
    modelo = str(dev.get("modelo") or "").split(",")[0].strip()
    if modelo and modelo not in ("Dahua Genérico", "Dahua P2P"):
        if _fecha_build(dev.get("firmware")) is None:
            lineas.append(f"Equipo {modelo}: no se pudo comprobar (no se leyó la fecha del firmware)")
        else:
            hallados = vulnerabilidades_de(modelo, dev.get("firmware"), base)
            lineas.append(f"Equipo {modelo}: " + (_texto_cves(hallados) if hallados
                                                  else "ninguna conocida para este firmware"))
            for aviso in _AVISOS_SIN_CPE:
                try:
                    if aviso["aplica"](dev):
                        lineas.append(f"Equipo {modelo}: {aviso['cve']} (posible, CVSS "
                                      f"{aviso['cvss']}: {aviso['nota']})")
                except Exception:
                    log.debug("Aviso %s no evaluable", aviso["cve"], exc_info=True)
    sin_hallazgos = sin_firmware = 0
    for linea in str(dev.get("camaras_ip") or "").split("\n"):
        canal = re.match(r"\s*(Canal \d+)", linea)
        m_mod = re.search(r"Modelo ([^|]+?)\s*(?:\||$)", linea)
        if not canal or not m_mod or m_mod.group(1).strip() in ("—", ""):
            continue
        # Visto real por relay: a veces la lista de cámaras llega sin firmware
        # ("FW —") y todas salían como "posiblemente vulnerables". Sin la fecha
        # del firmware no hay con qué comparar: se cuenta aparte.
        if _fecha_build(linea) is None:
            sin_firmware += 1
            continue
        hallados = vulnerabilidades_de(m_mod.group(1).strip(), linea, base)
        if hallados:
            lineas.append(f"{canal.group(1)} ({m_mod.group(1).strip()}): {_texto_cves(hallados)}")
        else:
            sin_hallazgos += 1
    if sin_hallazgos:
        lineas.append(f"{sin_hallazgos} cámara(s) IP sin vulnerabilidades conocidas para su firmware")
    if sin_firmware:
        lineas.append(f"{sin_firmware} cámara(s) IP sin comprobar (no se leyó su firmware)")
    if not lineas:
        return None
    return " | ".join(lineas)


def _texto_actualizar_a(vulnerabilidades_txt):
    """'; actualizar a X o posterior' con la versión más nueva que pide NVD para los
    CVE confirmados del propio equipo (las cámaras llevan la suya en el detalle). Si
    para alguno NVD no da versión: 'consultar con Dahua', sin inventarla."""
    linea = next((l for l in str(vulnerabilidades_txt).split(" | ") if l.startswith("Equipo ")), "")
    confirmados = re.findall(r"(CVE-\d+-\d+) \((?!posible)([^)]*)\)", linea)
    if not confirmados:
        return ("; actualizar las cámaras indicadas (versión de cada una en el detalle)"
                if re.search(r"CVE-\d+-\d+ \((?!posible)", str(vulnerabilidades_txt)) else "")
    versiones, sin_version = [], []
    for cve, datos in confirmados:
        m = re.search(r"corregido en ((?:posterior a )?([^,]+?) de (\d{4}-\d{2}-\d{2}))"
                      r"(?: para la familia ([^,]+))?", datos)
        if m:
            versiones.append((m.group(3), m.group(1), m.group(4) or ""))
        else:
            sin_version.append(cve)
    texto = ""
    if versiones:
        _, version, familia = max(versiones)
        texto = f"; actualizar a la versión {version} o posterior"
        if familia:
            # NVD la da para toda la familia: puede no existir para este modelo.
            texto += (f"; versión indicada para la familia {familia}, sin confirmar que Dahua "
                      f"la haya publicado para este modelo")
    if sin_version:
        texto += (f"; para {', '.join(sin_version)} consultar con Dahua la versión que lo "
                  "corrige")
    return texto


def _evaluar_vulnerabilidades(vulnerabilidades_txt):
    if not vulnerabilidades_txt or "CVE-" not in vulnerabilidades_txt:
        return None
    confirmadas = [m.group(0) for m in re.finditer(r"CVE-\d+-\d+ \((?!posible)[^)]*\)",
                                                   vulnerabilidades_txt)]
    posibles = re.findall(r"(CVE-\d+-\d+) \(posible", vulnerabilidades_txt)
    explotadas = "EXPLOTADA ACTIVAMENTE" in vulnerabilidades_txt
    if confirmadas:
        ids = sorted({c.split(" ")[0] for c in confirmadas})
        return (f"VULNERABILIDADES CONOCIDAS EN EL FIRMWARE: {', '.join(ids)}"
                + (" (alguna explotada activamente según CISA)" if explotadas else "")
                + "; el firmware es anterior a la versión que lo corrige"
                + _texto_actualizar_a(vulnerabilidades_txt))
    return (f"POSIBLES VULNERABILIDADES CONOCIDAS: {', '.join(sorted(set(posibles)))} "
            f"(no se pudo confirmar del todo que este equipo esté afectado; revisar el aviso "
            f"de Dahua)")


def _jpeg_completo(datos):
    """True si 'datos' es un JPEG entero (marcas de inicio y fin y, si hay
    Pillow, que se pueda decodificar)."""
    if not datos.startswith(b"\xff\xd8") or b"\xff\xd9" not in datos[-64:]:
        return False
    try:
        from PIL import Image
        import io
        Image.open(io.BytesIO(datos)).load()
    except ImportError:
        pass
    except Exception:
        return False
    return True


_SILENCIO = {"candado": threading.Lock(), "n": 0, "copia": None, "nul": None}


@contextlib.contextmanager
def _salida_c_silenciada():
    """Manda a NUL lo que escriban las DLL por la salida estándar de C (fd 1)
    mientras dura el bloque; lo de Python sigue igual después. Con varios
    hilos (lote en paralelo) el primero en entrar silencia y el último en
    salir restaura: si no, uno podía "restaurar" el NUL de otro y la consola
    quedaba muda."""
    with _SILENCIO["candado"]:
        if _SILENCIO["n"] == 0:
            try:
                sys.stdout.flush()
                copia = os.dup(1)
                nul = os.open(os.devnull, os.O_WRONLY)
                os.dup2(nul, 1)
                _SILENCIO["copia"], _SILENCIO["nul"] = copia, nul
            except (OSError, ValueError, AttributeError):
                _SILENCIO["copia"] = None
        _SILENCIO["n"] += 1
    try:
        yield
    finally:
        with _SILENCIO["candado"]:
            _SILENCIO["n"] -= 1
            if _SILENCIO["n"] == 0 and _SILENCIO.get("copia") is not None:
                for crt in ("ucrtbase", "msvcrt"):
                    try:
                        getattr(ctypes.cdll, crt).fflush(None)
                    except Exception:
                        pass
                os.dup2(_SILENCIO["copia"], 1)
                os.close(_SILENCIO["copia"])
                os.close(_SILENCIO["nul"])
                _SILENCIO["copia"] = None


def _capturar_imagenes_http(ip, puertos, usuario, password, num_canales, estado_camaras,
                            serial, timeout=20.0):
    """Plan B de _capturar_imagenes: imagen de cada canal por la web del equipo
    (/cgi-bin/snapshot.cgi, autenticación Digest). Prueba los puertos en orden
    y se queda con el primero que entregue una imagen. Devuelve {canal: ruta}."""
    conectados = _canales_a_revisar(estado_camaras, num_canales)
    if not conectados:
        return {}
    auth = requests.auth.HTTPDigestAuth(usuario, password)
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    nombre = re.sub(r"[^\w-]", "_", str(serial or "equipo"))
    carpeta = os.path.join(base, "DahuaAuditor", "capturas",
                           f"{nombre}_{datetime.now():%Y%m%d_%H%M%S}_web")
    rutas = {}
    for puerto in dict.fromkeys(puertos):
        fallos_seguidos = 0
        for canal in conectados:
            r = None
            # Por túnel la conexión se corta a ratos (visto real 07/11/2026,
            # 3C0000CPAZ00003: "conexión anulada" en el canal 3 y se perdían los
            # 14 restantes): se reintenta el canal y solo se abandona el puerto
            # si fallan varios canales seguidos.
            for espera in (0, 3, 6):
                if espera:
                    time.sleep(espera)
                try:
                    r = requests.get(f"http://{ip}:{puerto}/cgi-bin/snapshot.cgi",
                                     params={"channel": canal}, auth=auth, timeout=timeout,
                                     headers={"Connection": "close"})
                    break
                except requests.Timeout:
                    # El grabador tarda en traer la imagen de esa cámara (visto real
                    # 02/11/2026: cámaras por internet): se sigue con la próxima.
                    log.debug("snapshot.cgi canal %s sin respuesta a tiempo en %s:%s",
                              canal, ip, puerto)
                    break
                except requests.RequestException:
                    log.debug("snapshot.cgi canal %s: conexión cortada en %s:%s; reintento",
                              canal, ip, puerto, exc_info=True)
            if r is None:
                fallos_seguidos += 1
                if fallos_seguidos >= (3 if not rutas else 4):
                    break  # este puerto (o el túnel) ya no responde
                continue
            fallos_seguidos = 0
            if r.status_code != 200 or not _jpeg_completo(r.content):
                log.debug("snapshot.cgi canal %s en %s:%s: HTTP %s, %s bytes",
                          canal, ip, puerto, r.status_code, len(r.content))
                if r.status_code in (401, 403, 404):
                    break  # este puerto no sirve: probar el siguiente
                continue
            os.makedirs(carpeta, exist_ok=True)
            ruta = _guardar_captura_reducida(r.content, os.path.join(carpeta, f"canal_{canal:02d}.jpg"))
            if ruta:
                rutas[canal] = ruta
        if rutas:
            print(f"    [i] Imagen tomada por la web del equipo (puerto {puerto}).")
            break
    return rutas


def _guardar_captura_reducida(datos_jpeg, ruta, ancho=640):
    """Guarda la captura reducida a 'ancho' px (si Pillow está disponible; si
    no, tal cual) para que el Word no pese decenas de MB. Devuelve la ruta o
    None si no se pudo guardar."""
    try:
        from PIL import Image
        import io
        img = Image.open(io.BytesIO(datos_jpeg))
        if img.width > ancho:
            img = img.resize((ancho, round(img.height * ancho / img.width)))
        img.convert("RGB").save(ruta, "JPEG", quality=75)
        return ruta
    except ImportError:
        pass
    except Exception:
        log.debug("No se pudo reducir la captura %s", ruta, exc_info=True)
    try:
        with open(ruta, "wb") as f:
            f.write(datos_jpeg)
        return ruta
    except OSError:
        log.debug("No se pudo guardar la captura %s", ruta, exc_info=True)
        return None


def _evaluar_hora_camaras(hora_camaras_txt):
    if hora_camaras_txt and "DESHABILITADA" in hora_camaras_txt:
        return ("CÁMARAS IP SIN SINCRONIZAR LA HORA CON EL GRABADOR: pueden quedar con otra "
                "hora (visto real: una hora de diferencia), lo que resta valor a sus "
                "grabaciones como prueba")
    return None


def _combinar_resolucion(resolucion_txt, entrada):
    """Añade a cada línea 'Canal N: ...' la resolución que entrega la cámara."""
    if not resolucion_txt or not entrada:
        return resolucion_txt
    lineas = []
    for linea in str(resolucion_txt).split("\n"):
        m = re.match(r"Canal (\d+):", linea)
        real = entrada.get(int(m.group(1))) if m else None
        if real:
            mpx = _calcular_megapixeles(real)
            linea += f" | cámara entrega {real}" + (f" (≈{mpx} MPX)" if mpx else "")
        lineas.append(linea)
    return "\n".join(lineas)


def _evaluar_resolucion_sobredimensionada(resolucion_txt):
    """Canales que graban a bastante más resolución que la que entrega la
    cámara: no gana nitidez y gasta disco."""
    if not resolucion_txt:
        return None
    casos = []
    for linea in str(resolucion_txt).split("\n"):
        m = re.match(r"Canal (\d+): (\d+)x(\d+).*cámara entrega (\d+)x(\d+)", linea)
        if not m:
            continue
        grabada = int(m.group(2)) * int(m.group(3))
        real = int(m.group(4)) * int(m.group(5))
        if real and grabada > real * 1.5:
            casos.append(f"Canal {m.group(1)} (graba {m.group(2)}x{m.group(3)}, la cámara "
                         f"entrega {m.group(4)}x{m.group(5)})")
    if not casos:
        return None
    return ("GRABACIÓN A MÁS RESOLUCIÓN QUE LA CÁMARA: " + ", ".join(casos) +
            " (no gana nitidez y ocupa más disco)")


# Umbrales calibrados con 24 capturas reales de un XVR (analógicas 352x288 de
# noche y diurnas, IP 640x360): en la zona central, ninguna imagen normal bajó
# de 16 de desviación ni de 4,4 de bordes; una desenfocada simulada daba 2,1.
_IMG_OSCURA_MEDIA, _IMG_OSCURA_DESV = 25, 15
_IMG_UNIFORME_DESV = 6
_IMG_BORROSA_BORDES = 2.8


def revisar_imagen(ruta):
    """Mira la zona central de una captura (sin el texto de fecha y nombre que
    el grabador sobreimprime arriba y abajo) y devuelve el motivo si parece
    negra, tapada o desenfocada; None si se ve normal o no se puede leer."""
    try:
        from PIL import Image, ImageFilter, ImageStat
        gris = Image.open(ruta).convert("L")
    except Exception:
        log.debug("No se pudo revisar la imagen %s", ruta, exc_info=True)
        return None
    w, h = gris.size
    centro = gris.crop((int(w * .1), int(h * .15), int(w * .9), int(h * .85)))
    estad = ImageStat.Stat(centro)
    media, desv = estad.mean[0], estad.stddev[0]
    bordes = ImageStat.Stat(centro.filter(ImageFilter.FIND_EDGES)).mean[0]
    log.debug("Imagen %s: media %.0f desv %.1f bordes %.1f", os.path.basename(ruta), media, desv, bordes)
    if media < _IMG_OSCURA_MEDIA and desv < _IMG_OSCURA_DESV:
        return "negra o sin señal"
    if desv < _IMG_UNIFORME_DESV:
        return "imagen uniforme (tapada o sin señal)"
    if bordes < _IMG_BORROSA_BORDES:
        return "posiblemente desenfocada o con el cristal sucio"
    return None


def revisar_capturas(capturas):
    """Texto para el informe con el resultado de revisar todas las capturas."""
    if not capturas:
        return None
    dudosas = []
    for canal in sorted(capturas, key=int):
        motivo = revisar_imagen(capturas[canal])
        if motivo:
            dudosas.append(f"Canal {canal} ({motivo})")
    if not dudosas:
        return f"{len(capturas)} imagen(es) revisada(s): todas con imagen normal"
    return (f"{len(capturas)} imagen(es) revisada(s) | IMAGEN DUDOSA: " + ", ".join(dudosas))


def _evaluar_imagenes_dudosas(revision_txt):
    if revision_txt and "IMAGEN DUDOSA:" in revision_txt:
        detalle = revision_txt.split("IMAGEN DUDOSA: ", 1)[1]
        return (f"CÁMARAS CON IMAGEN DUDOSA: {detalle}; revisar que la cámara vea lo que "
                f"tiene que ver")
    return None


def _evaluar_camaras_contrasena_debil(credenciales_txt):
    """Cámaras IP cuya contraseña (la que el grabador usa para conectarse a
    ellas) es débil/de fábrica o la misma que la del grabador."""
    if not credenciales_txt:
        return None
    hallazgos = []
    m = re.search(r"DÉBILES O DE FÁBRICA: (.*?)(?: \| |$)", credenciales_txt)
    if m:
        hallazgos.append(f"débil o de fábrica en {m.group(1)}")
    m = re.search(r"IGUAL A LA DEL GRABADOR: (.*?)(?: \| |$)", credenciales_txt)
    if m:
        hallazgos.append(f"la misma del grabador en {m.group(1)}")
    if not hallazgos:
        return None
    return ("CÁMARAS IP CON CONTRASEÑA DÉBIL O REPETIDA: " + "; ".join(hallazgos) +
            " (quien entre en una cámara de la red puede tomar las demás)")


def _evaluar_contrasenas_camaras_visibles(credenciales_txt):
    if credenciales_txt and credenciales_txt.startswith("CONTRASEÑAS VISIBLES"):
        cuantas = credenciales_txt.split(" | ")[0].replace("CONTRASEÑAS VISIBLES en la consulta para ", "")
        return (f"CONTRASEÑAS DE CÁMARAS VISIBLES EN EL GRABADOR: {cuantas}; cualquiera "
                f"con acceso al grabador puede leerlas")
    return None


def _evaluar_firmware_camaras(camaras_ip_txt):
    """Firmware de más de _UMBRAL_FIRMWARE_ANIOS en las cámaras IP del grabador,
    con la misma regla que el firmware del propio equipo."""
    if not camaras_ip_txt:
        return None
    viejas = []
    for linea in str(camaras_ip_txt).split("\n"):
        canal = re.match(r"\s*(Canal \d+)", linea)
        m = re.search(r"FW [^|]*\(build (\d{4}-\d{2}-\d{2})\)", linea)
        if canal and m and _evaluar_firmware_antiguo(f"build {m.group(1)}"):
            viejas.append(f"{canal.group(1)} (build {m.group(1)})")
    if not viejas:
        return None
    return (f"CÁMARAS IP CON FIRMWARE ANTIGUO: {', '.join(viejas)} "
            f"(más de {_UMBRAL_FIRMWARE_ANIOS:.0f} años sin actualizar)")


def _evaluar_grabacion_detenida(grabacion_txt):
    """Canales con cámara conectada que no grabaron nada en las últimas 24 h
    (según la búsqueda de grabaciones del propio equipo)."""
    if not grabacion_txt:
        return None
    m = re.search(r"SIN GRABACIÓN EN 24 H: (.*?)(?: \| |$)", grabacion_txt)
    if not m:
        return None
    canales = re.findall(r"Canal \d+", m.group(1))
    return (f"GRABACIÓN DETENIDA EN {len(canales)} CANAL(ES): {', '.join(canales)} sin "
            f"grabar en las últimas 24 h (si graban solo por movimiento, puede ser "
            f"falta de actividad; revisar)")


def _evaluar_sobrescritura_deshabilitada(grabacion_txt):
    if grabacion_txt and "Sobrescritura al llenarse el disco: DESHABILITADA" in grabacion_txt:
        return ("SOBRESCRITURA DESHABILITADA: el equipo deja de grabar cuando se llena "
                "el disco en vez de reemplazar lo más antiguo")
    return None


# Puertos que se prueban desde fuera en la IP pública de un equipo P2P,
# además de los que el propio equipo informa y los que abrió por UPnP.
_PUERTOS_EXPOSICION_BASE = {80: "HTTP", 443: "HTTPS", 554: "RTSP", 37777: "NetSDK", 37778: "NetSDK TLS"}


def _puertos_a_probar_en_ip_publica(dev):
    puertos = dict(_PUERTOS_EXPOSICION_BASE)
    for nombre, numero in re.findall(r"([A-Za-z]+) (\d{1,5})", str(dev.get('puertos_equipo') or "")):
        puertos.setdefault(int(numero), nombre)
    upnp = str(dev.get('upnp_estado') or "")
    if upnp.startswith("UPnP Habilitado"):
        for servicio, externo in re.findall(r"(\w+) \d+->(\d+)/", upnp):
            puertos.setdefault(int(externo), f"{servicio} (UPnP)")
    return {p: n for p, n in puertos.items() if 0 < p < 65536}


# Pistas para saber qué aparato contesta en un puerto web de la IP pública:
# el grabador Dahua o el router/otro equipo del sitio.
_PISTAS_DAHUA = ("dahua", "web service", "dh-", "dhip", "imou", "lorex", "amcrest")
_PISTAS_ROUTER = ("tp-link", "tplink", "mikrotik", "routeros", "huawei", "zte", "fritz",
                  "router", "livebox", "sagemcom", "technicolor", "askey", "movistar",
                  "vodafone", "netgear", "asus", "ubiquiti", "unifi",
                  "fortigate", "fortinet", "sophos", "pfsense", "opnsense", "draytek",
                  "zyxel", "teltonika", "cisco", "linksys", "d-link", "dlink")


def _clasificar_servicio_web(textos):
    """A partir del título, cabecera Server y certificado, dice qué parece."""
    junto = " ".join(t for t in textos if t).lower()
    if any(p in junto for p in _PISTAS_DAHUA):
        return "parece el grabador Dahua"
    for pista in _PISTAS_ROUTER:
        if pista in junto:
            return f"parece un router/equipo de red ({pista})"
    return None


def _identificar_servicio_web(ip, puerto, timeout=4.0):
    """Lee la página de inicio (título y cabecera Server) y, en HTTPS, el
    certificado, para decir en el informe qué aparato contesta. Devuelve un
    texto corto o None si no se pudo leer nada útil."""
    esquema = "https" if puerto in (443, 8443) else "http"
    titulo = servidor = cert = codigo = None
    try:
        r = requests.get(f"{esquema}://{ip}:{puerto}/", timeout=timeout, verify=False,
                         allow_redirects=True, headers={"User-Agent": "Mozilla/5.0"})
        codigo = r.status_code
        servidor = r.headers.get("Server")
        m = re.search(r"<title[^>]*>(.*?)</title>", r.text[:20000], re.I | re.S)
        titulo = re.sub(r"\s+", " ", m.group(1)).strip()[:60] if m else None
        # La web 5.0 de Dahua no dice "Dahua" ni manda Server (título "WEB"),
        # pero siempre carga browserJudge.js (visto real 31/10/2026, 5004). La
        # web antigua (firmware 2016) tiene el título vacío y carga jsBase/... con
        # «?version=@WebVersion@» (visto real 12/12/2026, cámara de pruebas).
        inicio = r.text[:20000].lower()
        if not servidor and ("browserjudge.js" in inicio or "jsbase/" in inicio
                             or "@webversion@" in inicio):
            servidor = "web Dahua"
    except requests.RequestException:
        log.debug("Sin respuesta HTTP en %s:%s", ip, puerto, exc_info=True)
    if esquema == "https":
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            contexto.check_hostname = False
            contexto.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, puerto), timeout=timeout) as s:
                with contexto.wrap_socket(s) as ss:
                    der = ss.getpeercert(binary_form=True)
            sujeto = x509.load_der_x509_certificate(der).subject
            partes = [a.value for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME)
                      for a in sujeto.get_attributes_for_oid(oid)]
            cert = ", ".join(dict.fromkeys(partes))[:60] or None
        except Exception:
            log.debug("Sin certificado legible en %s:%s", ip, puerto, exc_info=True)
    if not any((titulo, servidor, cert)):
        # Contestó como web aunque no diga qué es: no es el «acepta y se calla» de
        # un proxy, así que cuenta como web abierta.
        return f"contesta como web (HTTP {codigo})" if codigo else None
    detalle = []
    if titulo:
        detalle.append(f"título '{titulo}'")
    if servidor:
        detalle.append(f"servidor '{servidor[:40]}'")
    if cert:
        detalle.append(f"certificado '{cert}'")
    clase = _clasificar_servicio_web((titulo, servidor, cert))
    # Sin '|' para no romper el formato 'abiertos | sin respuesta' del informe.
    return ((f"{clase}; " if clase else "") + ", ".join(detalle)).replace("|", "/")


# Proxies/filtros que contestan en el 80/443 en lugar del equipo: el de la red
# desde la que se audita o el de la red del cliente (visto real: un equipo en una
# red pública salía a internet por Zscaler y en su IP pública contestaba Zscaler).
_PISTAS_PROXY = ("zscaler", "netskope", "forcepoint", "websense", "bluecoat",
                 "symantec web", "fortiguard", "umbrella", "cisco ise", "squid",
                 "barracuda", "sophos web", "mcafee web gateway", "skyhigh")

# Dirección reservada para documentación (RFC 5737): nunca hay nada ahí. Si
# un puerto "conecta" contra ella, es que algo en la red de esta PC intercepta
# las conexiones salientes a ese puerto.
_IP_CONTROL = "192.0.2.1"


def _identificar_servicio_binario(ip, puerto, timeout=3.0):
    """Qué contesta un puerto abierto que no es web: el saludo que manda solo
    al conectar (SSH, FTP, Telnet...) o, si calla, lo que responde a un pedido
    HTTP. Solo lee: no envía credenciales. Devuelve un texto corto o None."""
    def leer(enviar=None):
        try:
            with socket.create_connection((ip, puerto), timeout=timeout) as s:
                if enviar:
                    s.sendall(enviar)
                s.settimeout(timeout)
                return s.recv(256)
        except OSError:
            return None
    saludo = leer()
    if saludo:
        texto = saludo.decode("latin-1", errors="replace")
        if texto.startswith("SSH-"):
            return f"SSH ({texto.strip()[:40]})"
        if saludo[0] == 0xFF:
            return "Telnet"
        if re.match(r"220[ -]", texto):
            return f"FTP/SMTP ({texto.strip()[:40]})"
        if sum(32 <= b < 127 or b in (9, 10, 13) for b in saludo) / len(saludo) > 0.9:
            return f"saluda con texto: '{texto.strip()[:40]}'"
        return (f"servicio binario, no web; saluda con {len(saludo)} bytes al conectar, "
                f"protocolo propio que suele pedir autenticación")
    respuesta = leer(b"GET / HTTP/1.0\r\n\r\n")
    if respuesta is None or not respuesta:
        return None
    if respuesta.startswith(b"HTTP/"):
        return "servidor web (sin título reconocible)"
    if respuesta.startswith(b"RTSP/"):
        return "RTSP (video)"
    return "servicio binario, no web: contesta con datos binarios"


# Puertos donde los equipos suelen tener la web cuando no está en el 80/443
# (visto real 13/11/2026, XVR 2B0000BPAZ00002: web solo en el 8080, 80 y 443
# cerrados; el usuario no la encontraba y creía el equipo brickeado).
_PUERTOS_WEB_LOCAL = (80, 8080, 81, 88, 8000, 8081, 8888, 9000, 443, 8443)


def _detectar_web_local(ip, timeout=1.5, puertos=None):
    """Puertos en los que el equipo (en red local) sirve su web. Devuelve
    (texto para el informe, puerto https o None, [(esquema, puerto)]). 'puertos': los
    que se prueban (por defecto _PUERTOS_WEB_LOCAL)."""
    import concurrent.futures
    puertos = tuple(puertos or _PUERTOS_WEB_LOCAL)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(puertos)) as ex:
        abiertos = [p for p, ok in zip(puertos,
                                       ex.map(lambda p: _abre_tcp(ip, p, timeout),
                                              puertos)) if ok]
    webs, puerto_https = [], None
    for puerto in abiertos:
        ident = _identificar_servicio_web(ip, puerto)
        if not ident and puerto not in (80, 443, 8080, 8443):
            continue  # abierto pero no es una web (p. ej. 8000 de otro servicio)
        esquema = "https" if puerto in (443, 8443) else "http"
        if esquema == "https" and puerto_https is None:
            puerto_https = puerto
        webs.append((esquema, puerto, ident))
    if not webs:
        return ("No responde ninguna web en los puertos habituales ("
                + ", ".join(map(str, puertos)) + ")"), None, []
    partes = [f"{e}://{ip}:{p}" + (f" ({i})" if i else "") for e, p, i in webs]
    texto = "Web en " + "; ".join(partes)
    if not any(p == 80 for _e, p, _i in webs) and not any(p == 443 for _e, p, _i in webs):
        texto += " (no está en el 80 ni en el 443: hay que poner el puerto en el navegador)"
    return texto, puerto_https, [(e, p) for e, p, _i in webs]


def _abre_tcp(ip, puerto, timeout):
    try:
        with socket.create_connection((ip, puerto), timeout=timeout):
            return True
    except OSError:
        return False


# Opción 13, "puertos típicos": lo que más aparece publicado en sitios con CCTV
# (cámaras/grabadores de varias marcas, routers, acceso remoto, VPN). Unos
# 100 puertos: ~20 s, en vez de horas de un escaneo completo.
_PUERTOS_TIPICOS = (
    20, 21, 22, 23, 25, 53, 81, 82, 83, 84, 85, 88, 110, 111, 135, 139, 143, 161,
    389, 445, 465, 500, 515, 548, 587, 631, 873, 993, 995, 1080, 1194, 1433, 1521,
    1723, 1883, 1900, 2000, 2020, 2049, 2222, 3000, 3306, 3389, 3478, 4000, 4443,
    4567, 5000, 5001, 5004, 5060, 5432, 5555, 5900, 5901, 6000, 6036, 7000, 7001,
    7070, 7547, 7777, 8000, 8001, 8008, 8081, 8082, 8083, 8088, 8090, 8091, 8099,
    8181, 8200, 8291, 8888, 8899, 9000, 9001, 9010, 9090, 9100, 9200, 9443, 9999,
    10000, 10001, 10443, 18600, 20000, 34567, 37779, 37780, 49152, 50000, 51820,
    55555, 60001,
)


def _probar_puertos_ip_publica(ip_publica, puertos, timeout=3.0, max_hilos=8):
    """Prueba desde esta PC, por TCP, si los puertos del equipo responden en
    su IP pública: es lo que vería cualquiera desde internet. Si la red de
    esta PC intercepta el tráfico saliente de un puerto (proxy corporativo
    tipo Zscaler), ese puerto "responde" en cualquier IP: se detecta con una
    IP de control y con la identificación del servicio, y se informa como no
    concluyente en vez de como abierto."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_hilos) as ex:
        estado = dict(zip(puertos, ex.map(lambda p: _abre_tcp(ip_publica, p, timeout), puertos)))
        abiertos_crudos = [p for p in puertos if estado[p]]
        interceptado = dict(zip(abiertos_crudos, ex.map(
            lambda p: _abre_tcp(_IP_CONTROL, p, timeout), abiertos_crudos)))
        web = [p for p in abiertos_crudos if p in (80, 443, 8080, 8443)
               or "HTTP" in str(puertos[p]).upper()]
        # Puertos pedidos a mano: se intenta identificarlos por HTTP, pero si
        # no contestan como web siguen contando como abiertos (pueden ser
        # otro servicio).
        a_identificar = web + [p for p in abiertos_crudos
                               if p not in web and puertos[p] in ("pedido", "típico")]
        identidad = dict(zip(a_identificar, ex.map(
            lambda p: _identificar_servicio_web(ip_publica, p), a_identificar)))
        # Lo que no es web y no se identificó: qué clase de servicio es (visto
        # real 31/10/2026: el 50000 de un sitio mandaba un saludo binario).
        sin_ident = [p for p in abiertos_crudos
                     if p not in web and not identidad.get(p) and not interceptado.get(p)]
        identidad.update(zip(sin_ident, ex.map(
            lambda p: _identificar_servicio_binario(ip_publica, p), sin_ident)))

    # Proxy visto en algún puerto web (visto real: Zscaler contesta en el 443 y
    # en el 80 acepta la conexión pero se queda callado).
    proxy_visto = next((x for p in web for x in _PISTAS_PROXY
                        if x in (identidad.get(p) or "").lower()), None)
    abiertos, no_concluyentes = [], []
    for p in sorted(abiertos_crudos):
        ident = identidad.get(p) or ""
        proxy = next((x for x in _PISTAS_PROXY if x in ident.lower()), None)
        if interceptado.get(p) or proxy:
            quien = f"un proxy {proxy.capitalize()}" if proxy else "un proxy o filtro"
            no_concluyentes.append(f"{p} (responde {quien}, no el equipo)")
        elif p in web and not ident:
            # Un servidor web real (el grabador o un router) contesta algo;
            # aceptar la conexión y no contestar nada es típico de un proxy.
            motivo = "acepta la conexión pero no contesta como servidor web"
            if proxy_visto:
                motivo += f"; en otro puerto responde un proxy {proxy_visto.capitalize()}"
            no_concluyentes.append(f"{p} ({motivo})")
        else:
            abiertos.append(f"{p} ({puertos[p]}" + (f": {ident}" if ident else "") + ")")
    cerrados = [str(p) for p in sorted(puertos) if not estado[p]]

    extra = ""
    if no_concluyentes:
        extra += f" | no concluyente: {', '.join(no_concluyentes)}"
    if cerrados:
        extra += f" | sin respuesta: {', '.join(cerrados)}"
    if abiertos:
        return f"ABIERTOS DESDE INTERNET en {ip_publica}: {', '.join(abiertos)}" + extra
    return f"Ningún puerto responde desde internet en {ip_publica}" + extra


# Lo que dice el informe cuando solo se probaron los puertos del equipo.
NOTA_SIN_TIPICOS = ("otros puertos de esa IP: no probados (el permiso cubre el equipo, no "
                    "toda la IP pública del cliente)")


def _probar_exposicion_publica(ip_publica, puertos, tipicos=False):
    """Para el informe: los puertos del equipo y, solo si se pide ('tipicos', con permiso
    para toda la IP pública del cliente), los ~100 típicos (visto real 31/10/2026: el
    5004 publicado solo apareció con la lista de típicos). Decisión 10/12/2026: detrás
    del router puede haber otros aparatos del cliente que el permiso no cubre, y cien
    puertos seguidos parecen un ataque. La lista larga sin respuesta va en un número."""
    puertos = dict(puertos)
    if tipicos:
        for p in _PUERTOS_TIPICOS:
            puertos.setdefault(p, "típico")
    print(f"[i] Probando desde internet {len(puertos)} puerto(s) en la IP pública "
          f"{ip_publica} (unos 15 s)...")
    texto = _probar_puertos_ip_publica(ip_publica, puertos, max_hilos=32)
    partes = []
    for parte in texto.split(" | "):
        if parte.startswith("sin respuesta: ") and parte.count(",") >= 12:
            parte = f"sin respuesta: los otros {parte.count(',') + 1} puertos probados"
        partes.append(parte)
    if not tipicos:
        partes.append(NOTA_SIN_TIPICOS)
    return " | ".join(partes)


def _evaluar_puertos_abiertos_internet(exposicion_txt):
    if exposicion_txt and exposicion_txt.startswith("ABIERTOS DESDE INTERNET"):
        detalle = exposicion_txt.split(": ", 1)[1].split(" | ")[0]
        # Si lo abierto es el propio acceso del equipo (NetSDK o su web), se
        # pueden probar contraseñas desde cualquier lugar: más grave que un
        # puerto abierto cualquiera (visto real 31/10/2026: NetSDK y web en el 5004).
        todos = [p.strip() for p in re.split(r",\s*(?=\d+ \()", detalle)]
        propios = [p for p in todos if re.search(r"NetSDK|grabador Dahua", p)]
        if propios:
            otros = [p for p in todos if p not in propios]
            return (f"LOGIN DEL EQUIPO ABIERTO EN INTERNET: {', '.join(propios)}; "
                    f"cualquiera puede intentar entrar al equipo desde internet "
                    f"probando contraseñas"
                    + (f" (además abiertos: {', '.join(otros)})" if otros else ""))
        return (f"PUERTOS ABIERTOS EN INTERNET: {detalle} responden en la IP pública "
                f"del equipo; cualquiera puede intentar conectarse")
    return None


def _evaluar_puerto_por_defecto(dev):
    """Dahua recomienda ('nice to have' #2 de su propia guía) cambiar los
    puertos HTTP/TCP de fábrica (80 y 37777) por otros, para dificultar que
    un escaneo automatizado identifique el servicio. Solo aplica a IP
    directa (HTTP o NetSDK TCP); no tiene sentido para P2P (el puerto no lo
    elige el usuario, lo maneja la nube de Dahua) ni para broadcast puro
    (todavía no hubo login)."""
    if not _verifica_puerto_por_defecto(dev):
        return None
    metodo = dev.get('metodo', '')
    puerto = dev.get('puerto')
    if not puerto or puerto in ("Cloud",) or str(puerto).strip() == "":
        return None
    try:
        puerto_num = int(puerto)
    except (TypeError, ValueError):
        return None
    if 'HTTP/CGI' in metodo and puerto_num == 80:
        return ("PUERTO POR DEFECTO SIN CAMBIAR: la interfaz web sigue en el "
                "puerto 80 de fábrica")
    if 'NetSDK' in metodo and 'TCP' in metodo and puerto_num == 37777:
        return ("PUERTO POR DEFECTO SIN CAMBIAR: el puerto NetSDK sigue en el "
                "37777 de fábrica")
    return None


# Alertas que se consideran graves para el cálculo de nivel de riesgo, sea
# cual sea la cantidad total de alertas del equipo.
_ALERTAS_GRAVES_PREFIJOS = (
    # "PUERTO CRÍTICO EXPUESTO" no va aquí: depende de desde dónde (_es_alerta_grave).
    "CREDENCIALES", "EXPUESTO DIRECTAMENTE",
    "STREAM DE VIDEO SIN AUTENTICAR", "ONVIF SIN AUTENTICACIÓN OBLIGATORIA",
    "SIN FILTRO DE ACCESO", "SIN BLOQUEO POR INTENTOS DE LOGIN FALLIDOS",
    "PUERTOS ABIERTOS EN INTERNET", "LOGIN DEL EQUIPO ABIERTO EN INTERNET", "GRABACIÓN DETENIDA",
    "SIN DISCO",
    "CÁMARAS IP CON CONTRASEÑA DÉBIL", "VULNERABILIDADES CONOCIDAS EN EL FIRMWARE",
    "INTENTOS DE ACCESO FALLIDOS", "REGISTRO DE EVENTOS BORRADO", "DISCO CON PROBLEMAS",
    "NINGUNA CÁMARA CONECTADA", "CÁMARAS PERDIDAS DESDE", "USUARIO NUEVO DESDE",
    "TÚNEL P2P SIN CONTRASEÑA", "CUENTAS CON SEÑALES DE ATAQUE", "CUENTAS SOSPECHOSAS EN USO",
    "CUENTAS ONVIF SOSPECHOSAS", "CÁMARA CON P2P SIN CONTRASEÑA",
    "LOGIN DE CÁMARAS ABIERTO EN INTERNET",
    "IP PÚBLICA REPORTADA COMO ATACANTE", "ACCESO DESDE IP MALICIOSA", "ACCESO DESDE OTRO PAÍS",
    "EQUIPO FICHADO EN SHODAN CON VULNERABILIDADES", "DNS MALICIOSO",
    "CLAVE PRIVADA DE FÁBRICA DE DSS", "CAMINO HASTA LOS PCS DE LA OFICINA",
)


def _es_alerta_grave(alerta):
    """Grave si su categoría lo es. El puerto crítico depende de desde dónde
    está abierto (decidido 26/11/2026): en internet, por el túnel P2P o sin
    saberlo, grave; Telnet/SSH, grave aunque sea solo en la red local; el
    37777/37778 abierto solo en la red local es leve, porque es lo normal en
    todo grabador Dahua (SmartPSS/DMSS entran por ahí) y ponía en ALTO a
    cualquier equipo bien configurado."""
    a = str(alerta or "")
    if a.startswith("PUERTO CRÍTICO EXPUESTO EN LA RED LOCAL"):
        m = re.search(r"PUERTO CRÍTICO EXPUESTO EN LA RED LOCAL: ([^(;]+?) abierto", a)
        abiertos = m.group(1) if m else a
        return "Telnet" in abiertos or "SSH" in abiertos or "túnel P2P" in a
    if a.startswith("PUERTO CRÍTICO EXPUESTO"):
        return True
    return any(p in a for p in _ALERTAS_GRAVES_PREFIJOS)


def _es_puerta_desde_fuera(alerta):
    """Un puerto abierto solo en la red local no es una entrada desde fuera (si
    se llega por el túnel P2P, esa puerta ya la cuenta 'TÚNEL P2P SIN CONTRASEÑA')."""
    return not str(alerta or "").startswith("PUERTO CRÍTICO EXPUESTO EN LA RED LOCAL")


def _calcular_nivel_riesgo(alertas):
    """Nivel de riesgo simple (Alto/Medio/Bajo) para poder priorizar qué
    equipos mirar primero en un fleet grande. No es un puntaje tipo CVSS
    (no pondera severidad real de CVEs). Alto solo con alguna alerta grave:
    antes 3 alertas leves también daban Alto (visto real 01/11/2026: un XVR
    bien configurado salía Alto por ONVIF, admin de fábrica y NTP)."""
    if not alertas:
        return "Bajo"
    if any(_es_alerta_grave(a) for a in alertas):
        return "Alto"
    return "Medio"


# Resultado de la última auditoría de cada equipo, para comparar corrida
# contra corrida y armar el informe consolidado. Antes se guardaba en la
# carpeta desde donde se corría el programa: con el .exe eso era
# dist\DahuaAuditor, que build.bat borra en cada compilación (se perdía el
# historial) y que además está dentro de MEGA. Ahora va a una carpeta fija del
# usuario fuera del proyecto: %LOCALAPPDATA%\DahuaAuditor.
_ARCHIVO_HISTORIAL = "historial_auditoria_dahua.json"


def _ruta_historial():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    carpeta = os.path.join(base, "DahuaAuditor")
    ruta = os.path.join(carpeta, _ARCHIVO_HISTORIAL)
    if not os.path.exists(ruta):
        # Migración única desde la ubicación vieja (carpeta actual o del programa).
        for vieja in (os.path.abspath(_ARCHIVO_HISTORIAL),
                      os.path.join(_carpeta_programa(), _ARCHIVO_HISTORIAL)):
            if os.path.exists(vieja):
                try:
                    os.makedirs(carpeta, exist_ok=True)
                    shutil.copy2(vieja, ruta)
                    log.info("Historial migrado de %s a %s", vieja, ruta)
                except OSError:
                    log.debug("No se pudo migrar el historial", exc_info=True)
                break
    return ruta


def _clave_historial(dev):
    """Identificador estable de un equipo entre corridas: se prefiere el
    número de serie (no cambia aunque cambie de IP); si no está disponible
    (ej. algunas respuestas HTTP/CGI sin S/N) se cae al destino."""
    serial = dev.get('serial')
    if serial and serial not in ("N/D", ""):
        return f"SN:{serial}"
    return f"DEST:{dev.get('destino', '')}"


def _cargar_historial(ruta=None):
    ruta = ruta or _ruta_historial()
    try:
        with open(ruta, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def _guardar_historial(historial, ruta=None):
    ruta = ruta or _ruta_historial()
    try:
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, 'w', encoding='utf-8') as f:
            json.dump(historial, f, ensure_ascii=False, indent=2)
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        print(f"[-] No se pudo guardar el historial de auditorías ({e}). "
              f"La comparación entre corridas no va a estar disponible la próxima vez.")


def _dato_real(valor):
    """True si el campo trae un dato realmente leído del equipo, y no un
    texto de "no se pudo" (No disponible, N/D, formato no reconocido...)."""
    if not isinstance(valor, str) or not valor.strip():
        return False
    return not valor.startswith(("No disponible", "N/D", "Sin datos",
                                 "Respuesta no reconocida", "No se pudo"))


def _verifica_puerto_por_defecto(dev):
    metodo = dev.get('metodo', '')
    # La opción 5 hace un login "TCP" contra 127.0.0.1 por el túnel P2P, pero
    # el puerto no lo eligió nadie para exponerlo: no aplica la alerta.
    if str(dev.get('destino', '')).startswith('P2P') or 'P2P' in metodo \
            or 'dh-fwd' in metodo or 'túnel' in metodo:
        return False
    return 'HTTP/CGI' in metodo or ('NetSDK' in metodo and 'TCP' in metodo)


# Para cada categoría de alerta (mismo prefijo que en el resto del
# programa), qué dato tiene que haber traído ESTA auditoría para que su
# ausencia signifique "resuelta". Sin esto, auditar el mismo equipo por un
# método que trae menos datos (ej. opción 3, solo broadcast, después de una
# opción 4/6 con login) marcaba como RESUELTAS alertas que simplemente no se
# volvieron a revisar (visto real en pruebas: NTP, ONVIF, usuario por
# defecto y puerto por defecto "resueltos" en un DVR que no había cambiado).
_DATO_QUE_VERIFICA_ALERTA = [
    ("CREDENCIALES", lambda d: 'alerta_credenciales' in d),
    ("PUERTO CRÍTICO EXPUESTO", lambda d: _dato_real(d.get('puertos_riesgo'))),
    ("EXPUESTO DIRECTAMENTE", lambda d: True),
    ("FIRMWARE DESACTUALIZADO",
     lambda d: bool(re.search(r"build \d{4}-\d{2}-\d{2}", str(d.get('firmware') or '')))),
    ("RELOJ DESINCRONIZADO", lambda d: _dato_real(d.get('hora_equipo'))),
    ("USUARIO ONVIF CON CONTRASEÑA", lambda d: _dato_real(d.get('usuarios_onvif'))),
    ("USUARIO POR DEFECTO PRESENTE", lambda d: _dato_real(d.get('usuarios_detalle'))),
    ("ALMACENAMIENTO EN RIESGO", lambda d: _dato_real(d.get('almacenamiento'))),
    ("SIN DISCO", lambda d: _dato_real(d.get('almacenamiento'))),
    ("SIN HTTPS", lambda d: _dato_real(d.get('https_estado'))),
    ("STREAM DE VIDEO SIN AUTENTICAR", lambda d: _dato_real(d.get('rtsp_estado'))),
    ("NTP DESHABILITADO", lambda d: _dato_real(d.get('ntp_estado'))),
    ("ONVIF SIN AUTENTICACIÓN OBLIGATORIA", lambda d: _dato_real(d.get('onvif_login_check'))),
    ("SIN FILTRO DE ACCESO", lambda d: _dato_real(d.get('access_filter'))),
    ("UPNP HABILITADO", lambda d: _dato_real(d.get('upnp_estado'))),
    ("SNMP HABILITADO", lambda d: _dato_real(d.get('snmp_estado'))),
    ("SIN BLOQUEO POR INTENTOS", lambda d: _dato_real(d.get('bloqueo_login_estado'))),
    # En P2P la alerta no aplica: una alerta vieja de ese tipo cuenta como resuelta.
    ("PUERTO POR DEFECTO SIN CAMBIAR",
     lambda d: str(d.get('destino', '')).startswith('P2P') or _verifica_puerto_por_defecto(d)),
    ("GRABACIÓN DETENIDA", lambda d: _dato_real(d.get('grabacion_estado'))),
    ("SOBRESCRITURA DESHABILITADA",
     lambda d: "abilitada" in str(d.get('grabacion_estado') or "").split("Sobrescritura")[-1]),
    ("LOGIN DEL EQUIPO ABIERTO EN INTERNET", lambda d: _dato_real(d.get('exposicion_ip_publica'))),
    ("INTENTOS DE ACCESO FALLIDOS", lambda d: _dato_real(d.get('eventos_log'))),
    ("DISCO CON PROBLEMAS", lambda d: _dato_real(d.get('salud_disco'))),
    ("NINGUNA CÁMARA CONECTADA", lambda d: _dato_real(d.get('estado_camaras'))),
    ("CÁMARA TAPADA O SIN VÍDEO AHORA", lambda d: _dato_real(d.get('alarmas_activas'))),
    ("CÁMARAS PERDIDAS DESDE", lambda d: True),
    ("CONTRASEÑAS DE USUARIOS VISIBLES", lambda d: bool(d.get('usuarios_auditoria'))),
    ("TÚNEL P2P SIN CONTRASEÑA", lambda d: bool(d.get('p2p_sin_auth'))),
    ("ENVÍO DE DATOS A DESTINOS", lambda d: _dato_real(d.get('salidas_datos'))),
    ("CUENTAS CON SEÑALES DE ATAQUE", lambda d: _dato_real(d.get('usuarios_detalle'))),
    ("CUENTAS SOSPECHOSAS EN USO", lambda d: _dato_real(d.get('usuarios_detalle'))),
    ("CUENTAS SOSPECHOSAS VISTAS EN OTROS", lambda d: _dato_real(d.get('usuarios_detalle'))),
    ("USUARIO NUEVO DESDE", lambda d: True),
    ("CERTIFICADO HTTPS DISTINTO", lambda d: True),
    ("MENOS DÍAS DE GRABACIÓN", lambda d: True),
    ("REINICIOS ANÓMALOS", lambda d: _dato_real(d.get('eventos_log'))),
    ("CONEXIONES EN BUCLE", lambda d: _dato_real(d.get('eventos_log'))),
    ("REGISTRO DE EVENTOS BORRADO", lambda d: _dato_real(d.get('eventos_log'))),
    ("TELNET HABILITADO", lambda d: _dato_real(d.get('telnet_estado'))),
    ("SSH HABILITADO", lambda d: _dato_real(d.get('sshd_estado'))),
    ("CONTRASEÑA DE CORREO/FTP GUARDADA", lambda d: _dato_real(d.get('salidas_datos'))),
    ("CAMINO HASTA LOS PCS", lambda d: _dato_real(d.get('aislamiento_red'))),
    ("VARIOS ADMINISTRADORES", lambda d: _dato_real(d.get('permisos_usuarios'))),
    ("CONSERVACIÓN", lambda d: _dato_real(d.get('retencion'))),
    ("IP PÚBLICA REPORTADA COMO ATACANTE", lambda d: _dato_real(d.get('reputacion_ips'))),
    ("ACCESO DESDE IP MALICIOSA", lambda d: _dato_real(d.get('reputacion_ips'))),
    ("ACCESO DESDE OTRO PAÍS", lambda d: _dato_real(d.get('eventos_log'))),
    ("EQUIPO FICHADO EN SHODAN", lambda d: _dato_real(d.get('shodan'))),
    ("DNS MALICIOSO", lambda d: _dato_real(d.get('dns_estado'))),
    ("DNS NO HABITUAL", lambda d: _dato_real(d.get('dns_estado'))),
    ("CCTV SIN AISLAR", lambda d: _dato_real(d.get('aislamiento_red'))),
    ("CIFRADO DÉBIL EN HTTPS", lambda d: _dato_real(d.get('https_estado'))),
    ("GRABACIÓN DE AUDIO ACTIVADA", lambda d: _dato_real(d.get('audio_grabacion'))),
    ("MARCA DE AGUA DESACTIVADA", lambda d: _dato_real(d.get('marca_agua'))),
    ("TLS ANTIGUO", lambda d: _dato_real(d.get('https_estado'))),
    ("CERTIFICADO DE FÁBRICA", lambda d: _dato_real(d.get('https_estado'))),
    # Solo se guarda si la IP es un DSS; si no hay dato es que no se escaneó
    # o el DSS dejó de responder, así que se verifica por el escaneo de HTTPS.
    ("CLAVE PRIVADA DE FÁBRICA DE DSS", lambda d: _dato_real(d.get('https_estado'))),
    ("PUERTOS ABIERTOS EN INTERNET", lambda d: _dato_real(d.get('exposicion_ip_publica'))),
    ("CÁMARAS IP CON CONTRASEÑA DÉBIL", lambda d: _dato_real(d.get('credenciales_camaras'))),
    ("CONTRASEÑAS DE CÁMARAS VISIBLES", lambda d: _dato_real(d.get('credenciales_camaras'))),
    ("CÁMARAS IP CON FIRMWARE ANTIGUO", lambda d: bool(d.get('camaras_ip'))),
    ("VULNERABILIDADES CONOCIDAS EN EL FIRMWARE", lambda d: _dato_real(d.get('vulnerabilidades'))),
    ("POSIBLES VULNERABILIDADES CONOCIDAS", lambda d: _dato_real(d.get('vulnerabilidades'))),
    ("CÁMARAS IP SIN SINCRONIZAR LA HORA",
     lambda d: "abilitada" in str(d.get('hora_camaras_estado') or "")),
    ("GRABACIÓN A MÁS RESOLUCIÓN QUE LA CÁMARA",
     lambda d: "cámara entrega" in str(d.get('resolucion_canal') or "")),
    ("CÁMARAS CON IMAGEN DUDOSA", lambda d: bool(d.get('revision_imagenes'))),
]


def _alerta_verificada_en(dev, alerta_texto):
    """Si esta auditoría de 'dev' llegó a revisar la categoría de la alerta.
    Una categoría desconocida se da por revisada (comportamiento anterior)."""
    if "CCTV SIN AISLAR" in alerta_texto:
        # Visto real 12/11/2026: la impresora estaba apagada en una corrida y la
        # alerta salió RESUELTA, y en la siguiente otra vez NUEVA. Que no se vea
        # ningún equipo no prueba nada (pueden estar apagados): solo cuenta como
        # resuelta si el equipo ya está en otra red (VLAN o subred aparte).
        actual = str(dev.get('aislamiento_red') or "")
        m = re.search(r"Red (\S+)", alerta_texto)
        return bool(actual) and not (m and f"Red {m.group(1)}" in actual)
    for prefijo, verifica in _DATO_QUE_VERIFICA_ALERTA:
        if prefijo in alerta_texto:
            return verifica(dev)
    return True


def _comparar_con_historial(resultados, historial):
    """Compara las alertas actuales de cada equipo contra las de la última
    vez que se auditó (mismo número de serie/destino) y arma un resumen de
    qué cambió, sin volver a consultar nada. Una alerta anterior que ya no
    aparece solo cuenta como RESUELTA si esta auditoría revisó ese dato; si
    no (método con menos datos), se informa como SIN VERIFICAR y se arrastra
    al historial para no perderla en la próxima comparación."""
    for dev in resultados:
        clave = _clave_historial(dev)
        registro_anterior = historial.get(clave)
        actuales = set(dev.get('alertas', []))
        dev['_alertas_arrastradas'] = []
        dev['_alertas_nuevas'] = []  # para la vigilancia programada (vigilancia.py)
        if registro_anterior is None:
            dev['cambio_historial'] = "Primera vez que se audita este equipo"
            continue
        # Se compara por categoría de alerta, no por el texto exacto: el detalle
        # cambia entre corridas (GB libres, puertos, identificación del servicio,
        # o el propio texto al mejorar el programa) y salía a la vez como NUEVA y
        # RESUELTA (visto real 26/11/2026 con 'FIRMWARE DESACTUALIZADO (build...',
        # que no lleva ':' y antes se comparaba entero).
        def _por_tipo(alertas):
            return {_categoria_alerta(a): a for a in alertas}
        tipos_act = _por_tipo(actuales)
        tipos_ant = _por_tipo(registro_anterior.get('alertas', []))
        nuevas = {tipos_act[t] for t in tipos_act if t not in tipos_ant}
        desaparecidas = {tipos_ant[t] for t in tipos_ant if t not in tipos_act}
        resueltas = {a for a in desaparecidas if _alerta_verificada_en(dev, a)}
        sin_verificar = desaparecidas - resueltas
        dev['_alertas_arrastradas'] = sorted(sin_verificar)
        dev['_alertas_nuevas'] = sorted(nuevas)
        partes = []
        if nuevas:
            partes.append("NUEVAS: " + "; ".join(sorted(nuevas)))
        if resueltas:
            partes.append("RESUELTAS: " + "; ".join(sorted(resueltas)))
        if sin_verificar:
            partes.append("SIN VERIFICAR EN ESTA AUDITORÍA (el método usado no revisa "
                          "ese dato; se mantienen de la auditoría anterior): " +
                          "; ".join(sorted(sin_verificar)))
        fecha_anterior = registro_anterior.get('fecha', 'fecha desconocida')
        dev['cambio_historial'] = (
            f"(vs. auditoría del {fecha_anterior}) " +
            (" | ".join(partes) if partes else "Sin cambios")
        )
    return resultados


def _actualizar_historial(resultados, historial):
    ahora = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    for dev in resultados:
        clave = _clave_historial(dev)
        alertas = dev.get('alertas', []) + dev.get('_alertas_arrastradas', [])
        # 'evolucion' guarda una línea por auditoría (las últimas 50) para el
        # informe consolidado; los historiales viejos no la traen y empiezan acá.
        anterior = historial.get(clave) or {}
        evolucion = list(anterior.get('evolucion') or [])
        evolucion.append({"fecha": ahora, "nivel": _calcular_nivel_riesgo(alertas),
                          "alertas": len(alertas), "puntuacion": puntuacion_seguridad(alertas)})
        historial[clave] = {
            "destino": dev.get('destino'),
            "modelo": dev.get('modelo') or anterior.get('modelo'),
            "alertas": alertas,
            "fecha": ahora,
            "evolucion": evolucion[-50:],
            # Para la opción 10 (abrir la web de una cámara del grabador).
            "camaras_ip": (dev.get('camaras_ip') if _hay_camaras_ip(dev.get('camaras_ip'))
                           else anterior.get('camaras_ip')),
            # Para el informe consolidado (opción 7): lo último conocido de cada dato.
            "datos": _datos_para_historial(dev, anterior.get('datos')),
        }
    return historial


def _datos_para_historial(dev, datos_previos=None):
    """Lo último conocido de cada dato del equipo (para el consolidado y para
    comparar con la próxima auditoría). Lo que esta vez no se pudo leer
    conserva el valor anterior."""
    datos = dict(datos_previos or {})
    datos.update({c: dev[c] for c, _t in _CAMPOS_CONSOLIDADO if not _dato_falta(dev.get(c))})
    # Las señales de compromiso no conservan el valor anterior: si esta vez se
    # leyeron los usuarios y ya no están, el equipo quedó limpio.
    if dev.get("_usuarios_lista") or dev.get("usuarios_detalle"):
        datos.update({c: dev.get(c) or "" for c in _CAMPOS_COMPROMISO})
    cmp_previo = dict(datos.get("_cmp") or {})
    cmp_previo.update({k: v for k, v in _datos_comparables(dev).items() if v is not None})
    datos["_cmp"] = cmp_previo
    # Para el inventario de activos (opción 7): lo último conocido de cada dato.
    inventario = dict(datos.get("_inventario") or {})
    camaras = _camaras_de_texto(dev.get("camaras_ip"))
    for clave, valor in (("cliente", dev.get("_cliente")), ("ubicacion", dev.get("_sitio")),
                         ("nombre", dev.get("nombre_equipo")),
                         ("tipo", dev.get("tipo_dispositivo")), ("firmware", dev.get("firmware")),
                         ("canales", dev.get("num_canales_txt") or dev.get("num_canales")),
                         ("camaras_ip", len(camaras) if camaras else None),
                         ("ip_publica", dev.get("ip_publica"))):
        if valor not in (None, "", "N/D") and not _dato_falta(valor):
            inventario[clave] = valor
    datos["_inventario"] = inventario
    return datos


def _actualizar_historial_inventario(resultados, historial):
    """Como _actualizar_historial, pero en modo Inventario: solo datos, sin
    tocar alertas ni la evolución del riesgo (no se evaluaron)."""
    ahora = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    for dev in resultados:
        clave = _clave_historial(dev)
        anterior = dict(historial.get(clave) or {})
        anterior.update({
            "destino": dev.get('destino') or anterior.get('destino'),
            "modelo": dev.get('modelo') or anterior.get('modelo'),
            "fecha_inventario": ahora,
            "camaras_ip": (dev.get('camaras_ip') if _hay_camaras_ip(dev.get('camaras_ip'))
                           else anterior.get('camaras_ip')),
            "datos": _datos_para_historial(dev, anterior.get('datos')),
        })
        anterior.setdefault("alertas", [])
        anterior.setdefault("fecha", ahora)
        historial[clave] = anterior
    return historial


def _datos_comparables(dev):
    """Datos que se comparan entre auditorías: cámaras conectadas, días de
    grabación guardados, usuarios del equipo, firmware e IP pública."""
    estado = str(dev.get("estado_camaras") or "")
    conectadas = (len(re.findall(r"Canal \d+: CONNECTED\b", estado))
                  if re.search(r"Canal \d+: \w+", estado) else None)
    m = re.match(r"Guarda (\d+) día", str(dev.get("retencion") or ""))
    usuarios_txt = str(dev.get("usuarios_detalle") or "")
    usuarios = (sorted(n.strip() for n, _g in re.findall(r"([^\s,:()]+) \(([^)]+)\)",
                                                       usuarios_txt.split(":", 1)[1]))
                if ":" in usuarios_txt and "No disponible" not in usuarios_txt else None)
    firmware = dev.get("firmware")
    return {
        "conectadas": conectadas,
        "dias": int(m.group(1)) if m else None,
        "usuarios": usuarios or None,
        "firmware": firmware if not _dato_falta(firmware) else None,
        "ip_publica": dev.get("ip_publica") or None,
        "cert_https": _huella_cert_https(dev.get("https_estado")),
    }


def _huella_cert_https(https_txt):
    """Huella del certificado HTTPS que anotó _verificar_https, o None."""
    m = re.search(r"huella ([0-9A-F]{16})\b", str(https_txt or ""))
    return m.group(1) if m else None


def _cambios_datos(dev, datos_previos):
    """Qué cambió desde la auditoría anterior, en texto ('|' entre cambios), o
    None si no hay auditoría anterior o no cambió nada."""
    previo = (datos_previos or {}).get("_cmp") or {}
    if not previo:
        return None
    ahora = _datos_comparables(dev)
    cambios = []
    a, b = previo.get("conectadas"), ahora.get("conectadas")
    if a is not None and b is not None and a != b:
        cambios.append(("MENOS CÁMARAS CONECTADAS" if b < a else "más cámaras conectadas")
                       + f": de {a} a {b}")
    a, b = previo.get("dias"), ahora.get("dias")
    if a and b is not None and b < a * 0.7:
        cambios.append(f"MENOS DÍAS DE GRABACIÓN GUARDADOS: de {a} a {b}")
    a, b = previo.get("usuarios"), ahora.get("usuarios")
    if a and any(re.search(r"\s", u) for u in a):
        a = None  # guardado con el parseo viejo del formato web ("true\ncra"): no comparable
    if a and b:
        nuevos = [u for u in b if u not in a]
        quitados = [u for u in a if u not in b]
        if nuevos:
            cambios.append(f"USUARIO NUEVO: {', '.join(nuevos)}")
        if quitados:
            cambios.append(f"usuario quitado: {', '.join(quitados)}")
    a, b = previo.get("firmware"), ahora.get("firmware")
    if a and b and a != b:
        cambios.append(f"firmware cambiado: {a} -> {b}")
    a, b = previo.get("ip_publica"), ahora.get("ip_publica")
    if a and b and a != b:
        cambios.append(f"IP pública cambiada: {a} -> {b}")
    a, b = previo.get("cert_https"), ahora.get("cert_https")
    if a and b and a != b:
        # Con firmware nuevo o tras un reseteo el equipo suele generar otro
        # certificado: eso es normal y no se marca como alerta.
        fw_a, fw_b = previo.get("firmware"), ahora.get("firmware")
        if fw_a and fw_b and fw_a != fw_b:
            cambios.append(f"certificado HTTPS cambiado (con el firmware): {a} -> {b}")
        else:
            cambios.append(f"CERTIFICADO HTTPS CAMBIADO: {a} -> {b}")
    return " | ".join(cambios) or None


def _evaluar_cambios_datos(cambios_txt):
    """Alertas por cambios preocupantes desde la última auditoría."""
    alertas = []
    for parte in str(cambios_txt or "").split(" | "):
        if parte.startswith("MENOS CÁMARAS CONECTADAS"):
            alertas.append(f"CÁMARAS PERDIDAS DESDE LA ÚLTIMA AUDITORÍA: {parte.split(': ', 1)[1]} "
                           f"conectadas")
        elif parte.startswith("USUARIO NUEVO"):
            alertas.append(f"USUARIO NUEVO DESDE LA ÚLTIMA AUDITORÍA: {parte.split(': ', 1)[1]} "
                           f"(confirmar que alguien conocido lo creó)")
        elif parte.startswith("CERTIFICADO HTTPS CAMBIADO"):
            alertas.append(f"CERTIFICADO HTTPS DISTINTO AL DE LA ÚLTIMA AUDITORÍA: "
                           f"{parte.split(': ', 1)[1]} (normal si se reseteó el equipo o se "
                           f"cambió el certificado; si no, alguien en la red podría estar "
                           f"haciéndose pasar por él)")
        elif parte.startswith("MENOS DÍAS DE GRABACIÓN GUARDADOS"):
            alertas.append(f"MENOS DÍAS DE GRABACIÓN QUE EN LA ÚLTIMA AUDITORÍA: "
                           f"{parte.split(': ', 1)[1]} (¿disco lleno, cambiado o fallando?)")
    return " | ".join(alertas) or None


# Datos de cada equipo que se suman como columnas al informe consolidado.
_CAMPOS_CONSOLIDADO = (
    ("ip_publica", "IP pública"), ("retencion", "Días guardados"),
    ("salud_disco", "Salud del disco"), ("eventos_log", "Registro de eventos"),
    ("permisos_usuarios", "Permisos"), ("ddns_estado", "DDNS"),
)


_CAMPOS_COMPROMISO = ("cuentas_sospechosas", "cuentas_en_uso", "cuentas_cruce", "p2p_sin_auth",
                      "nombre_equipo")


_PATRON_CAMARA_IP = re.compile(
    # El nombre del canal y el puerto de la cámara son opcionales en la línea. El nombre
    # puede llevar paréntesis dentro: «Canal 1 (1 CTRA. GR-DÍLAR (GIMNASIO)): IP ...»
    # (visto real 01/12/2026: esas cámaras no salían en la tabla).
    r"Canal (\d+)(?: \((.*?)\))?: IP ([\d.]+)(?::\d+)? \| Modelo (\S+) \| Serial ([A-Za-z0-9]+)")


def _hay_camaras_ip(texto):
    return bool(texto) and bool(_PATRON_CAMARA_IP.search(str(texto)))


def _camaras_de_texto(texto):
    """[(canal, nombre, ip, modelo, serial)] a partir del campo 'Cámaras IP'."""
    return [(int(c), n, ip, m, sn.upper())
            for c, n, ip, m, sn in _PATRON_CAMARA_IP.findall(str(texto or ""))]


def _categoria_alerta(alerta):
    """Etiqueta legible de la categoría de una alerta (la misma del resumen
    ejecutivo); si no es una conocida, lo que va antes de ':'."""
    for prefijo, etiqueta in _ETIQUETAS_ALERTA:
        if prefijo in alerta:
            return etiqueta
    return alerta.split(":")[0].split(" (")[0].strip().capitalize()


def _mac_de_red(tabla):
    """MAC (PhysicalAddress) de la interfaz predeterminada de la config
    "Network" o, si no se sabe cuál es, de la primera con IP. None si no hay."""
    if isinstance(tabla, list) and len(tabla) == 1:
        tabla = tabla[0]
    if not isinstance(tabla, dict):
        return None
    ifaces = [(n, i) for n, i in tabla.items() if isinstance(i, dict) and i.get("PhysicalAddress")]
    pred = tabla.get("DefaultInterface")
    ifaces.sort(key=lambda x: (x[0] != pred, not x[1].get("IPAddress")
                               or x[1].get("IPAddress") == "0.0.0.0"))
    for _n, iface in ifaces:
        mac = re.sub(r"[^0-9a-fA-F]", "", str(iface["PhysicalAddress"]))
        if len(mac) == 12 and mac.strip("0") and mac.lower() != "f" * 12:
            return ":".join(mac[i:i + 2] for i in range(0, 12, 2)).lower()
    return None


def _texto_red(tabla):
    """Resume la config "Network" de Dahua: una entrada por interfaz con IP,
    máscara, puerta de enlace, DNS y si usa DHCP, separadas por " | "."""
    if isinstance(tabla, list) and len(tabla) == 1:
        tabla = tabla[0]
    if not isinstance(tabla, dict):
        return "Sin datos de red"
    predeterminada = tabla.get("DefaultInterface")
    dns_general = tabla.get("DnsServers")
    partes = []
    for nombre, iface in tabla.items():
        if not isinstance(iface, dict) or "IPAddress" not in iface:
            continue
        ip = iface.get("IPAddress")
        if not ip or ip == "0.0.0.0" or iface.get("Valid") is False:
            continue
        datos = [f"IP {ip}"]
        if iface.get("SubnetMask"):
            datos.append(f"máscara {iface['SubnetMask']}")
        if iface.get("DefaultGateway"):
            datos.append(f"puerta de enlace {iface['DefaultGateway']}")
        dns = iface.get("DnsServers") or dns_general
        if isinstance(dns, str):
            dns = [dns]
        dns = [d for d in (dns or []) if d and d != "0.0.0.0"]
        if dns:
            datos.append("DNS " + ", ".join(dns))
        if "DhcpEnable" in iface:
            datos.append("DHCP " + ("sí" if iface["DhcpEnable"] else "no (IP fija)"))
        partes.append((nombre, ", ".join(datos)))
    if not partes:
        return "Sin interfaces con IP configurada"
    if len(partes) == 1:
        return f"{partes[0][0]}: {partes[0][1]}"
    return " | ".join(f"{n}{' (predeterminada)' if n == predeterminada else ''}: {d}"
                      for n, d in partes)


def evaluar_alertas_dispositivo(dev):
    """Junta todas las alertas de seguridad aplicables a un dispositivo ya
    consultado, a partir de datos que YA se obtuvieron (no dispara ninguna
    consulta nueva al equipo). Se llama al armar el reporte, no al momento
    de conectar, así aplica igual sin importar qué opción del menú se usó
    para obtener el dispositivo."""
    _depurar_canales_vacios(dev)
    alertas = []
    if dev.get('alerta_credenciales'):
        alertas.append(dev['alerta_credenciales'])
    alerta_puertos = _evaluar_puertos_criticos(
        dev.get('puertos_riesgo'), dev.get('_ip_puertos_riesgo') or dev.get('destino'),
        dev.get('p2p_sin_auth'))
    if alerta_puertos:
        alertas.append(alerta_puertos)
    ip_para_exposicion = dev.get('ip_lan') or dev.get('destino')
    alerta_exposicion = _evaluar_exposicion_publica(ip_para_exposicion)
    if alerta_exposicion:
        alertas.append(alerta_exposicion)
    alerta_firmware = _evaluar_firmware_antiguo(dev.get('firmware'))
    if alerta_firmware:
        alertas.append(alerta_firmware)
    alerta_reloj = _evaluar_reloj_desincronizado(dev.get('hora_equipo'), dev.get('_hora_pc'))
    if alerta_reloj:
        alertas.append(alerta_reloj)
    alerta_onvif = _evaluar_onvif_expuesto(dev.get('usuarios_onvif'))
    if alerta_onvif:
        alertas.append(alerta_onvif)
    alerta_usuario_default = _evaluar_usuario_default_presente(dev.get('usuarios_detalle'),
                                                                dev.get('clave_admin'))
    if alerta_usuario_default:
        alertas.append(alerta_usuario_default)
    alerta_almacenamiento = _evaluar_almacenamiento_riesgo(dev.get('almacenamiento'),
                                                           dev.get('grabacion_estado'))
    if alerta_almacenamiento:
        alertas.append(alerta_almacenamiento)
    alerta_sin_disco = _evaluar_sin_disco(dev)
    if alerta_sin_disco:
        alertas.append(alerta_sin_disco)
    alerta_https = _evaluar_https(dev.get('https_estado'))
    if alerta_https:
        alertas.append(alerta_https)
    alerta_rtsp_auth = _evaluar_rtsp_expuesto(dev.get('rtsp_estado'))
    if alerta_rtsp_auth:
        alertas.append(alerta_rtsp_auth)
    alerta_ntp = _evaluar_ntp_desactivado(dev.get('ntp_estado'))
    if alerta_ntp:
        alertas.append(alerta_ntp)
    alerta_onvif_sin_login = _evaluar_onvif_sin_login(dev.get('onvif_login_check'))
    if alerta_onvif_sin_login:
        alertas.append(alerta_onvif_sin_login)
    alerta_sin_filtro = _evaluar_sin_filtro_acceso(dev.get('access_filter'), bool(alerta_exposicion))
    if alerta_sin_filtro:
        alertas.append(alerta_sin_filtro)
    alerta_upnp = _evaluar_upnp_habilitado(dev.get('upnp_estado'))
    if alerta_upnp:
        alertas.append(alerta_upnp)
    alerta_snmp = _evaluar_snmp_habilitado(dev.get('snmp_estado'))
    if alerta_snmp:
        alertas.append(alerta_snmp)
    alerta_bloqueo_login = _evaluar_sin_bloqueo_login(dev.get('bloqueo_login_estado'))
    if alerta_bloqueo_login:
        alertas.append(alerta_bloqueo_login)
    alerta_puerto_defecto = _evaluar_puerto_por_defecto(dev)
    if alerta_puerto_defecto:
        alertas.append(alerta_puerto_defecto)
    for evaluar, clave in ((_evaluar_grabacion_detenida, 'grabacion_estado'),
                           (_evaluar_sobrescritura_deshabilitada, 'grabacion_estado'),
                           (_evaluar_puertos_abiertos_internet, 'exposicion_ip_publica'),
                           (_evaluar_camaras_contrasena_debil, 'credenciales_camaras'),
                           (_evaluar_contrasenas_camaras_visibles, 'credenciales_camaras'),
                           (_evaluar_firmware_camaras, 'camaras_ip'),
                           (_evaluar_vulnerabilidades, 'vulnerabilidades'),
                           (_evaluar_hora_camaras, 'hora_camaras_estado'),
                           (_evaluar_resolucion_sobredimensionada, 'resolucion_canal'),
                           (_evaluar_imagenes_dudosas, 'revision_imagenes'),
                           (_evaluar_certificado, 'https_estado'),
                           (_evaluar_certificado_dss, 'certificado_dss'),
                           (_evaluar_telnet, 'telnet_estado'),
                           (_evaluar_ssh, 'sshd_estado'),
                           (_evaluar_permisos, 'permisos_usuarios'),
                           (_evaluar_eventos_log, 'eventos_log'),
                           (lambda t: _evaluar_retencion(t, dev.get('almacenamiento')), 'retencion'),
                           (_evaluar_reputacion, 'reputacion_ips'),
                           (_evaluar_shodan, 'shodan'),
                           (_evaluar_dns, 'dns_estado'),
                           (_evaluar_aislamiento, 'aislamiento_red'),
                           (_evaluar_cifrado, 'https_estado'),
                           (_evaluar_audio, 'audio_grabacion'),
                           (_evaluar_marca_agua, 'marca_agua'),
                           (_evaluar_salud_disco, 'salud_disco'),
                           (_evaluar_reinicios_anomalos, 'eventos_log'),
                           (_evaluar_conexiones_bucle, 'eventos_log'),
                           (_evaluar_sin_camaras, 'estado_camaras'),
                           (_evaluar_alarmas_activas, 'alarmas_activas'),
                           (_evaluar_cambios_datos, 'cambios_datos'),
                           (_evaluar_claves_usuarios_visibles, 'usuarios_auditoria'),
                           (_evaluar_p2p_sin_clave, 'p2p_sin_auth'),
                           (_evaluar_salidas, 'salidas_datos'),
                           (_evaluar_claves_guardadas, 'salidas_datos'),
                           (_evaluar_cuentas_sospechosas, 'cuentas_sospechosas'),
                           (_evaluar_cuentas_en_uso, 'cuentas_en_uso'),
                           (_evaluar_registro_plataformas, 'registro_plataformas'),
                           (_evaluar_camaras_internet, 'camaras_internet'),
                           (_evaluar_mantenimiento, 'mantenimiento_estado'),
                           (_evaluar_onvif_sospechosas, 'onvif_sospechosas'),
                           (_evaluar_p2p_camaras, 'p2p_camaras'),
                           (lambda t: f"CUENTAS SOSPECHOSAS VISTAS EN OTROS EQUIPOS: {t}" if t else None,
                            'cuentas_cruce')):
        alerta = evaluar(dev.get(clave))
        if alerta:
            alertas.extend(alerta.split(" | ") if evaluar in (_evaluar_eventos_log, _evaluar_cambios_datos)
                           else [alerta])
    alertas = _anotar_tunel_p2p(_agrupar_consecuencias(_agravar_credenciales(alertas)), dev)
    alerta_camino = _evaluar_camino_a_oficina(alertas, dev)
    if alerta_camino:
        alertas.append(alerta_camino)
    try:
        alerta_pais = _evaluar_acceso_otro_pais(dev)
    except Exception:
        log.debug("Acceso desde otro país: no se pudo evaluar", exc_info=True)
        alerta_pais = None
    if alerta_pais:
        alertas.append(alerta_pais)
    # La más grave va primera (es lo primero que lee el cliente en el resumen).
    alertas.sort(key=lambda a: not a.startswith("LOGIN DEL EQUIPO ABIERTO EN INTERNET"))
    return alertas


def _agravar_credenciales(alertas):
    """Una contraseña débil es mucho peor si el equipo no bloquea los intentos
    fallidos o tiene el login a la vista desde internet: se adivina en pocos
    intentos. En ese caso la alerta de credenciales se marca URGENTE y pasa
    al principio de la lista."""
    agravantes = []
    if any("SIN BLOQUEO POR INTENTOS DE LOGIN FALLIDOS" in a for a in alertas):
        agravantes.append("no bloquea los intentos fallidos")
    if any(a.startswith(("LOGIN DEL EQUIPO ABIERTO EN INTERNET", "EXPUESTO DIRECTAMENTE"))
           for a in alertas):
        agravantes.append("tiene el login a la vista desde internet")
    if not agravantes:
        return alertas
    nuevas = []
    for a in alertas:
        if a.startswith("CREDENCIALES DÉBILES") and "URGENTE" not in a:
            a = (f"{a}; URGENTE: el equipo {' y '.join(agravantes)}, así que se puede "
                 f"adivinar en pocos intentos")
            nuevas.insert(0, a)
        else:
            nuevas.append(a)
    return nuevas


# Recomendación de corrección para cada categoría de alerta, buscada por el
# mismo prefijo que usa generar_resumen_ejecutivo para clasificarlas. Son
# sugerencias generales de buenas prácticas, no un procedimiento paso a paso
# específico de cada modelo/firmware - eso depende del equipo puntual.
_RECOMENDACIONES_POR_ALERTA = [
    ("LOGIN DE CÁMARAS ABIERTO EN INTERNET",
     "Unir las cámaras al grabador por VPN (o red privada del operador) y cerrar el reenvío de "
     "puertos; si no se puede, en el router de cada cámara dejar entrar solo la IP pública del "
     "grabador, con contraseñas fuertes y firmware al día."),
    ("CÁMARAS CONECTADAS POR INTERNET",
     "Unir las cámaras al grabador por VPN o limitar en el router de cada cámara el acceso a la "
     "IP pública del grabador."),
    ("REGISTRO AUTOMÁTICO A UNA PLATAFORMA",
     "Confirmar con el cliente o su central de alarmas si ese servidor es suyo; si no, "
     "desactivar el registro automático (Red > Registro / Plataforma) y cambiar las claves."),
    ("SERVICIOS DE DEPURACIÓN",
     "Desactivar la depuración y el registro remoto si nadie los usa, o comprobar que el "
     "servidor de registro es del cliente."),
    ("CUENTAS ONVIF SOSPECHOSAS",
     "Borrar esas cuentas en la web del equipo (Red > ONVIF > Usuarios) y cambiar la "
     "contraseña de las ONVIF que queden."),
    ("CÁMARA CON P2P SIN CONTRASEÑA",
     "Actualizar el firmware de la cámara o desactivarle el P2P (se sigue viendo por el "
     "grabador)."),
    ("CÁMARAS CON P2P PROPIO",
     "Si las cámaras se ven por el grabador, desactivar el P2P de cada cámara para dejar una "
     "sola entrada desde internet."),
    ("CREDENCIALES",
     "Cambiar la contraseña por una fuerte y única (no la de fábrica, no igual "
     "al usuario) y, si el equipo lo permite, activar el bloqueo tras intentos "
     "fallidos."),
    ("PUERTO CRÍTICO EXPUESTO",
     "Deshabilitar Telnet/SSH si no se usan, y no exponer el puerto propietario "
     "de Dahua (37777/37778) a redes no confiables; para administración remota, "
     "usar una VPN en vez de reenviar el puerto en el router."),
    ("EXPUESTO DIRECTAMENTE",
     "Evitar exponer el equipo directamente a Internet; usar una VPN o una "
     "plataforma de gestión centralizada con acceso controlado en vez de abrir "
     "puertos en el router."),
    ("FIRMWARE DESACTUALIZADO",
     "Actualizar el firmware a la última versión publicada por el fabricante y "
     "revisar sus avisos de seguridad (CVEs) para la versión instalada. Si para ese "
     "modelo ya no hay firmware nuevo (descatalogado), pedirlo al soporte de Dahua con "
     "el número de serie y, si no lo hay, no dejarlo accesible desde internet (P2P "
     "apagado, entrar por VPN) y plantear sustituirlo."),
    ("RELOJ DESINCRONIZADO",
     "Configurar NTP o ajustar manualmente la hora y zona horaria del equipo, "
     "para que los timestamps de grabaciones y logs sirvan como evidencia "
     "confiable."),
    ("ONVIF CON CONTRASEÑA",
     "Cambiar la contraseña de la cuenta ONVIF y, si no se usa integración por "
     "ese protocolo, deshabilitar el servicio ONVIF."),
    ("USUARIO POR DEFECTO PRESENTE",
     "Poner a la cuenta de fábrica (admin) una contraseña larga y única, que no se use en "
     "ningún otro equipo, y usarla solo para administrar; para el uso diario, crear cuentas "
     "propias con los permisos justos. Las demás cuentas de fábrica (888888, 666666...) "
     "borrarlas o deshabilitarlas si el equipo lo permite."),
    ("ALMACENAMIENTO EN RIESGO",
     "Revisar el disco reportado con problema: reemplazarlo si está fuera de "
     "línea, o liberar espacio/ajustar la política de retención si está casi "
     "lleno."),
    ("SIN DISCO",
     "Instalar un disco de videovigilancia compatible con el grabador (o revisar el cable "
     "y la alimentación del que tiene), formatearlo desde el propio equipo (Almacenamiento > "
     "Disco duro) y confirmar con una reproducción reciente que vuelve a grabar."),
    ("CÁMARA TAPADA O SIN VÍDEO AHORA",
     "Mirar en directo esos canales: si no hay señal, revisar el cable, la alimentación y el "
     "conector de la cámara; si está tapada, quitar lo que la cubre y comprobar que nadie la "
     "haya movido a propósito."),
    ("SIN HTTPS",
     "Habilitar HTTPS en la interfaz web del equipo, si el firmware lo soporta, "
     "para que toda la sesión viaje cifrada y no solo el login."),
    ("STREAM DE VIDEO SIN AUTENTICAR",
     "Configurar el servicio RTSP para que exija usuario y contraseña antes de "
     "entregar el stream de video."),
    ("NTP DESHABILITADO",
     "Habilitar y configurar un servidor NTP confiable (en la auditoría con correcciones o con "
     "la opción 28 del auditor, ambas con el horario de verano) para mantener el reloj "
     "del equipo sincronizado automáticamente."),
    ("ONVIF SIN AUTENTICACIÓN OBLIGATORIA",
     "Habilitar la exigencia de usuario/contraseña para el servicio ONVIF "
     "(UserGlobal.OnvifLoginCheck), o deshabilitar ONVIF si no se usa."),
    ("SIN FILTRO DE ACCESO",
     "Configurar una lista blanca de IPs permitidas (AccessFilter) en el "
     "propio equipo, sobre todo si está expuesto directamente a Internet."),
    ("UPNP HABILITADO",
     "Deshabilitar UPnP en el equipo (y en el router) para que no pueda "
     "auto-abrir puertos hacia Internet sin control ni aviso."),
    ("SNMP HABILITADO",
     "Deshabilitar SNMP si no se usa activamente para monitoreo, o limitarlo a "
     "una comunidad/versión segura y a una red de administración confiable."),
    ("SIN BLOQUEO POR INTENTOS DE LOGIN FALLIDOS",
     "Configurar un límite de intentos fallidos (LockLoginTimes) para que el "
     "equipo bloquee la cuenta temporalmente ante un posible ataque de fuerza "
     "bruta."),
    ("PUERTO POR DEFECTO SIN CAMBIAR",
     "Cambiar el puerto de fábrica (80 para HTTP, 37777 para NetSDK) por otro "
     "número entre 1025 y 65535, para dificultar que un escaneo automatizado "
     "identifique el servicio."),
    ("GRABACIÓN DETENIDA",
     "Revisar en el equipo el modo y el calendario de grabación de esos canales, "
     "el estado del disco y que la cámara envíe video; confirmar con una "
     "reproducción reciente."),
    ("SOBRESCRITURA DESHABILITADA",
     "Activar la sobrescritura (al llenarse el disco, reemplazar lo más antiguo) "
     "salvo que haya una razón legal para conservar todo."),
    ("CUENTAS CON SEÑALES DE ATAQUE",
     "Confirmar con el cliente si alguien creó esas cuentas; si no, cerrar el acceso (P2P o "
     "reenvíos), borrarlas, cambiar las claves de las demás y actualizar el firmware."),
    ("CUENTAS SOSPECHOSAS EN USO",
     "Urgente: cerrar el acceso desde internet (apagar el P2P o desconectar), borrar esas "
     "cuentas, cambiar todas las claves y actualizar el firmware; guardar el informe como evidencia."),
    ("CUENTAS SOSPECHOSAS VISTAS EN OTROS",
     "Es probable que sea la misma campaña: revisar con prioridad los demás equipos donde "
     "aparecen y cambiar las claves compartidas."),
    ("ENVÍO DE DATOS A DESTINOS",
     "Confirmar con el cliente que esos destinos (correo, FTP/NAS) son suyos; si no, "
     "desactivarlos, cambiar las contraseñas y revisar qué se envió."),
    ("TÚNEL P2P SIN CONTRASEÑA",
     "Actualizar el firmware a una versión que exija la contraseña para el P2P (después, "
     "comprobar con el Verificador que 'P2P sin clave' da 'no'). Si para ese modelo no hay "
     "firmware nuevo, desactivar el P2P (Red > P2P) y, si hace falta entrar desde fuera, "
     "hacerlo por una VPN (WireGuard o Tailscale) hacia el grabador, añadiéndolo en DMSS por "
     "su IP local; en algunos firmwares el Modo Cuenta no cierra este túnel."),
    ("CONTRASEÑAS DE USUARIOS VISIBLES",
     "Actualizar el firmware del equipo (las versiones nuevas no devuelven las claves) y "
     "cambiar las contraseñas de esos usuarios."),
    ("CÁMARAS PERDIDAS DESDE",
     "Revisar qué cámaras dejaron de estar conectadas (alimentación, cable, switch, "
     "dirección IP) y volver a conectarlas; mientras tanto esas zonas no se graban."),
    ("USUARIO NUEVO DESDE",
     "Confirmar con el cliente quién creó esa cuenta; si nadie la reconoce, borrarla, "
     "cambiar todas las contraseñas y revisar el registro de eventos."),
    ("CERTIFICADO HTTPS DISTINTO",
     "Confirmar con el cliente si se reseteó el equipo o se cambió su certificado; si "
     "no, comprobar desde otro PC y por cable que la IP llega al equipo real y revisar "
     "la red (ARP/DHCP) antes de volver a poner contraseñas."),
    ("MENOS DÍAS DE GRABACIÓN",
     "Revisar el estado y la capacidad del disco y la configuración de grabación "
     "(resolución, bitrate, grabación continua o por movimiento)."),
    ("NINGUNA CÁMARA CONECTADA",
     "Revisar si las cámaras se quitaron a propósito; si no, comprobar su alimentación, el "
     "cableado/switch y que sigan agregadas en el grabador (Cámara > Registro)."),
    ("DISCO CON PROBLEMAS",
     "Reemplazar el disco cuanto antes (y revisar la ventilación del equipo); hasta "
     "entonces, exportar las grabaciones importantes."),
    ("REINICIOS ANÓMALOS",
     "Instalar un SAI (UPS) para el grabador, el switch y el router, y revisar la "
     "instalación eléctrica; los apagones sin aviso pueden dañar el disco."),
    ("CONEXIONES EN BUCLE",
     "Revisar qué app o software (DMSS, SmartPSS, CMS, NVR remoto) usa esa cuenta y "
     "corregir su configuración; idealmente, darle una cuenta propia con permisos mínimos."),
    ("INTENTOS DE ACCESO FALLIDOS",
     "Revisar si esos intentos son de alguien conocido; si vienen de internet, cerrar el "
     "acceso desde fuera (reenvíos del router), activar el bloqueo por intentos fallidos y "
     "la lista blanca de IPs, y cambiar la contraseña si hay dudas."),
    ("REGISTRO DE EVENTOS BORRADO",
     "Confirmar con el instalador o el cliente quién borró el registro y por qué; si nadie "
     "lo hizo, cambiar todas las contraseñas y revisar la configuración del equipo."),
    ("TELNET HABILITADO",
     "Deshabilitar Telnet (Sistema > Servicios); para mantenimiento usar SSH solo cuando "
     "haga falta."),
    ("SSH HABILITADO",
     "Deshabilitar SSH (Sistema > Seguridad > Servicios del sistema) y encenderlo solo "
     "durante un mantenimiento, con una contraseña fuerte."),
    ("CONTRASEÑA DE CORREO/FTP GUARDADA",
     "Usar para el grabador una cuenta de correo/FTP propia, que solo sirva para recibir "
     "sus avisos o copias, con una contraseña que no se use en ningún otro sitio; si es "
     "la cuenta del cliente o de su dominio, cambiarla."),
    ("CAMINO HASTA LOS PCS POR P2P",
     "Separar el CCTV de la red de oficina (VLAN o switch aparte, sin acceso a los PCs). "
     "Mientras tanto, contraseña fuerte y única en el grabador, y apagar el P2P si el "
     "cliente no lo usa (o acceder por VPN)."),
    ("CAMINO HASTA LOS PCS",
     "Urgente: separar el CCTV de la red de oficina (VLAN o switch aparte, sin acceso a los "
     "PCs) y cerrar la puerta de entrada indicada (P2P, puertos del router, firmware). "
     "Mientras tanto, cambiar las contraseñas que el grabador comparta con otros equipos."),
    ("VARIOS ADMINISTRADORES",
     "Dejar una sola cuenta de administrador y crear para cada persona una cuenta de "
     "usuario con los permisos justos (ver en vivo, reproducir, etc.)."),
    ("CONSERVACIÓN SUPERIOR A 30 DÍAS",
     "Configurar el borrado automático de grabaciones a los 30 días (Almacenamiento > "
     "Tiempo de conservación) para cumplir el RGPD/LOPDGDD."),
    ("IP PÚBLICA REPORTADA COMO ATACANTE",
     "Revisar si el grabador está infectado: actualizar el firmware, cambiar todas las "
     "contraseñas, cerrar los puertos abiertos en el router y, si sigue, restablecerlo de "
     "fábrica. Comprobar también los demás equipos de esa red."),
    ("EQUIPO FICHADO EN SHODAN CON VULNERABILIDADES",
     "Urgente: cerrar en el router los puertos que Shodan ve abiertos (acceder por VPN o "
     "P2P) y actualizar el firmware. Estar en Shodan con CVE es estar en la lista de "
     "objetivos de los ataques automáticos."),
    ("EQUIPO FICHADO EN SHODAN",
     "Cerrar en el router los puertos que Shodan ve abiertos y acceder por VPN o P2P."),
    ("DNS MALICIOSO",
     "Poner como DNS el del router o uno conocido (1.1.1.1, 8.8.8.8), cambiar las "
     "contraseñas y revisar quién cambió la configuración de red (registro del equipo)."),
    ("DNS NO HABITUAL",
     "Confirmar con el cliente o el operador de quién es ese DNS; si nadie lo reconoce, "
     "poner el del router o uno conocido y revisar quién lo cambió."),
    ("CCTV SIN AISLAR",
     "Separar las cámaras y el grabador en su propia red (VLAN o switch aparte), sin "
     "acceso desde los PCs salvo el que se use para ver las cámaras."),
    ("CIFRADO DÉBIL EN HTTPS",
     "Actualizar el firmware y, si lo permite, desactivar TLS 1.0/1.1 y los cifrados "
     "antiguos en Red > HTTPS."),
    ("ACCESO DESDE OTRO PAÍS",
     "Preguntar al cliente si alguien de su equipo entró desde ese país en esas fechas. Si "
     "nadie lo reconoce, tratarlo como acceso no autorizado: cambiar las contraseñas, revisar "
     "usuarios y configuración (limpieza guiada, opción 14), cerrar el acceso desde internet y "
     "guardar el registro como prueba."),
    ("ACCESO DESDE IP MALICIOSA",
     "Tratarlo como acceso no autorizado: cambiar las contraseñas, revisar usuarios y "
     "configuración (limpieza guiada, opción 14), cerrar el acceso desde internet y "
     "guardar el registro como prueba."),
    ("GRABACIÓN DE AUDIO ACTIVADA",
     "Desactivar el audio en esos canales (opción 26 del auditor, o Cámara > Codificación > "
     "Audio) salvo que haya "
     "una justificación documentada; si se mantiene, indicarlo en el cartel y en el "
     "registro de actividades de tratamiento."),
    ("MARCA DE AGUA DESACTIVADA",
     "Activar la marca de agua en esos canales (opción 27 del auditor, o Cámara > "
     "Codificación > Marca de agua), con un texto que identifique la instalación y el "
     "equipo, para que las grabaciones exportadas se puedan verificar."),
    ("CONSERVACIÓN MUY CORTA",
     "Ampliar el disco o bajar la resolución/el bitrate de grabación para guardar al "
     "menos 7 días (y como máximo 30)."),
    ("TLS ANTIGUO",
     "Actualizar el firmware para que el HTTPS use TLS 1.2 o superior y desactivar TLS "
     "1.0/1.1 si el equipo lo permite."),
    ("CERTIFICADO DE FÁBRICA",
     "Instalar un certificado propio (o uno de la empresa) en el equipo, o acceder solo "
     "desde una red de confianza o por VPN."),
    ("CLAVE PRIVADA DE FÁBRICA DE DSS",
     "Cambiar el certificado del servidor DSS por uno propio o el de la empresa (desde la "
     "configuración de certificados de DSS) y no exponer sus puertos a internet."),
    ("LOGIN DEL EQUIPO ABIERTO EN INTERNET",
     "Urgente: quitar en el router el reenvío de ese puerto (y desactivar UPnP). "
     "Para acceso remoto usar P2P, VPN o la plataforma de gestión; mientras tanto, "
     "contraseña fuerte, bloqueo por intentos fallidos y lista blanca de IPs."),
    ("PUERTOS ABIERTOS EN INTERNET",
     "Cerrar en el router los reenvíos de esos puertos (y desactivar UPnP); para "
     "acceso remoto usar P2P, VPN o la plataforma de gestión."),
    ("CÁMARAS IP CON CONTRASEÑA DÉBIL",
     "Poner a cada cámara una contraseña fuerte y distinta de la del grabador, "
     "y actualizarla también en el grabador (Cámaras > Registro)."),
    ("CONTRASEÑAS DE CÁMARAS VISIBLES",
     "Limitar quién tiene acceso al grabador y actualizar su firmware; si la "
     "versión lo permite, usar cuentas de cámara con permisos mínimos."),
    ("VULNERABILIDADES CONOCIDAS EN EL FIRMWARE",
     "Actualizar el firmware del equipo (o de esas cámaras) a la última versión "
     "publicada por Dahua; mientras tanto, no exponerlo a internet. Detalle de "
     "cada CVE en nvd.nist.gov."),
    ("POSIBLES VULNERABILIDADES CONOCIDAS",
     "Comprobar en el aviso de Dahua (o en nvd.nist.gov) si la versión instalada "
     "está afectada y, si lo está, actualizar el firmware."),
    ("CÁMARAS CON IMAGEN DUDOSA",
     "Mirar en directo esos canales: limpiar el cristal, reenfocar, quitar lo que la "
     "tape o revisar el cable y la alimentación si no hay señal."),
    ("GRABACIÓN A MÁS RESOLUCIÓN QUE LA CÁMARA",
     "Bajar en el grabador la resolución de grabación de esos canales a la que "
     "entrega la cámara (Cámara > Codificación): misma calidad y bastante menos disco."),
    ("CÁMARAS IP SIN SINCRONIZAR LA HORA",
     "Activar en el grabador la sincronización de hora de las cámaras IP (Sistema > "
     "General > Fecha y hora > Sincronización de hora de IPC), o dejar que el auditor "
     "la active al final de la lectura."),
    ("CÁMARAS IP CON FIRMWARE ANTIGUO",
     "Actualizar el firmware de esas cámaras a la última versión del fabricante "
     "(se puede hacer desde el propio grabador)."),
]

_RECOMENDACION_GENERICA = (
    "Revisar este hallazgo con el fabricante o la documentación del equipo "
    "para definir la corrección adecuada."
)


def _recomendacion_para_alerta(alerta_texto):
    if alerta_texto.startswith("VULNERABILIDADES CONOCIDAS EN EL FIRMWARE"):
        return _recomendacion_cve(alerta_texto)
    if alerta_texto.startswith("PUERTO CRÍTICO EXPUESTO"):
        return _recomendacion_puertos(alerta_texto)
    for prefijo, recomendacion in _RECOMENDACIONES_POR_ALERTA:
        if prefijo in alerta_texto:
            return recomendacion
    return _RECOMENDACION_GENERICA


def _recomendacion_cve(alerta_texto):
    """'Actualizar a la versión X' en vez de solo 'actualizar' (pedido 22/11/2026)."""
    m = re.search(r"actualizar a la versión ([^;]+?) o posterior", alerta_texto)
    consultar = re.search(r"para (CVE-[^;]+?) consultar con Dahua", alerta_texto)
    texto = (f"Actualizar el firmware del equipo a la versión {m.group(1)} o posterior"
             if m else "Actualizar el firmware del equipo (o de esas cámaras) a la última "
                       "versión publicada por Dahua")
    if consultar:
        texto += f"; para {consultar.group(1)}, consultar con Dahua la versión que lo corrige"
    ids = sorted(set(re.findall(r"CVE-\d+-\d+", alerta_texto)))
    texto += (". Descargarlo solo de la web oficial de Dahua (www.dahuasecurity.com) "
              "para ese modelo exacto; mientras tanto, no exponer el equipo a internet.")
    familia = re.search(r"versión indicada para la familia ([^\s,;]+)", alerta_texto)
    if familia:
        texto += (f" Esa versión es la que da NVD para toda la familia {familia.group(1)}: si "
                  f"para este modelo no aparece (equipo descatalogado), pedirla al soporte de "
                  f"Dahua con el número de serie y, si no la hay, dejar el equipo sin acceso "
                  f"desde internet (P2P apagado, entrar por VPN) o sustituirlo.")
    return (texto + " Detalle de cada CVE: "
            + ", ".join(f"https://nvd.nist.gov/vuln/detail/{c}" for c in ids) + ".")


def _recomendaciones_para_alertas(alertas):
    """Empareja cada alerta ya detectada con su sugerencia de corrección, sin
    evaluar nada nuevo. Se usa para no repetir la lista de prefijos en cada
    lugar donde se muestran las alertas (consola, CSV, Word)."""
    return [(alerta, _recomendacion_para_alerta(alerta)) for alerta in alertas]


# Prefijo de cada alerta -> etiqueta legible (resumen ejecutivo e informe
# consolidado).
_ETIQUETAS_ALERTA = [
    ("LOGIN DE CÁMARAS ABIERTO EN INTERNET", "Login de cámaras abierto en internet"),
    ("CÁMARAS CONECTADAS POR INTERNET", "Cámaras conectadas por internet"),
    ("REGISTRO AUTOMÁTICO A UNA PLATAFORMA", "Registro automático a una plataforma externa"),
    ("SERVICIOS DE DEPURACIÓN", "Depuración o registro remoto activos"),
    ("CUENTAS ONVIF SOSPECHOSAS", "Cuentas ONVIF sospechosas"),
    ("CÁMARA CON P2P SIN CONTRASEÑA", "Cámara con P2P sin contraseña"),
    ("CÁMARAS CON P2P PROPIO", "Cámaras con P2P propio"),
    ("CREDENCIALES", "Credenciales débiles/por defecto"),
    ("PUERTO CRÍTICO EXPUESTO", "Puerto crítico abierto (Telnet/SSH/Dahua NetSDK)"),
    ("EXPUESTO DIRECTAMENTE", "Expuesto directamente a Internet"),
    ("FIRMWARE DESACTUALIZADO", "Firmware desactualizado"),
    ("RELOJ DESINCRONIZADO", "Reloj desincronizado"),
    ("ONVIF CON CONTRASEÑA", "Usuario ONVIF con contraseña expuesta"),
    ("USUARIO POR DEFECTO PRESENTE", "Usuario por defecto presente"),
    ("ALMACENAMIENTO EN RIESGO", "Almacenamiento en riesgo"),
    ("SIN DISCO", "Grabador sin disco (no graba)"),
    ("CÁMARA TAPADA O SIN VÍDEO AHORA", "Cámara tapada o sin vídeo al auditar"),
    ("SIN HTTPS", "Sin HTTPS (interfaz web sin cifrar)"),
    ("STREAM DE VIDEO SIN AUTENTICAR", "Video RTSP sin autenticación"),
    ("NTP DESHABILITADO", "NTP deshabilitado"),
    ("ONVIF SIN AUTENTICACIÓN OBLIGATORIA", "ONVIF sin autenticación obligatoria"),
    ("SIN FILTRO DE ACCESO", "Sin filtro de acceso / lista blanca"),
    ("UPNP HABILITADO", "UPnP habilitado en el equipo"),
    ("SNMP HABILITADO", "SNMP habilitado"),
    ("SIN BLOQUEO POR INTENTOS DE LOGIN FALLIDOS", "Sin bloqueo por intentos de login fallidos"),
    ("PUERTO POR DEFECTO SIN CAMBIAR", "Puerto por defecto sin cambiar"),
    ("GRABACIÓN DETENIDA", "Grabación detenida en algún canal"),
    ("SOBRESCRITURA DESHABILITADA", "Sobrescritura deshabilitada"),
    ("LOGIN DEL EQUIPO ABIERTO EN INTERNET", "Acceso al equipo (NetSDK/web) abierto en internet"),
    ("INTENTOS DE ACCESO FALLIDOS", "Intentos de acceso fallidos en el registro"),
    ("DISCO CON PROBLEMAS", "Disco con problemas (SMART)"),
    ("NINGUNA CÁMARA CONECTADA", "Ninguna cámara conectada"),
    ("CÁMARAS PERDIDAS DESDE", "Cámaras desconectadas desde la última auditoría"),
    ("CONTRASEÑAS DE USUARIOS VISIBLES", "Contraseñas de usuarios visibles en la consulta"),
    ("TÚNEL P2P SIN CONTRASEÑA", "Túnel P2P sin contraseña"),
    ("ENVÍO DE DATOS A DESTINOS", "Envío de imágenes/datos a destinos configurados"),
    ("CUENTAS CON SEÑALES DE ATAQUE", "Cuentas con señales de ataque"),
    ("CUENTAS SOSPECHOSAS EN USO", "Cuentas sospechosas en uso"),
    ("CUENTAS SOSPECHOSAS VISTAS EN OTROS", "Cuentas sospechosas repetidas en otros equipos"),
    ("USUARIO NUEVO DESDE", "Usuario nuevo desde la última auditoría"),
    ("CERTIFICADO HTTPS DISTINTO", "Certificado HTTPS distinto al de la última auditoría"),
    ("MENOS DÍAS DE GRABACIÓN", "Menos días de grabación que la última vez"),
    ("REINICIOS ANÓMALOS", "Reinicios anómalos (posibles cortes de luz)"),
    ("CONEXIONES EN BUCLE", "Conexiones en bucle de una app"),
    ("REGISTRO DE EVENTOS BORRADO", "Registro de eventos borrado"),
    ("TELNET HABILITADO", "Telnet habilitado"),
    ("SSH HABILITADO", "SSH habilitado"),
    ("CONTRASEÑA DE CORREO/FTP GUARDADA", "Contraseña de correo/FTP guardada en el equipo"),
    ("CAMINO HASTA LOS PCS POR P2P", "Camino por P2P hasta los PCs de la oficina"),
    ("CAMINO HASTA LOS PCS", "Camino desde el grabador hasta los PCs de la oficina"),
    ("VARIOS ADMINISTRADORES", "Varias cuentas de administrador"),
    ("CONSERVACIÓN SUPERIOR A 30 DÍAS", "Conserva más de 30 días de imágenes (RGPD)"),
    ("CONSERVACIÓN MUY CORTA", "Conserva menos de 7 días de imágenes"),
    ("GRABACIÓN DE AUDIO ACTIVADA", "Grabación de audio activada (RGPD)"),
    ("IP PÚBLICA REPORTADA COMO ATACANTE", "IP pública del equipo reportada como atacante"),
    ("ACCESO DESDE IP MALICIOSA", "Acceso al equipo desde una IP maliciosa"),
    ("ACCESO DESDE OTRO PAÍS", "Inicio de sesión desde otro país"),
    ("EQUIPO FICHADO EN SHODAN CON VULNERABILIDADES", "Fichado en Shodan con vulnerabilidades"),
    ("EQUIPO FICHADO EN SHODAN", "Fichado en Shodan (visible para atacantes)"),
    ("DNS MALICIOSO", "DNS malicioso"),
    ("DNS NO HABITUAL", "DNS no habitual"),
    ("CCTV SIN AISLAR", "CCTV sin aislar de la red de oficina"),
    ("CIFRADO DÉBIL EN HTTPS", "Cifrado débil en HTTPS"),
    ("MARCA DE AGUA DESACTIVADA", "Marca de agua del video desactivada"),
    ("TLS ANTIGUO", "HTTPS con TLS antiguo"),
    ("CERTIFICADO DE FÁBRICA", "Certificado HTTPS de fábrica/autofirmado"),
    ("CLAVE PRIVADA DE FÁBRICA DE DSS", "Servidor DSS con certificado de fábrica (clave conocida)"),
    ("PUERTOS ABIERTOS EN INTERNET", "Puertos abiertos en la IP pública"),
    ("CÁMARAS IP CON CONTRASEÑA DÉBIL", "Cámaras IP con contraseña débil o repetida"),
    ("CONTRASEÑAS DE CÁMARAS VISIBLES", "Contraseñas de cámaras visibles en el grabador"),
    ("CÁMARAS IP CON FIRMWARE ANTIGUO", "Cámaras IP con firmware antiguo"),
    ("VULNERABILIDADES CONOCIDAS EN EL FIRMWARE", "Vulnerabilidades conocidas en el firmware"),
    ("POSIBLES VULNERABILIDADES CONOCIDAS", "Posibles vulnerabilidades conocidas"),
    ("CÁMARAS IP SIN SINCRONIZAR LA HORA", "Cámaras IP sin sincronizar la hora"),
    ("GRABACIÓN A MÁS RESOLUCIÓN QUE LA CÁMARA", "Grabación a más resolución que la cámara"),
    ("CÁMARAS CON IMAGEN DUDOSA", "Cámaras con imagen dudosa"),
]


def generar_resumen_ejecutivo(resultados):
    """Cuenta cuántos equipos caen en cada categoría de alerta, para un
    resumen tipo "X de Y equipos con tal problema" en vez de tener que leer
    dispositivo por dispositivo. Se recalcula sobre 'alertas' (ya puesto en
    cada dev por gestionar_reportes antes de llamar a esto)."""
    total = len(resultados)
    # Una categoría por cada etiqueta conocida, en su orden: con una lista fija
    # aparte, una alerta nueva sin su entrada rompía el informe (KeyError).
    conteos = {etiqueta: 0 for _, etiqueta in _ETIQUETAS_ALERTA}
    claves_por_texto = _ETIQUETAS_ALERTA
    for dev in resultados:
        for alerta in dev.get('alertas', []):
            for prefijo, clave in claves_por_texto:
                if prefijo in alerta:
                    conteos[clave] += 1
                    break

    lineas = [f"RESUMEN EJECUTIVO: {total} equipo(s) auditado(s)"]
    for clave, cantidad in conteos.items():
        if cantidad > 0:
            lineas.append(f"  • {cantidad} de {total}: {clave}")
    sin_alertas = sum(1 for dev in resultados if not dev.get('alertas'))
    lineas.append(f"  • {sin_alertas} de {total}: sin alertas detectadas")
    return lineas


# ==========================================
# MÓDULO HTTP/CGI (RED LOCAL)
# ==========================================

def _parsear_respuesta_indexada(texto, prefijo):
    """Parsea el formato típico de las respuestas CGI de Dahua para listas
    (ej. userManager.cgi?action=getUserInfoAll): líneas 'clave=valor' donde
    la clave usa un índice numérico entre corchetes para agrupar varios
    registros, opcionalmente con un sub-índice para un campo que es a su vez
    una lista (ej. el AuthList de cada usuario). Confirmado contra el manual
    oficial (DAHUA_HTTP_API_V3.14):
        users[0].Name=admin
        users[0].Group=admin
        users[0].AuthList[0]=<algo>
    Devuelve una lista de diccionarios, uno por índice, en el mismo orden en
    que aparecieron. Un campo con sub-índice se junta en una lista de
    valores en vez de pisarse entre sí."""
    patron = re.compile(
        rf'^{re.escape(prefijo)}\[(\d+)\]\.([A-Za-z0-9_]+)(?:\[(\d+)\])?$'
    )
    entradas = {}
    for linea in texto.splitlines():
        if "=" not in linea:
            continue
        clave, valor = linea.split("=", 1)
        m = patron.match(clave.strip())
        if not m:
            continue
        idx, campo, sub_idx = int(m.group(1)), m.group(2), m.group(3)
        registro = entradas.setdefault(idx, {})
        valor = valor.strip()
        if sub_idx is not None:
            registro.setdefault(campo, []).append(valor)
        else:
            registro[campo] = valor
    return [entradas[i] for i in sorted(entradas.keys())]


def _leer_usuarios_onvif_soap(ip, puerto, usuario, password):
    """Usuarios ONVIF con el propio protocolo ONVIF (Device.GetUsers, SOAP en
    /onvif/device_service con WS-Security UsernameToken), por el puerto web:
    no depende del NetSDK, así que llega aunque el túnel al 37777 no funcione
    (visto real 05/11/2026, 1A0000APAZ00001). Solo lectura y un solo intento
    con las credenciales indicadas. Mismo formato que _leer_usuarios_onvif."""
    import html
    nonce = os.urandom(16)
    creado = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    resumen = base64.b64encode(hashlib.sha1(nonce + creado.encode() + password.encode()).digest()).decode()
    cuerpo = f"""<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
 <s:Header><Security s:mustUnderstand="1" xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
  <UsernameToken><Username>{html.escape(usuario)}</Username>
   <Password Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest">{resumen}</Password>
   <Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">{base64.b64encode(nonce).decode()}</Nonce>
   <Created xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">{creado}</Created>
  </UsernameToken></Security></s:Header>
 <s:Body><GetUsers xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body>
</s:Envelope>"""
    try:
        r = requests.post(f"http://{ip}:{puerto}/onvif/device_service", data=cuerpo.encode("utf-8"),
                          headers={"Content-Type": "application/soap+xml; charset=utf-8",
                                   "Connection": "close"}, timeout=15.0, verify=False)
    except requests.RequestException as e:
        log.debug("ONVIF GetUsers sin respuesta en %s:%s", ip, puerto, exc_info=True)
        return f"No disponible por ONVIF ({type(e).__name__})"
    texto = r.text or ""
    log.debug("ONVIF GetUsers: HTTP %s %s", r.status_code, texto[:300])
    if r.status_code != 200 or "GetUsersResponse" not in texto:
        motivo = ("el equipo no aceptó la cuenta para ONVIF"
                  if r.status_code in (400, 401) or "NotAuthorized" in texto
                  else f"HTTP {r.status_code}")
        return f"No disponible por ONVIF ({motivo})"
    usuarios = re.findall(r"<(?:\w+:)?User>(.*?)</(?:\w+:)?User>", texto, re.S)
    partes = []
    for u in usuarios:
        nombre = re.search(r"<(?:\w+:)?Username>(.*?)</", u, re.S)
        nivel = re.search(r"<(?:\w+:)?UserLevel>(.*?)</", u, re.S)
        clave = re.search(r"<(?:\w+:)?Password>(.*?)</", u, re.S)
        if not nombre:
            continue
        etiqueta = html.unescape(nombre.group(1).strip())
        if nivel:
            etiqueta += f" [{nivel.group(1).strip()}]"
        if clave and clave.group(1).strip():  # nunca el valor, solo el aviso
            etiqueta += " [¡contraseña visible en la consulta!]"
        partes.append(etiqueta)
    if not partes:
        return "0 usuarios ONVIF"
    return f"{len(partes)} usuario(s) ONVIF: " + ", ".join(partes)


def _leer_usuarios_http(ip, puerto, usuario, password):
    """Usuarios configurados en el equipo CON sus permisos (AuthList), vía
    userManager.cgi?action=getUserInfoAll (confirmado en el manual oficial
    de la API HTTP, sección 4.7.2). Solo disponible por HTTP/CGI (opciones
    1 y 2) - no hay un equivalente confirmado vía NetSDK todavía, así que
    NO se inventa un nombre de comando para GetNewDevConfig como se hizo con
    AccessFilter/SSHD/UPnP. Cada línea del resultado es un usuario; el valor
    de AuthList se muestra tal cual lo devuelve el equipo (son códigos
    internos de Dahua, no nombres legibles de permisos), en vez de
    interpretarlos a ciegas."""
    try:
        url = f"http://{ip}:{puerto}/cgi-bin/userManager.cgi?action=getUserInfoAll"
        # Por túnel la conexión a veces trae restos de otra respuesta (visto
        # real 05/11/2026: BadStatusLine '0-24:00:00'): se reintenta.
        for intento in range(3):
            try:
                response = requests.get(url, auth=HTTPDigestAuth(usuario, password), timeout=6.0,
                                        verify=False, headers={"Connection": "close"})
                break
            except requests.ConnectionError:
                if intento == 2:
                    raise
                log.debug("getUserInfoAll: conexión fallida; reintento")
                time.sleep(2 * (intento + 1))
        if response.status_code != 200 or "<html" in response.text.lower():
            return None
        usuarios = _parsear_respuesta_indexada(response.text, "users")
        if not usuarios:
            return None
        lineas = [f"{len(usuarios)} usuario(s) con detalle de permisos:"]
        for u in usuarios:
            nombre = u.get("Name", "(sin nombre)")
            grupo = u.get("Group", "?")
            reservado = u.get("Reserved", "?")
            vigencia = u.get("PwdValidPeriod")
            permisos = u.get("AuthList")
            partes = [f"{nombre} ({grupo})", f"cuenta de fábrica: {reservado}"]
            if vigencia and vigencia not in ("0",):
                partes.append(f"vigencia de contraseña: {vigencia} día(s)")
            if permisos:
                partes.append(f"permisos ({len(permisos)}): {', '.join(permisos)}")
            lineas.append(" - ".join(partes))
        return "\n".join(lineas)
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        # No es un chequeo crítico (el equipo puede no exponer este CGI en
        # particular); si falla, simplemente no se agrega este dato, sin
        # cortar el resto de la consulta HTTP principal.
        return None


def _leer_sesiones_activas_http(ip, puerto, usuario, password):
    """Sesiones actualmente conectadas al equipo, vía userManager.cgi?
    action=getActiveUserInfoAll (confirmado en el manual oficial de la API
    HTTP, sección 4.7.3). Útil para detectar accesos en curso desde una IP
    inesperada."""
    try:
        url = f"http://{ip}:{puerto}/cgi-bin/userManager.cgi?action=getActiveUserInfoAll"
        response = requests.get(url, auth=HTTPDigestAuth(usuario, password), timeout=6.0, verify=False)
        if response.status_code != 200 or "<html" in response.text.lower():
            return None
        sesiones = _parsear_respuesta_indexada(response.text, "users")
        if not sesiones:
            return None
        lineas = [f"{len(sesiones)} sesión(es) activa(s):"]
        def campo(s, *claves):
            # El manual dice 'name', 'ip'...; los equipos reales mandan 'Name',
            # 'ClientAddress', 'ClientType', 'LoginTime' (visto real 01/11/2026).
            bajas = {str(k).lower(): v for k, v in s.items()}
            return next((bajas[c] for c in claves if bajas.get(c) not in (None, "")), "?")
        for s in sesiones:
            log.debug("Sesión activa (crudo): %s", s)
            nombre = campo(s, "name", "username", "user")
            if nombre == "?":
                nombre = "(sin nombre)"
            ip_cliente = campo(s, "clientaddress", "ip", "address", "clientip")
            tipo_cliente = campo(s, "clienttype", "type", "logintype")
            hora_login = campo(s, "logintime", "time")
            # Marca las de internet (entre ellas puede estar la propia
            # auditoría, si se entró por la IP pública).
            marca = " [IP de internet]" if _ip_es_publica(str(ip_cliente)) else ""
            lineas.append(f"{nombre} desde {ip_cliente}{marca} ({tipo_cliente}) - "
                          f"conectado desde: {hora_login}")
        return "\n".join(lineas)
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        return None


def _config_http(ip, puerto, usuario, password, nombre, fallos=None):
    """configManager.cgi?action=getConfig&name=<nombre> -> {clave sin
    'table.<nombre>.': valor} (formato plano 'table.X.Y[0].Z=valor').
    Si se da la lista 'fallos', se le agrega el error cuando no hubo conexión
    (para distinguirlo de una config que el equipo no tiene)."""
    try:
        r = requests.get(f"http://{ip}:{puerto}/cgi-bin/configManager.cgi",
                         params={"action": "getConfig", "name": nombre},
                         auth=HTTPDigestAuth(usuario, password), timeout=10.0, verify=False)
        if r.status_code != 200 or "<html" in r.text.lower():
            log.debug("getConfig %s en %s:%s: HTTP %s %r", nombre, ip, puerto, r.status_code,
                      r.text[:80])
            return None
        prefijo = f"table.{nombre}."
        datos = {}
        for linea in r.text.splitlines():
            if "=" in linea:
                k, v = linea.split("=", 1)
                datos[k.strip().removeprefix(prefijo)] = v.strip()
        return datos or None
    except requests.RequestException as e:
        log.debug("getConfig %s falló en %s:%s", nombre, ip, puerto, exc_info=True)
        if fallos is not None:
            fallos.append(str(e))
        return None


def _p2p_clasico_por_web(ip, puertos, usuario, password):
    """Estado del P2P clásico (T2UServer) por configManager.cgi, para cuando el
    SDK no lo da. Mismo formato de texto que _leer_estado_p2p_clasico, o None."""
    for puerto in dict.fromkeys(puertos):
        datos = _config_http(ip, puerto, usuario, password, "T2UServer")
        # Algunos firmwares lo dan por índice ('table.T2UServer[0].Enable', visto real
        # 04/12/2026 en el XVR 2B0000BPAZ00002): sin esto no se encontraba 'Enable' y
        # se probaba el puerto siguiente (10 s de espera en balde).
        if datos:
            datos = {re.sub(r"^(?:table\.T2UServer)?\[0\]\.", "", k): v
                     for k, v in datos.items()}
        if not datos or "Enable" not in datos:
            if datos:
                log.debug("T2UServer por la web en %s:%s sin 'Enable': %s", ip, puerto,
                          list(datos)[:10])
            continue
        habilitado = str(datos["Enable"]).strip().lower() == "true"
        partes = [f"P2P clásico (T2UServer) {'Habilitado' if habilitado else 'Deshabilitado'} "
                  f"(leído por la web: el SDK no lo da)"]
        servidor = datos.get("Address") or datos.get("ServerIP") or datos.get("HostName")
        if servidor:
            partes.append(f"servidor: {servidor}")
        return ", ".join(partes)
    return None


def _leer_log_http(ip, puerto, usuario, password, dias=365, tope=5000):
    """Registro de eventos de cuentas por la web (log.cgi startFind/doFind),
    para equipos donde el SDK no responde. Primero solo el tipo 'Account'
    (altas y logins): sin filtro, en un XVR real los 5000 primeros eran todos
    alarmas de 'Tampering' de marzo. Devuelve lista de dicts o None."""
    eventos = _leer_log_http_tipo(ip, puerto, usuario, password, dias, tope, "Account")
    if not eventos:
        eventos = _leer_log_http_tipo(ip, puerto, usuario, password, dias, tope, None)
    return eventos


def _leer_log_http_tipo(ip, puerto, usuario, password, dias, tope, tipo, limite_s=60,
                        aviso=None):
    auth = HTTPDigestAuth(usuario, password)
    base = f"http://{ip}:{puerto}/cgi-bin/log.cgi"
    fin = datetime.now() + timedelta(days=1)
    inicio = fin - timedelta(days=dias + 1)
    condicion = {"action": "startFind",
                 "condition.StartTime": f"{inicio:%Y-%m-%d %H:%M:%S}",
                 "condition.EndTime": f"{fin:%Y-%m-%d %H:%M:%S}"}
    if tipo:
        condicion["condition.Type"] = tipo
    try:
        r = requests.get(base, params=condicion,
                         auth=auth, timeout=15.0, verify=False, headers={"Connection": "close"})
        m = re.search(r"token\s*=\s*(\d+)", r.text)
        if r.status_code != 200 or not m:
            log.debug("log.cgi startFind: HTTP %s %s", r.status_code, r.text[:200])
            return None
        token = m.group(1)
        eventos, limite, errores, cuantos = [], time.monotonic() + limite_s, 0, 100
        avisado = 0
        while len(eventos) < tope and time.monotonic() < limite:
            # Por el túnel, a veces llega el resto de una respuesta anterior al
            # principio de la siguiente (visto real: "BadStatusLine: ...in de
            # evento"): se pide con conexión nueva, una pausa y un reintento, y
            # si sigue fallando se devuelve lo leído hasta ahí.
            time.sleep(0.3)
            cuerpo, cortada = b"", False
            try:
                r = requests.get(base, params={"action": "doFind", "token": token, "count": cuantos},
                                 auth=auth, timeout=20.0, verify=False, stream=True,
                                 headers={"Connection": "close"})
                if r.status_code != 200:
                    break
                # Visto real 05/11/2026: la respuesta llega cortada por el túnel
                # ("IncompleteRead, 18902 bytes leídos"): se usa lo que llegó.
                try:
                    for trozo in r.iter_content(8192):
                        cuerpo += trozo
                except requests.RequestException:
                    cortada = True
            except requests.RequestException:
                cortada = True
            if cortada and not cuerpo:
                log.debug("log.cgi doFind falló (%s eventos leídos)", len(eventos), exc_info=True)
                errores += 1
                if errores > 2:
                    break
                cuantos = max(20, cuantos // 2)  # tandas más chicas pasan mejor
                time.sleep(1.5)
                continue
            items = {}
            for linea in cuerpo.decode("utf-8", errors="replace").splitlines():
                mm = re.match(r"items\[(\d+)\]\.([^=]+)=(.*)", linea.strip())
                if mm:
                    items.setdefault(int(mm.group(1)), {})[mm.group(2)] = mm.group(3).strip()
            if cortada and items:
                items.pop(max(items))  # el último puede haber quedado a medias
                cuantos = max(20, cuantos // 2)
            if not items:
                if cortada:
                    errores += 1
                    if errores > 2:
                        break
                    continue
                break
            eventos.extend(items[k] for k in sorted(items))
            if aviso and len(eventos) - avisado >= 1000:
                avisado = len(eventos)
                aviso(avisado)
        if not eventos and errores:
            # Sin respuesta no es "sin eventos": el informe debe decir que no se pudo leer.
            log.debug("log.cgi: no se pudo leer ningún evento por la web")
            try:
                requests.get(base, params={"action": "stopFind", "token": token},
                             auth=auth, timeout=10.0, verify=False)
            except requests.RequestException:
                pass
            return None
        try:
            requests.get(base, params={"action": "stopFind", "token": token},
                         auth=auth, timeout=10.0, verify=False)
        except requests.RequestException:
            pass
        for e in eventos[:20]:
            log.debug("Log web (crudo): %s", e)
        return eventos
    except requests.RequestException:
        log.debug("log.cgi falló en %s:%s", ip, puerto, exc_info=True)
        return None


def _analizar_log_http(eventos, nombres_usuarios):
    """Del registro por la web: alta de cada usuario (fecha e IP), logins con
    sus IPs y logins fallidos. Devuelve (texto, {usuario: (fecha, ip)})."""
    if eventos is None:
        return "No disponible por la web", {}
    if not eventos:
        return "Sin eventos en el registro", {}
    altas, logins, fallidos, ips_login, por_usuario = {}, 0, {}, {}, {}
    bloqueos, bajas = [], []
    for e in eventos:
        todo = " ".join(f"{k}={v}" for k, v in e.items())
        bajo = todo.lower()
        fecha = e.get("Time") or e.get("Date") or ""
        ips = [x for x in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", todo)
               if not x.startswith(("0.", "127."))]
        desde = ips[0] if ips else ("P2P/local" if "127.0.0." in todo else "")
        tipo = (e.get("Type") or "").lower()
        if any(p in bajo for p in ("adduser", "add user", "añadir usuario", "agregar usuario",
                                   "anadir usuario", "crear usuario")) or tipo in ("adduser",):
            # 'User' es quien hizo la acción, no la cuenta creada.
            sin_autor = " ".join(f"{k}={v}" for k, v in e.items() if k.lower() not in ("user", "operator"))
            for n in nombres_usuarios:
                # Si la cuenta se creó varias veces (borrada y vuelta a crear) vale la última.
                if re.search(rf"(?<![\w]){re.escape(n)}(?![\w])", sin_autor) \
                        and (n not in altas or fecha > (altas[n][0] or "")):
                    altas[n] = (fecha, desde + (f" (lo creó {e['User']})" if e.get("User") else ""))
        elif "lockuser" in tipo and "unlock" not in tipo:
            # Visto real 12/11/2026 (IPC-HDW1439V-A-IL): la cámara NO anota cada
            # contraseña errónea, solo 'Account.LockUser' al bloquear la cuenta
            # (tras LockLoginTimes intentos). Un bloqueo = al menos esos intentos.
            bloqueos.append((fecha, e.get("Detail.UserName") or "?", desde))
        elif "deleteuser" in tipo:
            bajas.append((fecha, e.get("Detail.UserName") or "?", desde, e.get("User") or ""))
        elif ("login" in tipo or "login" in bajo or "conectado" in bajo) \
                and not any(p in bajo for p in ("logout", "desconect")):
            if any(p in bajo for p in ("fail", "error", "fall", "lock", "bloque")):
                for x in ips or ["IP desconocida"]:
                    fallidos[x] = fallidos.get(x, 0) + 1
            else:
                logins += 1
                for x in ips:
                    ips_login[x] = ips_login.get(x, 0) + 1
                # Visto real 05/11/2026 (1A0000APAZ00001): "Usuario conectado" desde
                # 127.0.0.1 sin campo User: el equipo no anotó quién entró.
                quien = e.get("User") or ("sin usuario anotado, por P2P/local"
                                          if desde == "P2P/local" else "sin usuario anotado"
                                          + (f", desde {desde}" if desde else ""))
                previo = por_usuario.get(quien)
                por_usuario[quien] = ((previo[0] + 1) if previo else 1, max(fecha, previo[1]) if previo else fecha)
    fechas = sorted(e.get("Time") for e in eventos if e.get("Time"))
    partes = [f"Registro por la web: {len(eventos)} evento(s)"
              + (f" desde {fechas[0][:10]} (lo más viejo que conserva el equipo)" if fechas else "")]
    if por_usuario:
        partes.append("entraron: " + ", ".join(f"{u} ({n} veces, último {f})"
                                               for u, (n, f) in sorted(por_usuario.items())))
    sin_alta = [n for n in nombres_usuarios if n not in altas]
    if fechas and sin_alta and len(sin_alta) < len(nombres_usuarios) + 1:
        partes.append(f"sin alta en el registro (creadas antes del {fechas[0][:10]}): "
                      + ", ".join(sin_alta))
    if altas:
        partes.append("altas de usuario: " + ", ".join(
            f"{n} el {f or '?'}" + (f" desde {d}" if d else "") for n, (f, d) in altas.items()))
    if bajas:
        partes.append("bajas de usuario: " + ", ".join(
            f"{n} el {f or '?'}" + (f" desde {d}" if d else "") + (f" (la borró {u})" if u else "")
            for f, n, d, u in sorted(bajas)))
    if bloqueos:
        partes.append("CUENTAS BLOQUEADAS POR CONTRASEÑA ERRÓNEA: " + ", ".join(
            f"{n} el {f or '?'}" + (f" desde {d}{' [internet]' if _ip_es_publica(d) else ''}"
                                   if d else "")
            for f, n, d in sorted(bloqueos)))
    if fallidos:
        partes.append("LOGINS FALLIDOS: " + str(sum(fallidos.values())) + " (desde " + ", ".join(
            f"{x}{' [internet]' if _ip_es_publica(x) else ''} x{n}" for x, n in fallidos.items()) + ")")
    else:
        partes.append("sin logins fallidos" + (" anotados uno a uno (este equipo solo anota el bloqueo)"
                                               if bloqueos else ""))
    partes.append(f"logins correctos: {logins}")
    publicas = [x for x in ips_login if _ip_es_publica(x)]
    if publicas:
        partes.append("logins desde IPs de internet: " + ", ".join(publicas))
    return " | ".join(partes), altas


def _aplanar(obj, prefijo=""):
    """{'eth0': {'DnsServers': ['8.8.8.8']}} -> {'eth0.DnsServers[0]': '8.8.8.8'},
    para tratar igual la config del SDK (JSON) y la de la web (plana)."""
    plano = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            plano.update(_aplanar(v, f"{prefijo}.{k}" if prefijo else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            plano.update(_aplanar(v, f"{prefijo}[{i}]"))
    else:
        plano[prefijo] = str(obj).lower() if isinstance(obj, bool) else str(obj)
    return plano


def _clave_guardada(cfg):
    """Usuario de la contraseña que el equipo tiene guardada en esa config (correo,
    FTP/NAS), o None si no guarda ninguna. La contraseña nunca se copia al informe:
    basta con saber que está (aunque el equipo la devuelva enmascarada)."""
    if not cfg or str(cfg.get("Anonymous", "")).lower() == "true":
        return None

    def campo(k):
        return k.rsplit(".", 1)[-1].lower()
    vacio = ("", "null", "none")
    if not any(campo(k) in ("password", "passwd") and str(v).strip().lower() not in vacio
               for k, v in cfg.items()):
        return None
    usuario = next((str(v).strip() for k, v in cfg.items()
                    if campo(k) in ("username", "user") and str(v).strip().lower() not in vacio),
                   None)
    # Config de fábrica (visto real 20/11/2026, XVR5104H-X1): servidor "MailServer",
    # sin usuario y una contraseña de relleno. Sin usuario no es una cuenta de nadie.
    if not usuario:
        return None
    # También de fábrica: usuario "anonymity" con servidor "none" (lo reportó el
    # usuario 26/11/2026). Sin servidor la contraseña no sirve para entrar a nada.
    servidor = next((str(v).strip().lower() for k, v in cfg.items()
                     if campo(k) in ("address", "server", "ip") and str(v).strip()), "")
    if usuario.lower() in ("anonymity", "anonymous") \
            or servidor in ("", "null", "none", "0.0.0.0", "mailserver"):
        return None
    return usuario


def _sin_destino(valor):
    """Servidor de relleno de fábrica: con él el equipo no puede mandar nada."""
    return str(valor if valor is not None else "").strip().strip("'\"").lower() in (
        "", "?", "0", "null", "none", "0.0.0.0", "0.0.0.0:0", "mailserver", "::")


def _resumir_salidas(email, nas, red, upnp_txt):
    """Destinos a los que el equipo podría mandar imágenes o datos (correo,
    FTP/NAS) y DNS configurados: un atacante suele dejar alguno."""
    partes, alertas = [], []

    def activo(cfg):
        return str((cfg or {}).get("Enable", "")).lower() == "true"
    if email:
        destino = email.get("Address") or email.get("Server") or "?"
        # Destinatarios "none" = huecos vacíos de fábrica (visto real: "a none, none, none").
        receptores = [v for k, v in email.items()
                      if k.lower().startswith("receivers") and not _sin_destino(v)]
        # Visto real 12/11/2026: cámara con el correo activado pero sin servidor
        # (Address "null"/"none"): no puede mandar nada, no es alerta.
        sin_servidor = _sin_destino(destino)
        if activo(email) and sin_servidor:
            partes.append("Correo activado pero sin servidor (no envía nada)")
        else:
            partes.append(f"Correo {'ACTIVO' if activo(email) else 'inactivo'}: servidor {destino}"
                          + (f", a {', '.join(receptores[:3])}" if receptores else ""))
        if activo(email) and not sin_servidor:
            alertas.append(f"envío por correo activo (servidor {destino})")
        usuario = _clave_guardada(email)
        if usuario:
            partes.append(f"Contraseña de correo GUARDADA en el equipo (usuario {usuario}, "
                          f"servidor {destino})")
    if nas:
        destino = nas.get("Address") or nas.get("IP") or "?"
        proto = nas.get("Protocol") or "FTP/NAS"
        if activo(nas) and _sin_destino(destino):
            partes.append(f"{proto} activado pero sin servidor (no envía nada)")
        else:
            partes.append(f"{proto} {'ACTIVO' if activo(nas) else 'inactivo'}: {destino}")
        if activo(nas) and not _sin_destino(destino):
            alertas.append(f"envío a {proto} activo ({destino})")
        usuario = _clave_guardada(nas)
        if usuario:
            partes.append(f"Contraseña de {proto} GUARDADA en el equipo (usuario {usuario}, "
                          f"servidor {destino})")
    if red:
        dns = sorted({v for k, v in red.items() if "dnsservers" in k.lower() and v})
        if dns:
            partes.append(f"DNS: {', '.join(dns)}")
    if upnp_txt and "mapeos activos" in str(upnp_txt):
        partes.append("UPnP con reenvíos activos en el router")
    return (" | ".join(partes) or None), alertas


def _evaluar_salidas(texto):
    if texto and "ACTIVO" in texto:
        activos = [p for p in str(texto).split(" | ") if "ACTIVO" in p]
        return ("ENVÍO DE DATOS A DESTINOS CONFIGURADOS: " + "; ".join(activos)
                + " (confirmar que el cliente los configuró; un atacante puede usarlos para "
                  "sacar imágenes)")
    return None


def _evaluar_claves_guardadas(texto):
    """Contraseñas de correo o FTP/NAS guardadas en el grabador: quien entre al
    equipo puede sacarlas y probarlas en el correo, el servidor o los PCs del
    cliente (suelen repetirse)."""
    guardadas = [p for p in str(texto or "").split(" | ") if "GUARDADA en el equipo" in p]
    if not guardadas:
        return None
    return ("CONTRASEÑA DE CORREO/FTP GUARDADA EN EL EQUIPO: " + "; ".join(guardadas)
            + " (quien entre al grabador la puede sacar y probar en otros sitios: debe ser "
              "única y de una cuenta que solo sirva para esto)")


def _leer_firmware_http(ip, puerto, usuario, password):
    """Firmware por magicBox.cgi?action=getSoftwareVersion (getSystemInfo no lo
    trae en todos los equipos; visto real 01/11/2026, XVR5116HS-I3). Responde
    'version=4.000.0000000.3.R,build:2019-05-08'; se deja en el mismo formato
    que por NetSDK ('... (build AAAA-MM-DD)') para poder cruzarlo con las CVE."""
    try:
        r = requests.get(f"http://{ip}:{puerto}/cgi-bin/magicBox.cgi?action=getSoftwareVersion",
                         auth=HTTPDigestAuth(usuario, password), timeout=8.0, verify=False)
        if r.status_code != 200 or "<html" in r.text.lower():
            return None
        m = re.search(r"version\s*=\s*([^\r\n]+)", r.text)
        if not m:
            return None
        valor = m.group(1).strip()
        ver, _sep, resto = valor.partition(",")
        fecha = re.search(r"(\d{4}-\d{2}-\d{2})", resto)
        return f"{ver.strip()} (build {fecha.group(1)})" if fecha else valor
    except requests.RequestException:
        log.debug("getSoftwareVersion falló en %s:%s", ip, puerto, exc_info=True)
        return None


def _modelo_valido(texto):
    """Descarta lo que no puede ser un nombre de modelo: vacío,
    "Desconocido", o un código puramente numérico (ej. "31")."""
    if not texto:
        return False
    texto = str(texto).strip()
    return bool(texto) and texto != "Desconocido" and not texto.isdigit()


def _leer_tipo_dispositivo_http(ip, puerto, usuario, password):
    """Plan de respaldo para el modelo por HTTP/CGI: magicBox.cgi con
    action=getDeviceType responde 'type=<modelo>'. Best effort: devuelve
    None ante cualquier problema, sin cortar la consulta principal."""
    url = f"http://{ip}:{puerto}/cgi-bin/magicBox.cgi?action=getDeviceType"
    try:
        r = requests.get(url, auth=HTTPDigestAuth(usuario, password), timeout=6.0, verify=False)
        if r.status_code != 200:
            return None
        for linea in r.text.splitlines():
            if "=" in linea:
                k, v = linea.split("=", 1)
                if k.strip() == "type" and _modelo_valido(v):
                    return v.strip()
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        pass
    return None


def _leer_hora_http(ip, puerto, usuario, password):
    """global.cgi?action=getCurrentTime -> ('AAAA-MM-DD HH:MM:SS' del equipo,
    hora de esta PC en ese momento), o (None, None)."""
    try:
        r = requests.get(f"http://{ip}:{puerto}/cgi-bin/global.cgi",
                         params={"action": "getCurrentTime"},
                         auth=HTTPDigestAuth(usuario, password), timeout=6.0, verify=False)
        m = re.search(r"result\s*=\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", r.text)
        if r.status_code == 200 and m:
            return m.group(1), f"{datetime.now():%Y-%m-%d %H:%M:%S}"
    except requests.RequestException:
        log.debug("getCurrentTime falló en %s:%s", ip, puerto, exc_info=True)
    return None, None


def _puerto_abierto(ip, puerto, espera=1.2):
    try:
        with socket.create_connection((ip, puerto), timeout=espera):
            return True
    except OSError:
        return False


def sondear_dahua_sin_clave(ip, puerto_http=80, espera=2.5):
    """¿Hay un Dahua en esa IP? Sin usuario ni contraseña y sin intentar
    ningún login: una petición web sin credenciales (el equipo contesta 401 y
    su 'realm' de Dahua, que suele ser 'Login to <número de serie>'), si el
    puerto 37777 (NetSDK) está abierto y quién contesta en RTSP (554).
    Devuelve un dict, o None si en esa IP no hay nada de eso."""
    r = {"ip": ip, "puerto_http": puerto_http, "realm": "", "serial": "", "web": "",
         "tcp_37777": False, "rtsp": ""}
    # Por HTTPS en el 443/8443 (visto real 10/12/2026: un grabador con la web solo en el 443).
    esquema = "https" if int(puerto_http) in (443, 8443) else "http"
    try:
        resp = requests.get(f"{esquema}://{ip}:{puerto_http}/cgi-bin/magicBox.cgi?action=getSystemInfo",
                            timeout=espera, verify=False, allow_redirects=False)
        r["web"] = str(resp.status_code)
        m = re.search(r'realm="([^"]*)"', resp.headers.get("WWW-Authenticate", ""))
        if m:
            r["realm"] = m.group(1)
            sn = re.fullmatch(r"Login to ([A-Z0-9]{8,24})", r["realm"].strip())
            # Visto real 12/11/2026: firmwares nuevos ponen 16 hexadecimales que
            # no son el serial (0123ABCD4567EF89 en el IPC 6F0000FPAG00006).
            if sn and any(c.isdigit() for c in sn.group(1)) and \
                    not re.fullmatch(r"[0-9A-F]{16}", sn.group(1)):
                r["serial"] = sn.group(1)
    except requests.RequestException:
        pass
    r["tcp_37777"] = _puerto_abierto(ip, 37777)
    if _puerto_abierto(ip, 554):
        try:
            with socket.create_connection((ip, 554), timeout=espera) as s:
                s.settimeout(espera)
                s.sendall(f"OPTIONS rtsp://{ip}:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode())
                cab = s.recv(1024).decode("latin-1", "ignore")
            m = re.search(r"^Server:\s*(.+)$", cab, re.M | re.I)
            r["rtsp"] = (m.group(1).strip() if m else "responde")[:40]
        except OSError:
            r["rtsp"] = "abierto"
    es_dahua = r["realm"].startswith("Login to") or "dahua" in r["realm"].lower()
    if es_dahua:
        r["veredicto"] = "Dahua"
    elif r["tcp_37777"]:
        r["veredicto"] = "Probable Dahua (37777 abierto)"
    elif r["web"] or r["rtsp"]:
        r["veredicto"] = ""
    else:
        return None
    return r if r["veredicto"] else None


def comprobar_dahua_http(ip, puerto, usuario, password, silencioso=False):
    """silencioso=True se usa en el escaneo de subred (opción 2), donde
    imprimir cada fallo de cada IP probada inundaría la consola. En consultas
    de una sola IP (opción 1) sí se informa de qué salió mal, en vez de fallar
    en silencio como antes."""
    url = f"http://{ip}:{puerto}/cgi-bin/magicBox.cgi?action=getSystemInfo"

    def log(msg):
        if not silencioso:
            print(msg)

    try:
        # 3s bastaba en LAN; contra una IP externa por internet puede no
        # alcanzar. Se sube a 6s solo para esta consulta puntual.
        response = requests.get(url, auth=HTTPDigestAuth(usuario, password), timeout=6.0, verify=False)

        if response.status_code == 200:
            contenido = response.text.strip()
            if "<html" in contenido.lower() or "<doctype" in contenido.lower():
                log(f"[!] {ip}:{puerto} respondió 200 pero con una página HTML, no con datos de "
                    f"magicBox.cgi. Es probable que ese puerto sea un panel web genérico "
                    f"(router, etc.), no el del propio equipo Dahua.")
                return None

            info_equipo = {}
            for linea in contenido.splitlines():
                if "=" in linea:
                    k, v = linea.split("=", 1)
                    info_equipo[k.strip()] = v.strip()

            # Los nombres de campo de getSystemInfo varían entre DVR/NVR y
            # cámaras IP (confirmado con una cámara real: usa "deviceType",
            # no "version.Hardware"). Se prueban varias claves conocidas
            # antes de rendirse, descartando valores que no son un modelo
            # (en NVRs con firmware nuevo "deviceType" vino como "31", un
            # código numérico, y quedaba como modelo en el reporte).
            modelo = next(
                (info_equipo[k] for k in ("version.Hardware", "Hardware", "deviceType", "updateSerial")
                 if _modelo_valido(info_equipo.get(k))),
                None
            ) or _leer_tipo_dispositivo_http(ip, puerto, usuario, password) or "Desconocido"
            firmware = (info_equipo.get("version")
                        or info_equipo.get("version.Software")
                        or _leer_firmware_http(ip, puerto, usuario, password)
                        or "Desconocido")
            ip_lan = info_equipo.get("net.eth0.IPAddress", ip)

            if modelo == "Desconocido" and firmware == "Desconocido":
                # Todavía no se reconoce ningún campo: puede ser un tercer
                # formato distinto. Se muestran los campos crudos en vez de
                # fallar en silencio, para poder ajustar las claves.
                log(f"[i] {ip}:{puerto} respondió pero con campos no reconocidos. "
                    f"Campos recibidos: {info_equipo}")

            serial = (info_equipo.get("serialNumber") or info_equipo.get("sn") or "N/D")
            # Estas dos consultas son "best effort": si el equipo no expone
            # userManager.cgi (o rechaza el usuario para esa acción puntual),
            # devuelven None y simplemente no se agrega el dato, sin afectar
            # el resto de la consulta ya conseguida arriba.
            usuarios_detalle_txt = _leer_usuarios_http(ip, puerto, usuario, password)
            sesiones_activas_txt = _leer_sesiones_activas_http(ip, puerto, usuario, password)
            hora_equipo_txt, hora_pc_txt = _leer_hora_http(ip, puerto, usuario, password)
            return {
                "hora_equipo": hora_equipo_txt, "_hora_pc": hora_pc_txt,
                "destino": ip, "puerto": puerto, "modelo": modelo,
                "serial": serial, "tipo_dispositivo": info_equipo.get("deviceType", "N/D"),
                "firmware": firmware, "ip_lan": ip_lan, "ip_wan": ip,
                "usuarios": usuario, "camaras": "CGI Estándar", "metodo": "HTTP/CGI",
                "usuarios_detalle": usuarios_detalle_txt,
                "sesiones_activas": sesiones_activas_txt,
                "alerta_credenciales": _evaluar_credenciales_debiles(usuario, password),
                "clave_admin": _veredicto_clave_admin(usuario, password, (serial,)),
            }

        elif response.status_code == 401:
            log(f"[!] {ip}:{puerto} responde, pero rechaza usuario/contraseña (401 Unauthorized).")
        else:
            log(f"[!] {ip}:{puerto} respondió con código {response.status_code} "
                f"(no 200). Primeros 150 caracteres: {response.text[:150]!r}")

    except requests.exceptions.ConnectTimeout:
        log(f"[!] {ip}:{puerto} no respondió en 6s al intentar conectar (ConnectTimeout). "
            f"Probable puerto cerrado o no redirigido en el router de esa red.")
    except requests.exceptions.ReadTimeout:
        log(f"[!] {ip}:{puerto} aceptó la conexión pero no respondió a tiempo (ReadTimeout).")
    except requests.exceptions.ConnectionError as e:
        log(f"[!] {ip}:{puerto} rechazó la conexión (ConnectionError): {e}")
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        log(f"[!] {ip}:{puerto} - error inesperado: {type(e).__name__}: {e}")
    return None


# ==========================================
# GESTIÓN DE REPORTES Y CSV
# ==========================================

def _imprimir_campo_cascada(etiqueta, texto):
    """Imprime un campo que puede traer varias líneas (una por canal,
    separadas por '\\n') en cascada: la etiqueta en la primera línea y el
    resto indentado debajo, en vez de todo apretado en una sola línea."""
    lineas = str(texto).split("\n")
    print(f"     • {etiqueta}: {lineas[0]}")
    for linea in lineas[1:]:
        print(f"       {' ' * len(etiqueta)}  {linea}")


def mostrar_reporte_consola(resultados):
    print("\n" + "=" * 80)
    print(f"                 REPORTE DE AUDITORÍA ({len(resultados)} dispositivos)")
    print("=" * 80)
    for i, dev in enumerate(resultados, 1):
        # 'nivel_riesgo' solo existe si se corrió en modo Ciberseguridad; en
        # modo Inventario no se muestra el sufijo (no es que no haya riesgo,
        # es que no se evaluó).
        sufijo_riesgo = (f"  [Riesgo: {dev['nivel_riesgo']}"
                         + (f" · {_texto_puntuacion(dev)}" if dev.get('puntuacion') is not None
                            else "") + "]") if 'nivel_riesgo' in dev else ""
        print(f" [{i}] Destino   : {dev['destino']}{sufijo_riesgo}")

        # --- Identificación del equipo ---
        print(f"     • Puerto   : {dev['puerto']}")
        if dev.get('nombre_equipo'):
            print(f"     • Nombre   : {dev['nombre_equipo']}")
        print(f"     • Modelo   : {str(dev.get('modelo', 'N/D')).split(',')[0]}")
        print(f"     • Serial   : {dev.get('serial', 'N/D')}")
        print(f"     • Tipo     : {dev.get('tipo_dispositivo', 'N/D')}")
        print(f"     • Firmware : {dev.get('firmware', 'N/D')}")
        if dev.get('vulnerabilidades'):
            _imprimir_campo_cascada("CVE conocidos", dev['vulnerabilidades'].replace(" | ", "\n"))
        if dev.get('red_estado'):
            _imprimir_campo_cascada("Red", dev['red_estado'].replace(" | ", "\n"))
        if dev.get('ip_publica'):
            print(f"     • IP pública: {dev['ip_publica']}")
        elif dev.get('ip_publica_red_pc'):
            print(f"     • IP pública: {dev['ip_publica_red_pc']}")
        for etiqueta, clave in (("Ubicación", 'ubicacion_equipo'), ("Coordenadas", 'coordenadas_equipo'),
                                ("Ubicación por IP", 'ubicacion_ip')):
            if dev.get(clave):
                print(f"     • {etiqueta}: {dev[clave]}")
        if dev.get('puertos_equipo'):
            print(f"     • Puertos equipo: {dev['puertos_equipo']}")
        if dev.get('estado_init'):
            print(f"     • Estado   : {dev['estado_init']}")
        # Estos campos solo vienen del autodescubrimiento por broadcast
        # (opción 3); las opciones 4/5 no los traen, por eso se muestran
        # solo si el dispositivo los tiene.
        if dev.get('mac'):
            print(f"     • MAC      : {dev['mac']}")
        if dev.get('vendor'):
            print(f"     • Vendor   : {dev['vendor']}")
        if dev.get('submask') or dev.get('gateway'):
            print(f"     • Red      : Máscara {dev.get('submask', 'N/D')} | Gateway {dev.get('gateway', 'N/D')}")
        if dev.get('dhcp'):
            print(f"     • DHCP     : {dev['dhcp']}")
        if dev.get('definicion'):
            print(f"     • Definición: {dev['definicion']}")
        if dev.get('grupo_maquina') and dev['grupo_maquina'] != 'N/D':
            print(f"     • Grupo    : {dev['grupo_maquina']}")
        if dev.get('pais') and dev['pais'] != 'N/D':
            print(f"     • País     : {dev['pais']}")
        if dev.get('origen'):
            print(f"     • Origen   : {dev['origen']}")

        # --- Seguridad de puertos/protocolos y alertas ---
        if dev.get('puertos_riesgo'):
            print(f"     • Puertos de riesgo: {dev['puertos_riesgo']}")
        if dev.get('exposicion_ip_publica'):
            print(f"     • Desde internet: {dev['exposicion_ip_publica']}")
        for etiqueta, clave in (("Shodan", 'shodan'), ("DNS", 'dns_estado'),
                                ("Red del CCTV", 'aislamiento_red')):
            if dev.get(clave):
                print(f"     • {etiqueta}: {dev[clave]}")
        if dev.get('reputacion_ips'):
            print("     • Reputación e intentos de acceso:")
            for parte in dev['reputacion_ips'].split(" | "):
                print(f"         - {parte}")
        if dev.get('https_estado'):
            print(f"     • HTTPS    : {dev['https_estado']}")
        if dev.get('certificado_dss'):
            print(f"     • DSS      : {dev['certificado_dss']}")
        if dev.get('rtsp_estado'):
            print(f"     • RTSP auth: {dev['rtsp_estado']}")

        # --- Usuarios ---
        if dev.get('usuarios'):
            print(f"     • Usuario autenticado : {dev['usuarios']}")
        # Estos otros solo vienen tras un login exitoso (opciones 4/5/6) o,
        # para 'usuarios_detalle' con permisos y 'sesiones_activas', tras una
        # consulta HTTP exitosa (opciones 1/2). Cascada porque puede traer
        # varias líneas (una por usuario/sesión), no un solo texto corto.
        if dev.get('usuarios_detalle'):
            _imprimir_campo_cascada("Usuarios en el equipo", dev['usuarios_detalle'])
        if dev.get('clave_admin'):
            print(f"     • Contraseña de admin: {_clave_admin_legible(dev['clave_admin'])}")
        if dev.get('usuarios_onvif'):
            print(f"     • Usuarios ONVIF: {dev['usuarios_onvif']}")
        if dev.get('sesiones_activas'):
            _imprimir_campo_cascada("Sesiones activas", dev['sesiones_activas'])

        # --- Canales ---
        if 'num_canales' in dev:
            desg = f" ({dev['canales_tipo']})" if dev.get('canales_tipo') else ""
            print(f"     • Nº Canales    : {dev['num_canales']}{desg}")
        if 'canales_video_in' in dev:
            print(f"     • Canales  : Video in={dev['canales_video_in']} out={dev['canales_video_out']} "
                  f"| Alarma in={dev['canales_alarma_in']} out={dev['canales_alarma_out']}")
        if dev.get('canales_detalle'):
            _imprimir_campo_cascada("Canales", dev['canales_detalle'])
        if dev.get('titulos_canal'):
            _imprimir_campo_cascada("Nombres de canal", dev['titulos_canal'])
        if dev.get('resolucion_canal'):
            _imprimir_campo_cascada("Resolución de grabación", dev['resolucion_canal'])
        if dev.get('camaras_ip'):
            _imprimir_campo_cascada("Cámaras IP", dev['camaras_ip'])
        if dev.get('hora_camaras_estado'):
            print(f"     • Hora cámaras: {dev['hora_camaras_estado']}")
        if dev.get('credenciales_camaras'):
            _imprimir_campo_cascada("Claves cámaras", dev['credenciales_camaras'].replace(" | ", "\n"))
        if dev.get('estado_camaras'):
            _imprimir_campo_cascada("Estado cámaras", dev['estado_camaras'])

        # --- Sistema / almacenamiento ---
        if 'discos_hdd' in dev:
            print(f"     • Discos HDD    : {dev['discos_hdd']}")
        if dev.get('almacenamiento'):
            print(f"     • Almacenamiento: {dev['almacenamiento']}")
        if dev.get('alarmas_activas'):
            print(f"     • Alarmas activas: {dev['alarmas_activas']}")
        if dev.get('grabacion_estado'):
            _imprimir_campo_cascada("Grabación", dev['grabacion_estado'].replace(" | ", "\n"))
        if dev.get('capturas'):
            carpeta = os.path.dirname(next(iter(dev['capturas'].values())))
            faltan = _canales_sin_imagen(dev)
            print(f"     • Imágenes : {len(dev['capturas'])} canal(es) capturado(s) en {carpeta}"
                  + (" | sin imagen: " + ", ".join(f"Canal {c}" for c in faltan) if faltan else ""))
        if dev.get('revision_imagenes'):
            print(f"     • Revisión imágenes: {dev['revision_imagenes']}")
        if dev.get('ntp_estado'):
            print(f"     • NTP      : {dev['ntp_estado']}")
        if dev.get('reset_pwd'):
            print(f"     • Reset pwd: {dev['reset_pwd']}")
        if 'alarmas_in' in dev:
            print(f"     • Alarmas In    : {dev['alarmas_in']}")
        if 'alarmas_out' in dev:
            print(f"     • Alarmas Out   : {dev['alarmas_out']}")
        if dev.get('hora_equipo'):
            print(f"     • Hora equipo   : {dev['hora_equipo']}")

        # --- Acceso remoto / nube ---
        if dev.get('access_filter'):
            print(f"     • Filtro de acceso: {dev['access_filter']}")
        if dev.get('onvif_login_check'):
            print(f"     • Login ONVIF: {dev['onvif_login_check']}")
        if dev.get('sshd_estado'):
            print(f"     • SSH      : {dev['sshd_estado']}")
        if dev.get('upnp_estado'):
            print(f"     • UPnP     : {dev['upnp_estado']}")
        if dev.get('p2p_clasico_estado'):
            print(f"     • P2P clásico: {dev['p2p_clasico_estado']}")
        if dev.get('paas_estado'):
            print(f"     • Modo Cuenta (PaaS): {dev['paas_estado']}")
        if dev.get('recuperacion_clave'):
            print(f"     • Recuperación de contraseña: {dev['recuperacion_clave']}")
        if dev.get('audio_grabacion'):
            print(f"     • Audio    : {dev['audio_grabacion']}")
        if dev.get('marca_agua'):
            print(f"     • Marca de agua: {dev['marca_agua']}")
        if dev.get('snmp_estado'):
            print(f"     • SNMP     : {dev['snmp_estado']}")
        if dev.get('multicast_estado'):
            print(f"     • Multicast: {dev['multicast_estado']}")
        if dev.get('bloqueo_login_estado'):
            print(f"     • Bloqueo por intentos fallidos: {dev['bloqueo_login_estado']}")

        # --- Metadata de la auditoría ---
        print(f"     • Descripción   : {dev.get('camaras', 'N/D')}")
        print(f"     • Método   : {dev['metodo']}")
        if dev.get('correcciones'):
            _imprimir_campo_cascada("Corregido ahora", dev['correcciones'].replace(" | ", "\n"))
        if dev.get('cambio_historial'):
            print(f"     • Historial: {dev['cambio_historial']}")

        # --- Alertas de seguridad (al final, para que se vean como un
        # cierre/resumen de todo lo relevado arriba, en vez de interrumpir
        # la lectura de los datos del equipo a mitad de reporte) ---
        for alerta, recomendacion in dev.get('recomendaciones', []):
            print(f"     ⚠ ALERTA   : {alerta}")
            print(f"       → Sugerencia: {recomendacion}")
        print("-" * 80)

    # El resumen ejecutivo es un resumen de alertas de seguridad; en modo
    # Inventario no se calcularon, así que no tiene sentido mostrarlo (y
    # generar_resumen_ejecutivo daría todo en cero, lo que sería engañoso).
    if any('alertas' in dev for dev in resultados):
        print()
        for linea in generar_resumen_ejecutivo(resultados):
            print(linea)
    print("=" * 80)

    input("\nPresiona Enter para continuar...")


_COLOR_RIESGO = {"Alto": "F4C7C3", "Medio": "FCE8B2", "Bajo": "D9EAD3"}
_COLOR_RIESGO_FUERTE = {"Alto": "C0392B", "Medio": "D68910", "Bajo": "27AE60"}
_TEXTO_RIESGO = {
    "Alto": "Riesgo ALTO: hay problemas que conviene resolver cuanto antes.",
    "Medio": "Riesgo MEDIO: hay puntos a mejorar, sin urgencia inmediata.",
    "Bajo": "Riesgo BAJO: no se encontraron problemas relevantes.",
}

# Paleta y tipografía del informe Word.
_AZUL_OSCURO = "1F3864"
_AZUL_MEDIO = "2E75B6"
_GRIS_CABECERA = "D9E2F3"
_GRIS_FILA = "F2F2F2"
_GRIS_TEXTO = "595959"
_FUENTE = "Calibri"


def _sombrear_celda(celda, color_hex):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    sombra = OxmlElement("w:shd")
    sombra.set(qn("w:val"), "clear")
    sombra.set(qn("w:color"), "auto")
    sombra.set(qn("w:fill"), color_hex)
    celda._tc.get_or_add_tcPr().append(sombra)


def _rgb(hex_color):
    return RGBColor(int(hex_color[0:2], 16), int(hex_color[2:4], 16), int(hex_color[4:6], 16))


def _bordes_tabla(tabla, color="BFBFBF"):
    """Bordes finos grises en toda la tabla (el estilo por defecto no trae)."""
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    tbl_pr = tabla._tbl.tblPr
    bordes = OxmlElement("w:tblBorders")
    for lado in ("top", "left", "bottom", "right", "insideH", "insideV"):
        borde = OxmlElement(f"w:{lado}")
        borde.set(qn("w:val"), "single")
        borde.set(qn("w:sz"), "4")
        borde.set(qn("w:color"), color)
        bordes.append(borde)
    tbl_pr.append(bordes)


def _campo_word(parrafo, codigo):
    """Inserta un campo de Word (PAGE, NUMPAGES) que se actualiza solo."""
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    for tipo, texto in (("begin", None), (None, codigo), ("end", None)):
        run = parrafo.add_run()
        if tipo:
            fld = OxmlElement("w:fldChar")
            fld.set(qn("w:fldCharType"), tipo)
            run._r.append(fld)
        else:
            instr = OxmlElement("w:instrText")
            instr.set(qn("xml:space"), "preserve")
            instr.text = texto
            run._r.append(instr)


# Copia que se está generando (número y destinatario), para el aviso, la
# marca de agua y el registro de entregas. La fija _guardar_reporte_rapido.
_COPIA = {"numero": None, "destinatario": None}

_AVISO_LEGAL = (
    "Documento CONFIDENCIAL de difusión limitada, para uso exclusivo de su destinatario. Queda "
    "prohibida su reproducción, distribución o comunicación a terceros, total o parcial, sin "
    "autorización escrita del autor. Esta copia está numerada e identificada y su entrega queda "
    "registrada; su difusión no autorizada puede dar lugar a las acciones previstas en la Ley "
    "1/2019 de Secretos Empresariales, en la normativa de protección de datos y, en su caso, en "
    "los artículos 197 y siguientes del Código Penal.")
# País «Genérico» (idioma.es_espana() falso): el mismo aviso sin citar leyes españolas.
_AVISO_LEGAL_GENERICO = (
    "Documento CONFIDENCIAL de difusión limitada, para uso exclusivo de su destinatario. Queda "
    "prohibida su reproducción, distribución o comunicación a terceros, total o parcial, sin "
    "autorización escrita del autor. Esta copia está numerada e identificada y su entrega queda "
    "registrada; su difusión no autorizada puede dar lugar a las acciones previstas en la "
    "normativa aplicable de secretos empresariales y de protección de datos.")


def _sufijo(nombre):
    """Sufijo de un archivo del informe en el idioma elegido (idioma.sufijo_archivo)."""
    import idioma
    return idioma.sufijo_archivo(nombre)


def _aviso_legal():
    import idioma
    return _AVISO_LEGAL if idioma.es_espana() else _AVISO_LEGAL_GENERICO


def _siguiente_numero_copia():
    """'AAAA-NNNN': correlativo por año, que no se reinicia a mano ni al
    recompilar (vive en config.json), para que dos copias nunca compartan
    número. El primer año continúa desde el contador anterior (ultima_copia)."""
    anio = f"{date.today():%Y}"
    with _candado_fallos:
        config = _leer_config_usuario()
        por_anio = dict(config.get("copias_por_anio") or {})
        if anio not in por_anio:
            por_anio[anio] = int(config.get("ultima_copia") or 0) if not por_anio else 0
        por_anio[anio] += 1
        config["copias_por_anio"] = por_anio
        _guardar_config_usuario(config)
    return f"{anio}-{por_anio[anio]:04d}"


def _codigo_verificacion_copia(numero, destinatario, cliente):
    """4 caracteres que dependen del número, el destinatario y el cliente y de
    un secreto de esta PC: quien cambie el número o el destinatario en un PDF
    no puede rehacer el código (se comprueba con --verificar-copia)."""
    import hmac
    _huella_clave("")  # crea el secreto de esta PC si todavía no existe
    secreto = bytes.fromhex(_leer_config_usuario()["secreto_huellas"])
    texto = f"{numero}|{(destinatario or '').upper()}|{(cliente or '').upper()}"
    return hmac.new(secreto, texto.encode("utf-8"), hashlib.sha256).hexdigest()[:4].upper()


def _texto_copia():
    if not _COPIA.get("numero"):
        return None
    return (f"Copia nº {_COPIA['numero']}-{_COPIA['codigo']}"
            + (f" para {_COPIA['destinatario']}" if _COPIA.get("destinatario") else ""))


def _agregar_aviso_legal(documento):
    p = documento.add_paragraph()
    r = p.add_run(_aviso_legal() + (f" {_texto_copia()}." if _texto_copia() else ""))
    r.italic = True
    r.font.size = Pt(7.5)
    r.font.color.rgb = _rgb(_GRIS_TEXTO)


def _marca_de_agua(seccion, texto):
    """Texto en diagonal, gris claro, detrás del contenido de cada página."""
    from docx.oxml import parse_xml
    from xml.sax.saxutils import quoteattr
    xml = (
        '<w:r xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">'
        '<w:pict><v:shapetype id="_x0000_t136" coordsize="21600,21600" o:spt="136" adj="10800" '
        'path="m@7,l@8,m@5,21600l@6,21600e"><v:formulas><v:f eqn="sum #0 0 10800"/><v:f eqn="prod #0 2 1"/><v:f eqn="sum 21600 0 @1"/><v:f eqn="sum 0 0 @2"/><v:f eqn="sum 21600 0 @3"/><v:f eqn="if @0 @3 0"/><v:f eqn="if @0 21600 @1"/><v:f eqn="if @0 0 @2"/><v:f eqn="if @0 @4 21600"/><v:f eqn="mid @5 @6"/><v:f eqn="mid @8 @5"/><v:f eqn="mid @7 @8"/><v:f eqn="mid @6 @7"/><v:f eqn="sum @6 0 @5"/></v:formulas>'
        '<v:path textpathok="t" o:connecttype="custom" o:connectlocs="@9,0;@10,10800;@11,21600;@12,10800" '
        'o:connectangles="270,180,90,0"/><v:textpath on="t" fitshape="t"/>'
        '<o:lock v:ext="edit" text="t" shapetype="t"/></v:shapetype>'
        '<v:shape id="MarcaCopia" o:spid="_x0000_s2049" type="#_x0000_t136" '
        'style="position:absolute;margin-left:0;margin-top:0;width:470pt;height:60pt;rotation:315;'
        'z-index:-251654144;mso-position-horizontal:center;mso-position-horizontal-relative:margin;'
        'mso-position-vertical:center;mso-position-vertical-relative:margin" o:allowincell="f" '
        'fillcolor="#d9d9d9" stroked="f"><v:fill opacity=".5"/>'
        '<v:textpath style="font-family:&quot;Calibri&quot;;font-size:1pt" string=' + quoteattr(texto)
        + '/></v:shape></w:pict></w:r>')
    seccion.header.paragraphs[0]._p.append(parse_xml(xml))


def _preparar_estilos(documento, cliente, titulo="Informe de auditoría de videovigilancia"):
    """Fuente, márgenes, colores de títulos, encabezado y pie con páginas."""
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Cm
    normal = documento.styles["Normal"]
    normal.font.name = _FUENTE
    normal.font.size = Pt(10)
    normal.font.color.rgb = _rgb("262626")
    normal.paragraph_format.space_after = Pt(4)
    for nombre, tam, color in (("Title", 24, _AZUL_OSCURO), ("Heading 1", 15, _AZUL_OSCURO),
                               ("Heading 2", 12.5, _AZUL_MEDIO), ("Heading 3", 11, _AZUL_MEDIO)):
        estilo = documento.styles[nombre]
        estilo.font.name = _FUENTE
        estilo.font.size = Pt(tam)
        estilo.font.bold = True
        estilo.font.color.rgb = _rgb(color)
    for seccion in documento.sections:
        seccion.top_margin = seccion.bottom_margin = Cm(2)
        seccion.left_margin = seccion.right_margin = Cm(2)
        cab = seccion.header.paragraphs[0]
        cab.text = "CONFIDENCIAL – DIFUSIÓN LIMITADA · " + (f"{titulo} — {cliente}" if cliente else titulo)
        cab.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        for run in cab.runs:
            run.font.size = Pt(8)
            run.font.color.rgb = _rgb(_GRIS_TEXTO)
        pie = seccion.footer.paragraphs[0]
        pie.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pie.add_run((f"{_texto_copia()} · " if _texto_copia() else "Confidencial · ") + "Página ")
        _campo_word(pie, "PAGE")
        pie.add_run(" de ")
        _campo_word(pie, "NUMPAGES")
        for run in pie.runs:
            run.font.size = Pt(8)
            run.font.color.rgb = _rgb(_GRIS_TEXTO)
        if _texto_copia():
            _marca_de_agua(seccion, f"CONFIDENCIAL · {_texto_copia()}")


def _riesgo_global(resultados):
    niveles = [d.get("nivel_riesgo") for d in resultados if d.get("nivel_riesgo")]
    for nivel in ("Alto", "Medio", "Bajo"):
        if nivel in niveles:
            return nivel
    return None


def _nombre_equipo_cliente(dev):
    modelo = str(dev.get("modelo") or "").split(",")[0].strip() or "Equipo"
    nombre = dev.get("nombre_equipo")
    serial = dev.get("serial") if dev.get("serial") not in (None, "", "N/D") else None
    base = f"{nombre} · {modelo}" if nombre else modelo
    return f"{base} ({serial})" if serial else f"{base} - {dev.get('destino', '')}"


def _es_nombre_de_fabrica(nombre, dev=None):
    """True si el nombre del equipo es el que trae de fábrica ('XVR', 'NVR',
    'IPC'...) o su modelo/serie: no sirve como nombre del cliente (visto real
    26/11/2026: portada y copia 'para XVR')."""
    n = str(nombre or "").strip()
    if not n:
        return True
    if re.fullmatch(r"(?i)(xvr|nvr|dvr|hcvr|ipc|itc|sd|ptz|camera|cam|ipcamera|dahua|device|"
                    r"equipo)[\s_-]*\d*", n):
        return True
    dev = dev or {}
    return n.upper() in {str(dev.get(k) or "").split(",")[0].strip().upper()
                         for k in ("modelo", "serial") if dev.get(k)}


def _nombre_equipo_util(resultados):
    """Primer nombre de equipo que no es el de fábrica, para usar de cliente
    cuando no se indicó; None si ninguno sirve."""
    return next((d.get("nombre_equipo") for d in resultados or []
                 if not _es_nombre_de_fabrica(d.get("nombre_equipo"), d)), None)


def _agregar_portada(documento, resultados, modo_seguridad, cliente, autor):
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    # Portada compacta: en Modo Ciberseguridad el resumen para el cliente va en
    # la misma página, debajo (antes ocupaban una página cada uno).
    titulo = documento.add_paragraph()
    run = titulo.add_run("Informe de auditoría de videovigilancia")
    run.bold = True
    run.font.size = Pt(24)
    run.font.color.rgb = _rgb(_AZUL_OSCURO)
    sub = documento.add_paragraph()
    run = sub.add_run(cliente or "Equipos Dahua")
    run.font.size = Pt(16)
    run.font.color.rgb = _rgb(_AZUL_MEDIO)
    documento.add_paragraph()

    filas = [("Fecha", datetime.now().strftime("%d/%m/%Y %H:%M")),
             ("Equipos auditados", str(len(resultados))),
             ("Tipo de revisión", "Ciberseguridad e inventario" if modo_seguridad else "Inventario")]
    if autor:
        filas.insert(1, ("Realizado por", autor))
    sitio = _sitio_de(resultados)
    if sitio:
        filas.insert(1, ("Sitio", sitio))
    if cliente:
        filas.insert(1, ("Cliente", cliente))
    tabla = documento.add_table(rows=0, cols=2)
    _bordes_tabla(tabla, "FFFFFF")
    for etiqueta, valor in filas:
        celdas = tabla.add_row().cells
        celdas[0].text, celdas[1].text = etiqueta, valor
        celdas[0].paragraphs[0].runs[0].font.color.rgb = _rgb(_GRIS_TEXTO)
        celdas[1].paragraphs[0].runs[0].bold = True
    nivel = _riesgo_global(resultados) if modo_seguridad else None
    if nivel:
        documento.add_paragraph()
        banda = documento.add_table(rows=1, cols=1)
        celda = banda.rows[0].cells[0]
        puntos = [d["puntuacion"] for d in resultados if d.get("puntuacion") is not None]
        celda.text = f"Nivel de riesgo global: {nivel.upper()}" + (
            f"  ·  Puntuación {round(sum(puntos) / len(puntos))}/100" if puntos else "")
        p = celda.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.runs[0].bold = True
        p.runs[0].font.size = Pt(14)
        p.runs[0].font.color.rgb = _rgb("FFFFFF")
        _sombrear_celda(celda, _COLOR_RIESGO_FUERTE[nivel])
    # Sin salto de página también en Inventario: la portada son unas pocas
    # líneas y el anexo cabe debajo (antes la primera página quedaba casi vacía).
    documento.add_paragraph()


def problemas_para_cliente(dev, maximo=5):
    """Los problemas principales de un equipo en lenguaje sencillo: (título,
    qué hacer), primero los graves y sin repetir categoría."""
    alertas = dev.get("alertas") or []
    graves = [a for a in alertas if _es_alerta_grave(a)]
    resto = [a for a in alertas if a not in graves]
    vistos, problemas = set(), []
    for alerta in graves + resto:
        titulo = _categoria_alerta(alerta)
        if titulo in vistos:
            continue
        vistos.add(titulo)
        problemas.append((titulo, _recomendacion_para_alerta(alerta)))
        if len(problemas) >= maximo:
            break
    return problemas


def _agregar_resumen_cliente(documento, resultados):
    documento.add_heading("Resumen para el cliente", level=1)
    documento.add_paragraph(
        "Resultado de la revisión de cada equipo y lo que conviene hacer, de lo más "
        "importante a lo menos. El detalle técnico está en el anexo.")
    for dev in resultados:
        documento.add_heading(_nombre_equipo_cliente(dev), level=2)
        nivel = dev.get("nivel_riesgo") or "Bajo"
        tabla = documento.add_table(rows=1, cols=1)
        celda = tabla.rows[0].cells[0]
        celda.text = _TEXTO_RIESGO.get(nivel, nivel) + (
            f"  Puntuación de seguridad: {_texto_puntuacion(dev)}" if dev.get("puntuacion")
            is not None else "")
        celda.paragraphs[0].runs[0].bold = True
        _sombrear_celda(celda, _COLOR_RIESGO.get(nivel, "FFFFFF"))
        linea_ubic = _linea_ubicacion(dev)
        if linea_ubic:
            p = documento.add_paragraph()
            p.add_run("Ubicación: ").bold = True
            p.add_run(linea_ubic)

        problemas = problemas_para_cliente(dev)
        if not problemas:
            documento.add_paragraph("No se encontraron problemas de seguridad en esta revisión.")
        else:
            documento.add_paragraph()
            tabla = documento.add_table(rows=1, cols=3)
            _bordes_tabla(tabla)
            for celda, texto in zip(tabla.rows[0].cells, ("#", "Problema", "Qué hacer")):
                celda.text = texto
                celda.paragraphs[0].runs[0].bold = True
                _sombrear_celda(celda, _GRIS_CABECERA)
            for i, (titulo, accion) in enumerate(problemas, 1):
                celdas = tabla.add_row().cells
                celdas[0].text, celdas[1].text, celdas[2].text = str(i), titulo, accion
                celdas[1].paragraphs[0].runs[0].bold = True
            _anchos(tabla, (0.8, 5.2, 11))
            extra = len({_categoria_alerta(a) for a in dev.get("alertas") or []}) - len(problemas)
            if extra > 0:
                documento.add_paragraph(f"Y {extra} punto(s) menor(es) más, detallados en el anexo técnico.")
        if dev.get("correcciones"):
            p = documento.add_paragraph()
            p.add_run("Ya corregido durante la auditoría: ").bold = True
            p.add_run(dev["correcciones"].replace(" | ", "; "))


def _anchos(tabla, centimetros):
    from docx.shared import Cm
    from docx.oxml.ns import qn
    tabla.autofit = False
    # También la rejilla de la tabla: LibreOffice y el visor de Word en línea
    # usan esa y no el ancho de cada celda (salían columnas iguales).
    for col, ancho in zip(tabla._tbl.tblGrid.findall(qn("w:gridCol")), centimetros):
        col.set(qn("w:w"), str(int(ancho * 567)))
    for fila in tabla.rows:
        for celda, ancho in zip(fila.cells, centimetros):
            celda.width = Cm(ancho)


# Secciones del anexo: (título, [(etiqueta, clave)]). Mismo orden que la
# consola y el CSV.
_SECCIONES_ANEXO = [
    ("Identificación", [
        ("Nombre del equipo", "nombre_equipo"), ("Modelo", "modelo"), ("Serial", "serial"),
        ("Tipo", "tipo_dispositivo"), ("Firmware", "firmware"), ("CVE conocidos", "vulnerabilidades"),
        ("Conectado a", "destino"), ("Puerto", "puerto"), ("IP pública", "ip_publica"),
        ("Posible IP pública", "ip_publica_sin_confirmar"),
        ("IP pública de la red del PC", "ip_publica_red_pc"),
        ("Puertos del equipo", "puertos_equipo"), ("Web del equipo", "web_local"),
        ("Estado", "estado_init"), ("MAC", "mac"), ("Fabricante", "vendor"), ("Máscara", "submask"),
        ("Gateway", "gateway"), ("DHCP", "dhcp"), ("Definición", "definicion"),
        ("Grupo", "grupo_maquina"), ("País", "pais"), ("Origen", "origen")]),
    ("Ubicación", [
        ("Configurada en el equipo", "ubicacion_equipo"),
        ("Coordenadas del equipo", "coordenadas_equipo"),
        ("Aproximada por IP pública", "ubicacion_ip")]),
    ("Exposición y puertos", [
        ("Red (IP, máscara, puerta de enlace, DNS)", "red_estado"),
        ("Puertos de riesgo", "puertos_riesgo"), ("HTTPS", "https_estado"),
        ("Certificado de servidor DSS", "certificado_dss"),
        ("Autenticación RTSP", "rtsp_estado"), ("Desde internet", "exposicion_ip_publica"),
        ("Qué ve internet (Shodan)", "shodan"), ("DNS del equipo", "dns_estado"),
        ("Red del CCTV (aislamiento)", "aislamiento_red"),
        ("Reputación e intentos de acceso", "reputacion_ips")]),
    ("Usuarios", [
        ("Usuario autenticado", "usuarios"), ("Contraseña de admin", "clave_admin"),
        ("Usuarios en el equipo", "usuarios_detalle"),
        ("Usuarios ONVIF", "usuarios_onvif"), ("Permisos", "permisos_usuarios"),
        ("Cuentas sospechosas", "cuentas_sospechosas"),
        ("Cuentas sospechosas con accesos", "cuentas_en_uso"),
        ("Vistas también en", "cuentas_cruce"),
        ("Cuentas ONVIF sospechosas", "onvif_sospechosas"),
        ("Sesiones activas", "sesiones_activas")]),
    ("Registro de eventos", [
        ("Actividad reciente", "eventos_log")]),
    ("Canales y cámaras", [
        ("Nº de canales", "num_canales_txt"), ("Detalle de canales", "canales_detalle"),
        ("Nombres de canal", "titulos_canal"), ("Resolución de grabación", "resolucion_canal"),
        ("Cámaras IP", "camaras_ip"), ("Claves de cámaras", "credenciales_camaras"),
        ("P2P de las cámaras", "p2p_camaras"),
        ("Cámaras por internet", "camaras_internet"),
        ("Hora de las cámaras", "hora_camaras_estado"), ("Estado de cámaras", "estado_camaras")]),
    ("Grabación y sistema", [
        ("Discos", "discos_hdd"), ("Almacenamiento", "almacenamiento"),
        ("Grabación", "grabacion_estado"), ("Días guardados", "retencion"),
        ("Salud del disco", "salud_disco"), ("Alarmas activas", "alarmas_activas"),
        ("NTP", "ntp_estado"), ("Hora del equipo", "hora_equipo"),
        ("Diferencia de hora", "desfase_reloj"),
        ("Reset de contraseña", "reset_pwd"), ("Entradas de alarma", "alarmas_in"),
        ("Salidas de alarma", "alarmas_out")]),
    ("Acceso remoto y servicios", [
        ("Registro a plataformas", "registro_plataformas"),
        ("Mantenimiento y depuración", "mantenimiento_estado"),
        ("Filtro de acceso", "access_filter"), ("Login ONVIF", "onvif_login_check"),
        ("P2P sin contraseña", "p2p_sin_auth"), ("Envío de datos (correo, FTP/NAS, DNS)", "salidas_datos"),
        ("SSH", "sshd_estado"), ("Telnet", "telnet_estado"), ("DDNS", "ddns_estado"),
        ("UPnP", "upnp_estado"),
        ("P2P clásico", "p2p_clasico_estado"),
        ("Modo Cuenta (PaaS)", "paas_estado"),
        ("Recuperación de contraseña", "recuperacion_clave"), ("SNMP", "snmp_estado"),
        ("Grabación de audio", "audio_grabacion"), ("Marca de agua del video", "marca_agua"),
        ("Multicast", "multicast_estado"),
        ("Bloqueo por intentos fallidos", "bloqueo_login_estado")]),
    ("Datos de la auditoría", [
        ("Método", "metodo"), ("Corregido durante la auditoría", "correcciones"),
        ("Cambios en los datos vs. auditoría anterior", "cambios_datos"),
        ("Cambio vs. auditoría anterior", "cambio_historial")]),
]


# Campos con una línea por canal ("Canal N: valor"): en el Word se agrupan los
# canales seguidos con el mismo valor, para no ocupar páginas con 32 líneas.
_CAMPOS_POR_CANAL = ("titulos_canal", "estado_camaras", "resolucion_canal")
_ESTADOS_CAMARA = {"CONNECTED": "conectada", "EMPTY": "sin cámara",
                   "UNCONNECT": "desconectada", "DISCONNECTED": "desconectada"}


def _agrupar_por_canal(texto, clave=None):
    """'Canal 1: X\nCanal 2: X\nCanal 3: Y' -> 'Canales 1-2: X\nCanal 3: Y'. En
    los nombres de canal se omiten los de fábrica (ChannelN / CanalN)."""
    filas = [(int(n), v.strip()) for n, v in re.findall(r"Canal (\d+): ([^\n]+)", str(texto))]
    if not filas:
        return texto
    if clave == "estado_camaras":
        filas = [(n, _ESTADOS_CAMARA.get(v.upper(), v)) for n, v in filas]
    omitidos = 0
    if clave == "titulos_canal":
        propios = [(n, v) for n, v in filas
                   if not re.fullmatch(rf"(?i)(channel|canal|ch)\s*0*{n}", v)]
        if not propios:
            return "Todos con el nombre de fábrica (Channel/Canal + número)"
        omitidos = len(filas) - len(propios)
        filas = propios
    grupos = []
    for n, v in filas:
        if grupos and grupos[-1][2] == v and grupos[-1][1] == n - 1:
            grupos[-1][1] = n
        else:
            grupos.append([n, n, v])
    lineas = [(f"Canal {a}" if a == b else f"Canales {a}-{b}") + f": {v}" for a, b, v in grupos]
    if omitidos:
        lineas.append(f"(los otros {omitidos} canales tienen el nombre de fábrica)")
    return "\n".join(lineas)


def _red_legible(texto):
    """Solo para el informe: una interfaz por línea y, para bond0 (interfaz
    virtual que agrupa puertos y que en equipos de un solo puerto no se usa),
    una aclaración para que el cliente no la tome por una segunda conexión."""
    partes = [p.strip() for p in str(texto or "").split(" | ") if p.strip()]
    if not partes or not re.match(r"[\w.-]+( \(predeterminada\))?: IP ", partes[0]):
        return texto
    salida = []
    for p in partes:
        if re.match(r"bond\d", p) and "(predeterminada)" not in p.split(":")[0]:
            nota = ("interfaz virtual que agrupa puertos de red; no es la conexión en uso"
                    + (" y conserva la IP de fábrica de Dahua (192.168.1.108): que ningún otro "
                       "aparato de la red use esa IP" if "192.168.1.108" in p else ""))
            p += f" ({nota})"
        salida.append(p)
    return "\n".join(salida)


def _almacenamiento_legible(texto):
    """'/dev/sda0: 854.4/927.3 GB libres (Normal) | /dev/sda1: ...' -> resumen
    por disco físico y, debajo, el detalle de particiones. Los Dahua dividen
    los discos grandes en particiones de ~1 TB (sda0..sda3) y las llenan de a
    una: listadas sueltas parecían 4 discos (visto real 05/11/2026)."""
    crudas = re.findall(r"(?:^|\|)\s*(?:/dev/)?([^:|]+?): ([\d.]+)/([\d.]+) GB libres \(([^)]+)\)",
                        str(texto or ""))
    if not crudas:
        return texto
    partes = []
    for nombre, libre, total, estado in crudas:
        # "sda0".."sda3" son particiones del disco "sda"; "Disco 1" es un disco.
        m = re.fullmatch(r"([a-z]+)(\d+)", nombre.strip())
        base, num = (m.group(1), m.group(2)) if m else (nombre.strip(), "")
        partes.append((base, num, libre, total, estado))
    def gb(x):  # 3670 -> "3.670"
        return f"{x:,.0f}".replace(",", ".")

    discos = {}
    for base, num, libre, total, estado in partes:
        discos.setdefault(base, []).append((f"{base}{num}", float(libre), float(total), estado))
    lineas = []
    for base, parts in discos.items():
        libre = sum(p[1] for p in parts)
        total = sum(p[2] for p in parts)
        estados = sorted({p[3] for p in parts})
        pct = (libre / total * 100) if total else 0
        lineas.append(f"{base if base.lower().startswith('disco') else 'Disco ' + base}: {gb(total)} GB en total, {gb(libre)} GB libres ({pct:.0f} %) "
                      f"- {', '.join(estados)}")
        if len(parts) > 1:
            detalle = []
            for nombre, l, t, _e in parts:
                uso = "llena" if l < 1 else ("casi vacía" if t and l / t > 0.9
                                              else f"{gb(l)} de {gb(t)} GB libres")
                detalle.append(f"{nombre}: {uso}")
            lineas.append(f"  {len(parts)} particiones (se llenan de una en una): " + "; ".join(detalle))
    if len(discos) > 1:
        libre = sum(p[1] for ps in discos.values() for p in ps)
        total = sum(p[2] for ps in discos.values() for p in ps)
        lineas.insert(0, f"{len(discos)} discos: {gb(total)} GB en total, {gb(libre)} GB libres "
                         f"({libre / total * 100:.0f} %)")
    return "\n".join(lineas)


def _agregar_tabla_datos(documento, dev, campos, anchos=(4.5, 12.5)):
    filas = []
    es_p2p = str(dev.get("destino", "")).startswith("P2P")
    for etiqueta, clave in campos:
        valor = dev.get(clave)
        if valor in (None, "", "N/D"):
            # En equipos P2P la IP pública se espera siempre; si la sonda no la
            # obtuvo, se muestra la fila igual para que no parezca que falta.
            if clave == "ip_publica" and es_p2p:
                # Equipos solo en la nube DMSS: esa nube no da la IP pública
                # (comprobado 31/10/2026), no es que el equipo la oculte.
                valor = ("No disponible: el equipo está en la nube DMSS, que no informa la IP pública"
                         if "DMSS" in str(dev.get("metodo", "")) else "No informada por el equipo")
            else:
                continue
        texto = str(valor)
        if clave in ("vulnerabilidades", "grabacion_estado", "correcciones", "exposicion_ip_publica",
                     "eventos_log", "permisos_usuarios", "cambios_datos"):
            texto = texto.replace(" | ", "\n")
        elif clave in _CAMPOS_POR_CANAL:
            texto = _agrupar_por_canal(texto, clave)
        elif clave == "almacenamiento":
            texto = _almacenamiento_legible(texto)
        elif clave == "red_estado":
            texto = _red_legible(texto)
        elif clave == "clave_admin":
            texto = _clave_admin_legible(texto)
        filas.append((etiqueta, texto))
    if not filas:
        return False
    tabla = documento.add_table(0, 2)
    _bordes_tabla(tabla)
    for n, (etiqueta, texto) in enumerate(filas):
        celdas = tabla.add_row().cells
        celdas[0].text = etiqueta
        celdas[0].paragraphs[0].runs[0].bold = True
        _sombrear_celda(celdas[0], _GRIS_CABECERA)
        celdas[1].text = texto
        for p in celdas[1].paragraphs:
            for run in p.runs:
                run.font.size = Pt(9)
        if n % 2:
            _sombrear_celda(celdas[1], _GRIS_FILA)
    _anchos(tabla, anchos)
    return True


def _ruta_config_usuario():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "DahuaAuditor", "config.json")


def _leer_config_usuario():
    try:
        with open(_ruta_config_usuario(), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}


def _guardar_config_usuario(config):
    try:
        os.makedirs(os.path.dirname(_ruta_config_usuario()), exist_ok=True)
        with open(_ruta_config_usuario(), "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
    except OSError:
        log.debug("No se pudo guardar la configuración", exc_info=True)


# Intentos de login rechazados por contraseña, por equipo (serial o IP:puerto),
# para no bloquear la cuenta: los Dahua bloquean tras unos 5 fallos seguidos
# durante ~30 min (visto real 31/10/2026: "Bloquea tras 5 intento(s)").
_VENTANA_FALLOS_MIN = 30
_MAX_FALLOS_AUTOMATICO = 3
_candado_fallos = threading.Lock()


def _fallos_login_recientes(clave):
    limite = time.time() - _VENTANA_FALLOS_MIN * 60
    with _candado_fallos:
        marcas = _leer_config_usuario().get("fallos_login", {}).get(str(clave), [])
    return len([t for t in marcas if t >= limite])


def _registrar_login(clave, ok):
    """Anota un login rechazado por contraseña (ok=False) o borra el registro
    del equipo tras un login correcto (ok=True)."""
    if not clave or str(clave).startswith("127."):
        return  # el túnel P2P se registra por número de serie, no por 127.0.0.1
    limite = time.time() - _VENTANA_FALLOS_MIN * 60
    with _candado_fallos:
        config = _leer_config_usuario()
        fallos = config.get("fallos_login", {})
        if ok:
            if str(clave) not in fallos:
                return
            fallos.pop(str(clave), None)
        else:
            fallos[str(clave)] = [t for t in fallos.get(str(clave), []) if t >= limite] + [time.time()]
        config["fallos_login"] = {k: v for k, v in fallos.items() if v and max(v) >= limite}
        _guardar_config_usuario(config)


def _aviso_fallos_login(clave):
    """Texto de aviso si el equipo ya rechazó la contraseña hace poco, o None."""
    n = _fallos_login_recientes(clave)
    if not n:
        return None
    return (f"{clave} ya rechazó la contraseña {n} vez/veces en los últimos "
            f"{_VENTANA_FALLOS_MIN} min; tras unos 5 fallos el equipo bloquea la cuenta")


def _pedir_cliente_y_autor(resultados, preguntar=_entrada):
    """Datos de la portada del Word. El cliente propone el nombre del equipo;
    el autor (quien firma el informe) se recuerda para la próxima vez."""
    sugerido = next((d.get("nombre_equipo") for d in resultados if d.get("nombre_equipo")), "")
    texto = f" [Enter = {sugerido}]" if sugerido else " (Enter para omitir)"
    cliente = (preguntar(f"Cliente o instalación para la portada{texto}: ").strip()
               or sugerido or "").upper() or None
    config = _leer_config_usuario()
    previo = config.get("autor_informe", "").upper()
    texto = f" [Enter = {previo}]" if previo else " (Enter para omitir)"
    autor = preguntar(f"Realizado por (tu nombre o empresa){texto}: ").strip().upper() or previo or None
    if autor and autor != previo:
        config["autor_informe"] = autor
        _guardar_config_usuario(config)
    return cliente, autor


def _pedir_sitio(resultados, preguntar=_entrada):
    """Dónde está el equipo (dirección o lugar), para la portada, la firma («Lugar») y
    el cumplimiento, en mayúsculas como el cliente. Si ya viene (Excel u opción 11), no
    se pregunta. La ubicación por IP es solo aproximada: esta es la real."""
    if any(d.get("_sitio") for d in resultados):
        return _sitio_de(resultados)
    sitio = preguntar("Sitio donde está el equipo (dirección o lugar; Enter = omitir): "
                      ).strip().upper() or None
    if sitio:
        for dev in resultados:
            dev["_sitio"] = sitio
    return sitio


def _sha256_archivo(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def _guardar_evidencia(resultados, ruta_docx, guardados, cliente=None, autor=None):
    """Junto al informe: <base>_evidencia.json con lo leído del equipo en
    crudo (registro de eventos, usuarios sin contraseñas, sesiones, destinos)
    y <base>_huellas.txt con el SHA-256 de cada archivo del informe. Si alguien
    cambia luego un archivo, su huella deja de coincidir: sirve para mostrar
    que la evidencia no se tocó."""
    base = os.path.splitext(ruta_docx)[0]
    equipos = []
    for dev in resultados:
        equipos.append({
            "equipo": dev.get("serial") or dev.get("destino"),
            "destino": dev.get("destino"), "modelo": dev.get("modelo"),
            "firmware": dev.get("firmware"), "metodo": dev.get("metodo"),
            "hora_equipo": dev.get("hora_equipo"), "hora_pc_al_leerla": dev.get("_hora_pc"),
            "desfase_reloj": dev.get("desfase_reloj"),
            "usuarios": [{k: v for k, v in u.items() if k != "clave_huella"}
                         for u in (dev.get("_usuarios_lista") or [])],
            "usuarios_detalle": dev.get("usuarios_detalle"),
            "sesiones_activas": dev.get("sesiones_activas"),
            "salidas_datos": dev.get("salidas_datos"),
            "registro_eventos": dev.get("_evidencia_log") or [],
            "alertas": dev.get("alertas") or [],
            # quién autorizó revisar la red, cuándo, y lo que se vio (si se hizo)
            "movimiento_lateral": dev.get("movimiento_lateral"),
        })
    datos = {"generado": f"{datetime.now():%Y-%m-%d %H:%M:%S}", "cliente": cliente,
             "tecnico": autor, "programa": _version_programa(), "equipos": equipos}
    archivos = list(guardados)
    try:
        with open(base + _sufijo("_evidencia") + ".json", "w", encoding="utf-8") as f:
            json.dump(datos, f, ensure_ascii=False, indent=1, default=str)
        archivos.append(base + _sufijo("_evidencia") + ".json")
        # Todo lo del informe que está en su carpeta, también lo que no vuelve en
        # 'guardados' (visto real 12/11/2026: el _cumplimiento.docx al lado de su
        # PDF y el _ENS.pdf al lado del .docx quedaban sin huella).
        carpeta_inf, prefijo = os.path.split(base)
        for nombre_a in sorted(os.listdir(carpeta_inf or ".")):
            ruta_a = os.path.join(carpeta_inf, nombre_a)
            if nombre_a.startswith(prefijo) and not nombre_a.endswith(_sufijo("_huellas") + ".txt") \
                    and os.path.isfile(ruta_a):
                archivos.append(ruta_a)
        lineas = [f"Huellas SHA-256 del informe ({datos['generado']}, técnico: {autor or '—'}).",
                  "Para comprobar un archivo: certutil -hashfile <archivo> SHA256", ""]
        lineas += [f"{_sha256_archivo(a)}  {os.path.basename(a)}"
                   for a in dict.fromkeys(archivos) if os.path.exists(a)]
        with open(base + _sufijo("_huellas") + ".txt", "w", encoding="utf-8") as f:
            f.write("\n".join(lineas) + "\n")
        print(f"[✔] Evidencia y huellas SHA-256 en '{base}_evidencia.json' / '_huellas.txt'.")
    except OSError as e:
        _fallo_informe("guardar la evidencia y las huellas SHA-256", e)


# Lo que falló al guardar el último informe (gestionar_reportes lo vacía al empezar).
# Un informe sin evidencia ni huellas no acredita que no se alteró: no puede pasar en
# silencio (visto real 01/12/2026: el verificador decía «Informe guardado» y faltaban).
_FALLOS_INFORME = []
# Lo mismo para toda una tarea de la ventana (un lote son varios informes): lo vacía
# empezar_tarea_informes() y lo lee fallos_tarea_informes().
_FALLOS_TAREA = []


def _fallo_informe(que, error):
    """Anota y avisa de un paso del informe que falló: queda INCOMPLETO."""
    log.warning("Informe incompleto: no se pudo %s: %s", que, error, exc_info=True)
    _FALLOS_INFORME.append(f"no se pudo {que} ({error})")
    _FALLOS_TAREA.append(f"no se pudo {que} ({error})")
    print(f"[!!] INFORME INCOMPLETO: no se pudo {que}: {error}")


# Informes principales (PDF o, si no se pudo, .docx) guardados desde
# empezar_tarea_informes(), para que la ventana ofrezca abrirlos al terminar.
_INFORMES_TAREA = []


def empezar_tarea_informes():
    _FALLOS_TAREA.clear()
    _INFORMES_TAREA.clear()


def informes_tarea():
    """Rutas de los informes principales guardados desde empezar_tarea_informes(); el
    último es el consolidado si hubo varios equipos."""
    return [r for r in _INFORMES_TAREA if os.path.exists(r)]


def abrir_documento(ruta):
    """Abre un informe en esta PC: con el programa que tenga para los PDF y, si no hay
    ninguno (PC sin lector de PDF), con Microsoft Edge, que viene con Windows y abre los
    PDF. True si se pudo."""
    if not ruta or not os.path.exists(ruta):
        return False
    if os.name != "nt":
        try:
            subprocess.Popen(["xdg-open", ruta], stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
            return True
        except OSError:
            return False
    try:
        os.startfile(ruta)  # noqa: S606
        return True
    except OSError:  # sin programa asociado a .pdf (WinError 1155)
        log.info("Sin programa para abrir %s; se prueba con Edge", ruta, exc_info=True)
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
                 os.environ.get("LOCALAPPDATA")):
        edge = os.path.join(base or "", "Microsoft", "Edge", "Application", "msedge.exe")
        if base and os.path.exists(edge):
            try:
                subprocess.Popen([edge, os.path.abspath(ruta)])
                return True
            except OSError:
                log.debug("Edge no abrió %s", ruta, exc_info=True)
    try:   # el navegador predeterminado, como último recurso
        import pathlib
        return bool(webbrowser.open(pathlib.Path(os.path.abspath(ruta)).as_uri()))
    except Exception:
        log.debug("No se pudo abrir %s", ruta, exc_info=True)
        return False


def fallos_tarea_informes():
    """Lo que faltó en los informes desde empezar_tarea_informes() ([] si nada)."""
    return list(dict.fromkeys(_FALLOS_TAREA))


def _avisar_informe_incompleto():
    if _FALLOS_INFORME:
        print("\n[!!] ATENCIÓN: el informe está INCOMPLETO. No lo entregues así:")
        for f in _FALLOS_INFORME:
            print(f"    • {f}")
        print("    Revisa el registro (logs) y vuelve a generarlo.")


def _hay_operador_un_equipo(resultados, auto, consolidado):
    """¿Se puede ofrecer el movimiento lateral? Solo con alguien delante que pueda
    escribir AUTORIZO: las auditorías a mano (opciones 4/5/6) y la opción 11 con un
    solo equipo. Nunca en lotes, en el consolidado ni en --reporte (desatendido).
    Visto real 20/11/2026: con la opción 11 no salía, porque usa el camino automático.
    La ventana del verificador no tiene consola: pasa en auto["_preguntar"] cómo
    preguntar (un cuadro en la ventana) y así también sale en su auditoría completa."""
    if consolidado:
        return False
    if auto is not None and callable(auto.get("_preguntar")):
        return not auto.get("_lote") and len(resultados) == 1
    if not _interactivo():
        return False
    if auto is None:
        return True
    return bool(auto.get("_operador_presente")) and not auto.get("_lote") \
        and len(resultados) == 1


def _movimiento_lateral_interactivo(resultados, preguntar=None, ip_local_hacia=None,
                                    explorar=None):
    """Por cada equipo con una puerta de entrada: qué sabe de la red y, solo si el
    técnico escribe AUTORIZO para esa red (y este PC está en ella), qué se ve de los
    demás equipos sin contraseña. Ver movimiento_lateral.py (solo mirar)."""
    import movimiento_lateral as ml
    preguntar = preguntar or _entrada
    ip_local_hacia = ip_local_hacia or _ip_local_hacia
    explorar = explorar or ml.explorar_red
    tecnico = _leer_config_usuario().get("autor_informe")
    for dev in resultados:
        if not ml.puertas_de_entrada(dev.get("alertas") or [], dev):
            continue
        red, ip, motivo = ml.red_a_revisar(dev, ip_local_hacia)
        autorizacion, equipos = None, []
        if red is not None and not getattr(ml, "EXPLORAR_DISPONIBLE", True):
            red, motivo = None, ("el Verificador Dahua solo mira el equipo auditado, no "
                                 "otros equipos de la red (eso lo hace el Auditor)")
        if red is not None:
            autorizacion = ml.pedir_autorizacion(red, None, tecnico, preguntar)
            if autorizacion is None:
                motivo = "el técnico no dio autorización para revisar la red"
            else:
                log.info("Movimiento lateral: red %s autorizada por %s a las %s", red,
                         tecnico or "—", autorizacion["fecha"])
                print(f"[i] Revisando la red {red} solo mirando (1-3 minutos)...")
                try:
                    equipos = explorar(red, autorizacion, excluir=[ip],
                                       ip_local=ip_local_hacia(ip),
                                       puertas_enlace=ml._dns_y_puertas(dev.get("red_estado"))[1])
                except ml.SinAutorizacion as e:
                    motivo = str(e)
                except Exception as e:
                    log.info("Movimiento lateral: la revisión falló", exc_info=True)
                    motivo = f"la revisión de la red falló ({e})"
        else:
            print(f"[i] {dev.get('serial') or dev.get('destino')}: tiene puerta de entrada, "
                  f"pero no reviso su red: {motivo}.")
        res = ml.analizar(dev, equipos, autorizacion, motivo,
                          ip_auditor=ip_local_hacia(ip) if ip else None)
        dev["movimiento_lateral"] = res
        dev["movimiento_lateral_resumen"] = ml.resumen_csv(res)
        print(f"[i] {res['resumen']}")


def _guardar_movimiento_lateral(resultados, ruta_docx, cliente=None):
    """<base>_movimiento_lateral.txt junto al informe (entra en las huellas)."""
    import movimiento_lateral as ml
    hechos = [dev for dev in resultados if dev.get("movimiento_lateral")]
    if not hechos:
        return []
    base = os.path.splitext(ruta_docx)[0]
    partes = []
    for dev in hechos:
        res = dev["movimiento_lateral"]
        if res.get("autorizacion") and cliente and not res["autorizacion"].get("cliente"):
            res["autorizacion"]["cliente"] = cliente
        partes.append(ml.informe_texto(res))
    ruta = base + _sufijo("_movimiento_lateral") + ".txt"
    try:
        with open(ruta, "w", encoding="utf-8") as f:
            import idioma  # en inglés o país Genérico, el .txt también
            f.write(idioma.traducir(("\n" + "=" * 78 + "\n\n").join(partes)))
    except OSError as e:
        print(f"[-] No se pudo guardar '{ruta}': {e}")
        return []
    print(f"[✔] Qué vería un atacante desde el grabador: '{ruta}'.")
    return [ruta]


def _pedir_cliente_y_tecnico(preguntar=_entrada):
    """Opción 11: cliente y técnico para la portada, antes de auditar. El
    técnico se recuerda para la próxima vez; el cliente no (cambia cada vez)."""
    # En mayúsculas, como se escriben en los informes (pedido del usuario).
    cliente = preguntar("Nombre del cliente (Enter = nombre del equipo): ").strip().upper() or None
    sitio = preguntar("Sitio donde está el equipo (Enter = omitir): ").strip().upper() or None
    destinatario = preguntar("Copia entregada a (persona o entidad; Enter = el cliente): "
                             ).strip().upper() or None
    config = _leer_config_usuario()
    previo = config.get("autor_informe", "").upper()
    texto = f" [Enter = {previo}]" if previo else ""
    tecnico = preguntar(f"Técnico que genera el reporte{texto}: ").strip().upper() or previo or None
    if tecnico and tecnico != previo:
        config["autor_informe"] = tecnico
        _guardar_config_usuario(config)
    return cliente, tecnico, sitio, destinatario


def _limpiezas_recientes(dev, dias=30):
    """Líneas de los registros de limpieza guiada (opción 14) de este equipo
    en los últimos 'dias', para contarle al cliente lo que ya se hizo."""
    equipo = str(dev.get("serial") or "").replace(":", "_")
    carpeta = _carpeta_reportes()
    if not equipo or not os.path.isdir(carpeta):
        return []
    lineas = []
    for archivo in sorted(glob.glob(os.path.join(carpeta, f"{glob.escape(equipo)}_limpieza_*.txt"))):
        if time.time() - os.path.getmtime(archivo) > dias * 86400:
            continue
        try:
            with open(archivo, encoding="utf-8") as f:
                cabecera, _, cuerpo = f.read().partition("\n\n")
        except OSError:
            continue
        fecha = re.search(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2})", cabecera)
        for linea in cuerpo.splitlines():
            if re.search(r"BORRADA|CAMBIADA|DESACTIVADO|PEDIDO", linea):
                lineas.append(f"{fecha.group(1) if fecha else ''}: {linea}".strip(": "))
    return lineas


def _hay_word():
    """¿Hay Microsoft Word instalado (su objeto COM registrado)?"""
    if os.name != "nt":
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, r"Word.Application\CLSID"):
            return True
    except OSError:
        return False


def _word_a_pdf(ruta_docx):
    """El PDF del .docx. Con el Word instalado si lo hay (sale idéntico al Word) y, si
    no hay Word o falla, con docx_a_pdf (fpdf2, que va dentro del programa): así hay
    PDF también en una PC sin Office. Devuelve la ruta del PDF o None si no se pudo."""
    pdf = _pdf_con_word(ruta_docx) if _hay_word() else None
    if pdf:
        return pdf
    try:
        import docx_a_pdf
    except ImportError:
        log.debug("Sin docx_a_pdf", exc_info=True)
        return None
    pdf = docx_a_pdf.convertir(ruta_docx)
    if pdf:
        log.info("PDF hecho sin Word: %s", pdf)
    return pdf


def _pdf_con_word(ruta_docx):
    """Convierte con el Word instalado (sin paquetes extra, por PowerShell).
    Devuelve la ruta del PDF o None si no hay Word o falló."""
    pdf = os.path.splitext(ruta_docx)[0] + ".pdf"
    script = ("$w = New-Object -ComObject Word.Application; $w.Visible = $false; "
              "try { $d = $w.Documents.Open($env:DOCX_ORIGEN, $false, $true); "
              "$d.SaveAs([ref]$env:PDF_DESTINO, [ref]17); $d.Close($false) } "
              "finally { $w.Quit() }")
    entorno = dict(os.environ, DOCX_ORIGEN=os.path.abspath(ruta_docx),
                   PDF_DESTINO=os.path.abspath(pdf))
    try:
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       env=entorno, capture_output=True, timeout=120,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        log.debug("Conversión a PDF falló", exc_info=True)
        return None
    return pdf if os.path.exists(pdf) else None


def _filas_antes_despues(dev, reg):
    """[(dato, antes, ahora)] entre la auditoría guardada 'reg' (historial) y
    la de ahora, para el informe de cierre."""
    datos = reg.get("datos") or {}

    def cuentas(texto):
        return ", ".join(re.findall(r"(\S+) \(", str(texto or ""))) or "ninguna"

    def p2p(texto):
        return "acepta sin contraseña" if str(texto or "").startswith("SÍ") else "exige contraseña" \
            if texto else "—"

    def expuesto(alertas):
        return "sí" if any("ABIERTO EN INTERNET" in a for a in alertas or []) else "no"

    alertas_antes = reg.get("alertas") or []
    alertas_ahora = dev.get("alertas") or []
    return [
        ("Nivel de riesgo", _calcular_nivel_riesgo(alertas_antes), dev.get("nivel_riesgo") or "—"),
        ("Cuentas sospechosas", cuentas(datos.get("cuentas_sospechosas")),
         cuentas(dev.get("cuentas_sospechosas"))),
        ("Acceso P2P", p2p(datos.get("p2p_sin_auth")), p2p(dev.get("p2p_sin_auth"))),
        ("Login abierto en internet", expuesto(alertas_antes), expuesto(alertas_ahora)),
        ("Problemas detectados", str(len(alertas_antes)), str(len(alertas_ahora))),
    ]


def _agregar_antes_despues(documento, dev, hubo_limpieza=False):
    """Tabla 'antes / ahora' contra la auditoría anterior del mismo equipo,
    si la hay y cambió algo (o se hizo una limpieza): sirve de cierre del
    trabajo para el cliente."""
    reg = _cargar_historial().get(_clave_historial(dev))
    if not reg:
        return
    filas = _filas_antes_despues(dev, reg)
    if not hubo_limpieza and all(a == b for _d, a, b in filas):
        return
    p = documento.add_paragraph()
    p.add_run(f"Antes y después (auditoría del {str(reg.get('fecha') or '?')[:16]} → ahora):").bold = True
    tabla = documento.add_table(rows=1, cols=3)
    _bordes_tabla(tabla)
    for celda, texto in zip(tabla.rows[0].cells, ("", "Antes", "Ahora")):
        celda.text = texto
        if texto:
            celda.paragraphs[0].runs[0].bold = True
        _sombrear_celda(celda, _GRIS_CABECERA)
    for dato, antes, ahora in filas:
        celdas = tabla.add_row().cells
        celdas[0].text, celdas[1].text, celdas[2].text = dato, antes, ahora
        if antes != ahora:
            celdas[2].paragraphs[0].runs[0].bold = True
    _anchos(tabla, (5, 6, 6))
    documento.add_paragraph()


def _sitio_de(resultados):
    """El sitio (lugar donde está el equipo) indicado para el informe, o None."""
    return next((d.get("_sitio") for d in resultados if d.get("_sitio")), None)


def _agregar_casilla(parrafo, etiqueta):
    """Casilla de verificación de Word (control de contenido): se marca y
    desmarca con un clic en el .docx. En el PDF queda dibujada (☐)."""
    from docx.oxml import parse_xml
    sdt = parse_xml(
        '<w:sdt xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:w14="http://schemas.microsoft.com/office/word/2010/wordml">'
        '<w:sdtPr><w14:checkbox><w14:checked w14:val="0"/>'
        '<w14:checkedState w14:val="2612" w14:font="MS Gothic"/>'
        '<w14:uncheckedState w14:val="2610" w14:font="MS Gothic"/></w14:checkbox></w:sdtPr>'
        '<w:sdtContent><w:r><w:rPr><w:rFonts w:ascii="MS Gothic" w:eastAsia="MS Gothic" '
        'w:hAnsi="MS Gothic"/></w:rPr><w:t>\u2610</w:t></w:r></w:sdtContent></w:sdt>')
    parrafo._p.append(sdt)
    parrafo.add_run(f" {etiqueta}   ")


def _agregar_bloque_firma(documento, autor=None, lugar=None):
    """Recuadro final reservado para la firma del técnico: a mano en papel o
    con firma digital (AutoFirma / Adobe la colocan sobre este espacio)."""
    from docx.shared import Cm
    documento.add_paragraph()
    p = documento.add_paragraph()
    p.paragraph_format.keep_with_next = True
    p.add_run("Firma del técnico").bold = True
    tabla = documento.add_table(rows=1, cols=2)
    _bordes_tabla(tabla)
    datos, firma = tabla.rows[0].cells
    datos.text = (f"Nombre: {autor or '________________________'}\n"
                  f"Fecha: {datetime.now():%d/%m/%Y}\n"
                  f"Lugar: {lugar or '________________________'}")
    firma.text = "Firma:"
    for _ in range(4):  # alto suficiente para una firma visible
        firma.add_paragraph()
    _anchos(tabla, (8, 9))
    for fila in tabla.rows:
        fila.cells[0].paragraphs[0].paragraph_format.keep_with_next = True


def exportar_resumen_cliente(resultados, ruta_docx, cliente=None, autor=None):
    """Resumen corto para mandar al cliente (aparte del Word técnico): riesgo,
    problemas principales en lenguaje sencillo, indicios de compromiso y lo
    que ya se hizo. Se guarda en PDF (con Word o, sin Word, con docx_a_pdf); si no se pudo
    pasar a PDF, en .docx.
    Devuelve la ruta del archivo o None."""
    try:
        documento = docx.Document()
        _preparar_estilos(documento, cliente)
        titulo = documento.add_paragraph()
        run = titulo.add_run("Resumen de seguridad de videovigilancia")
        run.bold = True
        run.font.size = Pt(20)
        run.font.color.rgb = _rgb(_AZUL_OSCURO)
        filas = [("Cliente", cliente or _nombre_equipo_util(resultados) or "Sin indicar"),
                 ("Sitio", _sitio_de(resultados) or "—"),
                 ("Técnico", autor or "—"), ("Fecha", f"{datetime.now():%d/%m/%Y %H:%M}")]
        tabla = documento.add_table(rows=0, cols=2)
        _bordes_tabla(tabla, "FFFFFF")
        for etiqueta, valor in filas:
            celdas = tabla.add_row().cells
            celdas[0].text, celdas[1].text = etiqueta, valor
            celdas[1].paragraphs[0].runs[0].bold = True
        _agregar_aviso_legal(documento)
        _agregar_resumen_cliente(documento, resultados)
        for dev in resultados:
            sospechosas = [n for n, _m in _cuentas_sospechosas(dev)]
            if sospechosas:
                p = documento.add_paragraph()
                p.add_run("Accesos no autorizados: ").bold = True
                p.add_run(f"en {_nombre_equipo_cliente(dev)} hay cuentas de administrador que no "
                          f"parecen del cliente ({', '.join(sospechosas)}). Si nadie las reconoce, "
                          "alguien ajeno tuvo acceso al equipo y hay que limpiarlo.")
            ml_res = dev.get("movimiento_lateral") or {}
            if ml_res.get("puertas"):
                p = documento.add_paragraph()
                p.add_run("Qué podría alcanzar un intruso: ").bold = True
                p.add_run(_texto_movimiento_lateral_cliente(dev, ml_res))
            hechas = _limpiezas_recientes(dev)
            _agregar_antes_despues(documento, dev, bool(hechas))
            if hechas:
                p = documento.add_paragraph()
                p.add_run("Ya realizado: ").bold = True
                for linea in hechas:
                    documento.add_paragraph(linea, style="List Bullet")
        documento.add_paragraph(
            "El informe técnico completo, con el detalle de cada punto, se entrega aparte.")
        _agregar_bloque_firma(documento, autor, _sitio_de(resultados))
        documento.save(ruta_docx)
    except Exception as e:
        log.debug("Resumen para el cliente", exc_info=True)
        print(f"[-] No se pudo armar el resumen para el cliente: {e}")
        return None
    pdf = _word_a_pdf(ruta_docx)
    if pdf:
        try:
            os.remove(ruta_docx)
        except OSError:
            pass
        print(f"[✔] Resumen para el cliente en PDF: '{pdf}'.")
        return pdf
    print(f"[✔] Resumen para el cliente (Word; no se pudo pasar a PDF): '{ruta_docx}'.")
    return ruta_docx


# ==========================================
# INFORME DE CUMPLIMIENTO NORMATIVO
# ==========================================
# Referencias orientativas: el informe lo aclara y no sustituye una auditoría
# formal del ENS ni asesoría jurídica.
_COLOR_ESTADO = {"Cumple": "D9EAD3", "No cumple": "F4C7C3", "Mejorable": "FCE8B2",
                 "No verificable": "EDEDED"}


def _alertas_con(dev, *prefijos):
    return [a for a in dev.get("alertas") or [] if any(p in a for p in prefijos)]


def _requisitos_cumplimiento(dev):
    """[(requisito, normas, estado, evidencia)] de un equipo, a partir de lo
    que ya leyó la auditoría. Estado: Cumple / No cumple / Mejorable /
    No verificable (dato que no se pudo leer en remoto)."""
    filas = []

    def fila(req, normas, estado, evidencia):
        filas.append((req, normas, estado, str(evidencia or "—")[:400]))

    # 1. Plazo de conservación de las imágenes
    m = re.match(r"Guarda (\d+) día", str(dev.get("retencion") or ""))
    if m:
        dias = int(m.group(1))
        fila("Conservación de las imágenes como máximo un mes",
             "LOPDGDD art. 22.3; RGPD art. 5.1.e", "Cumple" if dias <= 31 else "No cumple",
             dev.get("retencion"))
    else:
        fila("Conservación de las imágenes como máximo un mes", "LOPDGDD art. 22.3; RGPD art. 5.1.e",
             "No verificable", dev.get("retencion") or "no se pudo leer la grabación más antigua")

    # 2. Autenticación robusta
    debil = dev.get("alerta_credenciales")
    veredicto = str(dev.get("clave_admin") or "")
    if debil:
        estado, evid = "No cumple", debil
    elif veredicto.startswith("mejorable: "):
        estado, evid = "Mejorable", "la contraseña de admin " + veredicto.split(": ", 1)[1]
    else:
        estado = "Cumple"
        evid = ("la contraseña de admin es robusta" if veredicto == "robusta" else
                "la contraseña usada no es vacía, igual al usuario ni de las más comunes"
                + (" ni de la lista de débiles de Dahua" if _cargar_debiles_dahua()[0] else ""))
    fila("Contraseña robusta en la cuenta de administración",
         "RGPD art. 32; ENS op.acc.5 / op.acc.6; ISO 27001 A.5.17", estado, evid)

    # 3. Bloqueo por intentos fallidos
    bloqueo = str(dev.get("bloqueo_login_estado") or "")
    if "SIN límite" in bloqueo:
        estado = "No cumple"
    elif "Bloquea tras" in bloqueo:
        estado = "Cumple"
    else:
        estado = "No verificable"
    fila("Bloqueo de la cuenta tras intentos fallidos", "ENS op.acc.5; ISO 27001 A.8.5",
         estado, bloqueo or "no informado por el equipo")

    # 4. Cuentas identificadas y autorizadas
    sospechosas = dev.get("cuentas_sospechosas") or dev.get("onvif_sospechosas")
    por_defecto = _alertas_con(dev, "USUARIO POR DEFECTO PRESENTE")
    if sospechosas:
        estado, evid = "No cumple", f"cuentas sin justificar: {sospechosas}"
    elif por_defecto:
        estado, evid = "Mejorable", "sigue la cuenta de fábrica 'admin' (conviene una nominal)"
    elif dev.get("usuarios_detalle"):
        estado, evid = "Cumple", dev.get("usuarios_detalle")
    else:
        estado, evid = "No verificable", "no se pudo leer la lista de usuarios"
    fila("Solo cuentas identificadas y autorizadas", "ENS op.acc.1 / op.acc.2; ISO 27001 A.5.18",
         estado, evid)

    # 5. Actualizaciones de seguridad
    fw = _alertas_con(dev, "FIRMWARE DESACTUALIZADO", "VULNERABILIDADES CONOCIDAS",
                      "CÁMARAS IP CON FIRMWARE ANTIGUO")
    fila("Firmware actualizado y sin vulnerabilidades conocidas",
         "ENS op.exp.4; ISO 27001 A.8.8; RGPD art. 32",
         "No cumple" if fw else ("Cumple" if dev.get("firmware") else "No verificable"),
         "; ".join(a.split(":")[0] if len(a) > 120 else a for a in fw) or dev.get("firmware"))

    # 6. Exposición a internet / perímetro
    expo = _alertas_con(dev, "LOGIN DEL EQUIPO ABIERTO EN INTERNET", "TÚNEL P2P SIN CONTRASEÑA",
                        "LOGIN DE CÁMARAS ABIERTO EN INTERNET", "PUERTOS ABIERTOS EN INTERNET",
                        "EXPUESTO DIRECTAMENTE")
    sabe = dev.get("exposicion_ip_publica") or dev.get("p2p_sin_auth") or dev.get("camaras_internet")
    fila("Sin accesos de administración abiertos a internet",
         "ENS mp.com.1; ISO 27001 A.8.20; RGPD art. 32",
         "No cumple" if expo else ("Cumple" if sabe else "No verificable"),
         "; ".join(a.split(";")[0] for a in expo) or sabe or "no se pudo comprobar desde internet")

    # 7. Cifrado de las comunicaciones
    https = str(dev.get("https_estado") or "")
    sin_https = _alertas_con(dev, "SIN HTTPS")
    fila("Acceso web cifrado (HTTPS)", "ENS mp.com.2; ISO 27001 A.8.24",
         "No cumple" if sin_https else ("Cumple" if https and not https.startswith("N/D") else
                                        "No verificable"),
         (sin_https[0] if sin_https else https) or "no se comprobó (acceso por túnel P2P)")

    # 8. Registro de actividad
    log_txt = str(dev.get("eventos_log") or "")
    borrado = _alertas_con(dev, "REGISTRO DE EVENTOS BORRADO")
    fila("Registro de la actividad de los usuarios conservado", "ENS op.exp.8; ISO 27001 A.8.15",
         "No cumple" if borrado else ("Cumple" if log_txt and not _dato_falta(log_txt) else
                                      "No verificable"),
         (borrado[0] if borrado else log_txt[:200]) or "no se pudo leer el registro")

    # 9. Sincronización horaria
    ntp = str(dev.get("ntp_estado") or "")
    reloj = _alertas_con(dev, "RELOJ DESINCRONIZADO", "NTP DESHABILITADO")
    fila("Hora sincronizada (validez de las grabaciones como prueba)",
         "ENS op.exp.8; ISO 27001 A.8.17",
         "No cumple" if reloj else ("Cumple" if "Habilitado" in ntp else "No verificable"),
         "; ".join(reloj) or ntp or dev.get("desfase_reloj"))

    # 10. Disponibilidad de la grabación
    graba = _alertas_con(dev, "SIN DISCO", "GRABACIÓN DETENIDA", "DISCO CON PROBLEMAS",
                         "ALMACENAMIENTO EN RIESGO", "NINGUNA CÁMARA CONECTADA")
    grab_txt = dev.get("grabacion_estado")
    fila("Grabación continua y almacenamiento en buen estado",
         "UNE-EN 62676-1-1; ENS mp.info.6 (copias)/op.cont; RGPD art. 32.1.b",
         "No cumple" if graba else ("Cumple" if grab_txt and not _dato_falta(grab_txt) else
                                    "No verificable"),
         "; ".join(a.split("(")[0] for a in graba) or grab_txt)

    # 11. Servicios innecesarios
    serv = _alertas_con(dev, "UPNP HABILITADO", "SNMP HABILITADO", "TELNET", "PUERTO CRÍTICO EXPUESTO",
                        "SERVICIOS DE DEPURACIÓN", "REGISTRO AUTOMÁTICO A UNA PLATAFORMA")
    fila("Servicios innecesarios deshabilitados (UPnP, SNMP, Telnet, depuración)",
         "ENS op.exp.2; ISO 27001 A.8.9",
         "No cumple" if serv else ("Cumple" if dev.get("upnp_estado") or dev.get("snmp_estado")
                                   else "No verificable"),
         "; ".join(a.split(":")[0] for a in serv) or "no se encontraron servicios de riesgo activos")
    return filas


_COMPROBACIONES_PRESENCIALES = [
    ("Carteles de \"zona videovigilada\" visibles en los accesos, con el responsable y cómo "
     "ejercer los derechos", "LOPDGDD art. 22.4; RGPD art. 13"),
    ("Las cámaras no captan la vía pública más allá de lo imprescindible ni zonas privadas",
     "LOPDGDD art. 22.2"),
    ("Registro de actividades del tratamiento con la videovigilancia incluida", "RGPD art. 30"),
    ("Contrato de encargado del tratamiento con la empresa de mantenimiento", "RGPD art. 28"),
    ("Grabador en un lugar cerrado y con acceso restringido", "ENS mp.if.1; ISO 27001 A.7.2"),
    ("Monitores no visibles por el público", "RGPD art. 32; ISO 27001 A.7.7"),
    ("Procedimiento para entregar imágenes a las Fuerzas y Cuerpos de Seguridad o a un juzgado",
     "LOPDGDD art. 22.3"),
    ("Delegado de Protección de Datos designado (obligatorio en la administración pública)",
     "RGPD art. 37"),
]


# Plazo de cada tarea del plan de acción según la alerta: lo grave, ya.
_PLAZOS_PLAN = (("Inmediata", 0), ("Alta", 30), ("Media", 90))


def _prioridad_de_alerta(alerta):
    if any(p in alerta for p in ("CUENTAS CON SEÑALES DE ATAQUE", "CUENTAS SOSPECHOSAS",
                                 "CUENTAS ONVIF SOSPECHOSAS", "TÚNEL P2P SIN CONTRASEÑA",
                                 "LOGIN DEL EQUIPO ABIERTO", "LOGIN DE CÁMARAS ABIERTO",
                                 "CREDENCIALES", "USUARIO NUEVO DESDE")):
        return "Inmediata"
    if _es_alerta_grave(alerta) or "FIRMWARE DESACTUALIZADO" in alerta:
        return "Alta"
    return "Media"


def exportar_plan_accion(resultados, ruta, cliente=None, autor=None):
    """Excel con una tarea por hallazgo: prioridad, plazo, qué hacer, y
    columnas para el responsable, el estado y la fecha de cierre, para hacer
    el seguimiento de la corrección con el cliente."""
    if not OPENPYXL_DISPONIBLE:
        return None
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation
    try:
        libro = openpyxl.Workbook()
        hoja = libro.active
        hoja.title = "Plan de acción"
        hoja.append([f"Plan de acción — {cliente or 'videovigilancia'}"])
        hoja["A1"].font = Font(bold=True, size=14)
        hoja.append([f"Elaborado por {autor or '—'} el {datetime.now():%d/%m/%Y} a partir de la "
                     f"auditoría de seguridad"])
        hoja.append([])
        cabecera = ["Nº", "Prioridad", "Plazo", "Equipo", "Hallazgo", "Qué hacer", "Detalle",
                    "Responsable", "Estado", "Fecha de cierre"]
        hoja.append(cabecera)
        fila_cab = hoja.max_row
        for i, ancho in enumerate((5, 11, 12, 26, 32, 60, 60, 18, 13, 14), 1):
            celda = hoja.cell(row=fila_cab, column=i)
            celda.font = Font(bold=True)
            celda.fill = PatternFill("solid", fgColor=_GRIS_CABECERA)
            hoja.column_dimensions[openpyxl.utils.get_column_letter(i)].width = ancho
        colores = {"Inmediata": "F4C7C3", "Alta": "FCE8B2", "Media": "D9EAD3"}
        orden = {nombre: n for n, (nombre, _d) in enumerate(_PLAZOS_PLAN)}
        dias = dict(_PLAZOS_PLAN)
        tareas = []
        for dev in resultados:
            vistos = set()
            for alerta in dev.get("alertas") or []:
                categoria = _categoria_alerta(alerta)
                if categoria in vistos:
                    continue
                vistos.add(categoria)
                tareas.append((_prioridad_de_alerta(alerta), _nombre_equipo_cliente(dev),
                               categoria, _recomendacion_para_alerta(alerta), alerta))
        tareas.sort(key=lambda t: orden[t[0]])
        validacion = DataValidation(type="list", formula1='"Pendiente,En curso,Hecho,Descartado"')
        hoja.add_data_validation(validacion)
        for n, (prioridad, equipo, categoria, accion, detalle) in enumerate(tareas, 1):
            plazo = (date.today() + timedelta(days=dias[prioridad]))
            hoja.append([n, prioridad, "Ya" if not dias[prioridad] else f"{plazo:%d/%m/%Y}",
                         equipo, categoria, accion, detalle, "", "Pendiente", ""])
            fila = hoja.max_row
            hoja.cell(row=fila, column=2).fill = PatternFill("solid", fgColor=colores[prioridad])
            for col in (4, 5, 6, 7):
                hoja.cell(row=fila, column=col).alignment = Alignment(wrap_text=True, vertical="top")
            validacion.add(hoja.cell(row=fila, column=9))
        if not tareas:
            hoja.append(["", "", "", "", "No se encontraron hallazgos que corregir."])
        hoja.freeze_panes = f"A{fila_cab + 1}"
        libro.save(ruta)
        print(f"[✔] Plan de acción ({len(tareas)} tarea(s)) en '{ruta}'.")
        return ruta
    except Exception as e:
        log.debug("Plan de acción", exc_info=True)
        print(f"[-] No se pudo armar el plan de acción: {e}")
        return None


def _hay_indicios_brecha(dev):
    """Cuentas de atacante (normales u ONVIF): alguien ajeno tuvo acceso al
    equipo y pudo ver las imágenes, es decir, una brecha de datos personales."""
    return bool(dev.get("cuentas_sospechosas") or dev.get("onvif_sospechosas"))


def exportar_borrador_brecha(dev, ruta_docx, cliente=None, autor=None):
    """Borrador de notificación de brecha de datos personales (RGPD art. 33)
    con lo que pide la autoridad de control, para que el responsable del
    tratamiento lo revise y lo presente. Queda en Word para completarlo."""
    def campo(etiqueta, valor):
        p = documento.add_paragraph()
        p.add_run(f"{etiqueta}: ").bold = True
        p.add_run(valor)

    def a_completar(texto):
        p = documento.add_paragraph()
        r = p.add_run(f"[A COMPLETAR POR EL RESPONSABLE] {texto}")
        r.italic = True
        r.font.color.rgb = _rgb("C00000")

    try:
        documento = docx.Document()
        _preparar_estilos(documento, cliente, "Borrador de notificación de brecha")
        titulo = documento.add_paragraph()
        run = titulo.add_run("Borrador de notificación de brecha de datos personales")
        run.bold = True
        run.font.size = Pt(18)
        run.font.color.rgb = _rgb(_AZUL_OSCURO)
        aviso = documento.add_table(rows=1, cols=1)
        celda = aviso.rows[0].cells[0]
        celda.text = ("BORRADOR para el responsable del tratamiento (el cliente), que es quien debe "
                      "notificar. Plazo: 72 horas desde que se tiene conocimiento de la brecha "
                      "(RGPD art. 33.1). Si se concluye que es improbable que suponga un riesgo para "
                      "las personas, no hace falta notificar, pero sí documentarla en el registro de "
                      "brechas (art. 33.5). Revisar con el Delegado de Protección de Datos.")
        celda.paragraphs[0].runs[0].bold = True
        _sombrear_celda(celda, "FCE8B2")
        documento.add_paragraph()
        p = documento.add_paragraph()
        p.add_run("Dónde se notifica: ").bold = True
        import idioma
        p.add_run("en la sede electrónica de la Agencia Española de Protección de Datos (AEPD). Si "
                  "el responsable es una administración pública de Andalucía (Junta, ayuntamientos, "
                  "centros educativos), la autoridad competente puede ser el Consejo de "
                  "Transparencia y Protección de Datos de Andalucía: confirmarlo con el DPD."
                  if idioma.es_espana() else
                  "ante la autoridad de protección de datos competente en el país del responsable, "
                  "con el plazo y la forma que marque su normativa: confirmarlo con el DPD.")

        documento.add_heading("1. Responsable del tratamiento", level=1)
        campo("Entidad", cliente or dev.get("nombre_equipo") or "—")
        a_completar("CIF, dirección, persona de contacto y datos del Delegado de Protección de Datos.")

        documento.add_heading("2. Descripción de la brecha", level=1)
        campo("Tipo", "Brecha de confidencialidad: acceso no autorizado al sistema de videovigilancia")
        campo("Sistema afectado", f"{_nombre_equipo_cliente(dev)}, firmware {dev.get('firmware') or '—'}")
        if dev.get("_sitio"):
            campo("Ubicación del sistema", dev["_sitio"])
        campo("Cómo se detectó", f"Auditoría técnica de seguridad realizada el "
                                 f"{datetime.now():%d/%m/%Y} por {autor or 'el técnico'}")
        campo("Fecha en que se tiene conocimiento", f"{datetime.now():%d/%m/%Y %H:%M}")
        campo("Indicios", "; ".join(filter(None, (
            f"cuentas de administración no autorizadas: {dev.get('cuentas_sospechosas')}"
            if dev.get("cuentas_sospechosas") else None,
            f"cuentas ONVIF no autorizadas: {dev.get('onvif_sospechosas')}"
            if dev.get("onvif_sospechosas") else None,
            f"accesos registrados con esas cuentas: {dev.get('cuentas_en_uso')}"
            if dev.get("cuentas_en_uso") else None))))
        vias = [t for t, c in (
            ("el equipo acepta la conexión P2P sin contraseña (con solo el número de serie)",
             str(dev.get("p2p_sin_auth") or "").startswith("SÍ")),
            ("firmware desactualizado con vulnerabilidades conocidas",
             bool(_alertas_con(dev, "FIRMWARE DESACTUALIZADO", "VULNERABILIDADES CONOCIDAS"))),
            ("acceso de administración abierto a internet",
             bool(_alertas_con(dev, "LOGIN DEL EQUIPO ABIERTO", "LOGIN DE CÁMARAS ABIERTO"))))
            if c]
        campo("Vía de entrada probable", "; ".join(vias) or "no determinada")
        linea = _linea_de_tiempo_compromiso(dev, [n for n, _m in _cuentas_sospechosas(dev)])
        if linea:
            p = documento.add_paragraph()
            p.add_run("Cronología conocida (horas del equipo):").bold = True
            for fecha, texto in linea:
                documento.add_paragraph(f"{fecha}: {texto}", style="List Bullet")
        a_completar("Fecha de inicio estimada de la brecha y si sigue activa en el momento de notificar.")

        documento.add_heading("3. Datos y personas afectadas", level=1)
        campo("Categoría de datos", "Imágenes de videovigilancia (personas identificables)")
        canales = dev.get("num_canales_txt") or dev.get("num_canales")
        campo("Volumen", f"{canales or '?'} canales; {dev.get('retencion') or 'días guardados no informados'}")
        a_completar("Tipo de personas afectadas (personal, alumnado —menores—, ciudadanía, "
                    "clientes…) y número aproximado.")

        documento.add_heading("4. Consecuencias probables", level=1)
        documento.add_paragraph(
            "Quien accedió con permisos de administrador pudo ver las cámaras en directo, "
            "reproducir y descargar grabaciones y cambiar la configuración del equipo. No hay "
            "constancia técnica de qué imágenes se vieron o extrajeron.", style="List Bullet")
        a_completar("Valoración del riesgo para las personas (bajo / medio / alto) y si hay "
                    "zonas sensibles grabadas.")

        documento.add_heading("5. Medidas adoptadas y previstas", level=1)
        hechas = _limpiezas_recientes(dev)
        for linea_h in hechas:
            documento.add_paragraph(f"Hecho: {linea_h}", style="List Bullet")
        for paso in ("Cerrar la vía de entrada (desactivar el P2P o el acceso desde internet).",
                     "Eliminar las cuentas no autorizadas y cambiar todas las contraseñas.",
                     "Actualizar el firmware del grabador y de las cámaras.",
                     "Conservar el informe técnico y la evidencia (huellas SHA-256) de la auditoría.",
                     "Volver a auditar el equipo para confirmar que no reaparecen accesos."):
            documento.add_paragraph(("Previsto: " if not hechas else "") + paso, style="List Bullet")

        documento.add_heading("6. Comunicación a las personas afectadas", level=1)
        documento.add_paragraph(
            "Si la brecha supone un alto riesgo para los derechos de las personas, también hay que "
            "comunicárselo a ellas sin dilación (RGPD art. 34).")
        a_completar("Decisión sobre la comunicación a los afectados y su justificación.")

        documento.add_heading("7. Documentación de apoyo", level=1)
        documento.add_paragraph(
            "Se adjunta el informe técnico de la auditoría y el archivo de evidencia con sus "
            "huellas SHA-256, que se encuentran en la misma carpeta que este borrador.")
        documento.save(ruta_docx)
        print(f"[!] Borrador de notificación de brecha (RGPD art. 33) en '{ruta_docx}'.")
        return ruta_docx
    except Exception as e:
        log.debug("Borrador de brecha", exc_info=True)
        print(f"[-] No se pudo armar el borrador de notificación de brecha: {e}")
        return None


# ==========================================
# INFORME ENS (Real Decreto 311/2022, Anexo II) para el sistema de CCTV
# ==========================================
# Declaración de aplicabilidad de las medidas que afectan al CCTV, no
# conformidades, plan de acciones correctoras con seguimiento entre auditorías y
# cuestionario de lo que el programa no puede ver. Para la categoría BÁSICA vale
# como autoevaluación; para MEDIA y ALTA es evidencia técnica para la entidad
# certificadora acreditada (no sustituye su auditoría).

# (código, título, aplica en (BÁSICA, MEDIA, ALTA), prefijos de alerta,
#  prefijos que solo son observación, datos que permiten darla por cumplida)
_ENS_MEDIDAS = [
    ("org.1", "Política de seguridad", (1, 1, 1), (), (), ()),
    ("op.pl.1", "Análisis de riesgos", (1, 1, 1), (), (), ()),
    ("op.pl.4", "Dimensionamiento / gestión de la capacidad", (1, 1, 1),
     ("GRABACIÓN DETENIDA", "ALMACENAMIENTO EN RIESGO", "SOBRESCRITURA DESHABILITADA",
      "CONSERVACIÓN MUY CORTA", "MENOS DÍAS DE GRABACIÓN", "SIN DISCO"),
     ("MENOS DÍAS DE GRABACIÓN",), ("grabacion_estado", "almacenamiento")),
    ("op.acc.1", "Identificación", (1, 1, 1),
     ("USUARIO POR DEFECTO PRESENTE", "CUENTAS SOSPECHOSAS VISTAS EN OTROS"),
     ("CUENTAS SOSPECHOSAS VISTAS EN OTROS",), ("usuarios_detalle", "usuarios")),
    ("op.acc.2", "Requisitos de acceso", (1, 1, 1),
     ("SIN FILTRO DE ACCESO", "ONVIF SIN AUTENTICACIÓN OBLIGATORIA",
      "STREAM DE VIDEO SIN AUTENTICAR", "TÚNEL P2P SIN CONTRASEÑA", "CÁMARA CON P2P SIN CONTRASEÑA"),
     (), ("rtsp_estado", "p2p_sin_auth")),
    ("op.acc.4", "Proceso de gestión de derechos de acceso", (1, 1, 1),
     ("VARIOS ADMINISTRADORES", "USUARIO NUEVO DESDE", "CUENTAS SOSPECHOSAS EN USO",
      "CUENTAS CON SEÑALES DE ATAQUE", "CUENTAS ONVIF SOSPECHOSAS"),
     ("VARIOS ADMINISTRADORES",), ("permisos_usuarios", "usuarios_detalle")),
    ("op.acc.5", "Mecanismo de autenticación (usuarios externos)", (1, 1, 1), (), (), ()),
    ("op.acc.6", "Mecanismo de autenticación (usuarios de la organización)", (1, 1, 1),
     ("CREDENCIALES", "CÁMARAS IP CON CONTRASEÑA DÉBIL", "SIN BLOQUEO POR INTENTOS",
      "CONTRASEÑAS DE USUARIOS VISIBLES", "CONTRASEÑAS DE CÁMARAS VISIBLES", "ONVIF CON CONTRASEÑA",
      "CONTRASEÑA DE CORREO/FTP GUARDADA"),
     (), ("credenciales_camaras", "bloqueo_login")),
    ("op.exp.1", "Inventario de activos", (1, 1, 1), (), (), ("modelo", "serial")),
    ("op.exp.2", "Configuración de seguridad", (1, 1, 1),
     ("UPNP HABILITADO", "SNMP HABILITADO", "TELNET HABILITADO", "SSH HABILITADO",
      "PUERTO POR DEFECTO SIN CAMBIAR",
      "SERVICIOS DE DEPURACIÓN", "CÁMARAS CON P2P PROPIO"),
     ("PUERTO POR DEFECTO SIN CAMBIAR",), ("upnp_estado", "telnet_estado", "puertos_riesgo")),
    ("op.exp.3", "Gestión de la configuración de seguridad", (1, 1, 1),
     ("ENVÍO DE DATOS A DESTINOS", "REGISTRO AUTOMÁTICO A UNA PLATAFORMA", "DNS NO HABITUAL",
      "DNS MALICIOSO"),
     ("ENVÍO DE DATOS A DESTINOS", "REGISTRO AUTOMÁTICO A UNA PLATAFORMA", "DNS NO HABITUAL"),
     ("salidas_datos", "dns_estado")),
    ("op.exp.4", "Mantenimiento y actualizaciones de seguridad", (1, 1, 1),
     ("FIRMWARE DESACTUALIZADO", "VULNERABILIDADES CONOCIDAS EN EL FIRMWARE",
      "POSIBLES VULNERABILIDADES CONOCIDAS", "CÁMARAS IP CON FIRMWARE ANTIGUO", "DISCO CON PROBLEMAS"),
     ("POSIBLES VULNERABILIDADES CONOCIDAS",), ("firmware", "vulnerabilidades")),
    ("op.exp.6", "Protección frente a código dañino", (1, 1, 1),
     ("IP PÚBLICA REPORTADA COMO ATACANTE",), (), ()),
    ("op.exp.7", "Gestión de incidentes", (1, 1, 1), (), (), ()),
    ("op.exp.8", "Registro de la actividad", (1, 1, 1),
     ("REGISTRO DE EVENTOS BORRADO", "RELOJ DESINCRONIZADO", "NTP DESHABILITADO",
      "CÁMARAS IP SIN SINCRONIZAR LA HORA"),
     ("CÁMARAS IP SIN SINCRONIZAR LA HORA",), ("eventos_log",)),
    ("op.exp.10", "Protección de claves criptográficas", (1, 1, 1),
     ("CERTIFICADO DE FÁBRICA", "CLAVE PRIVADA DE FÁBRICA DE DSS"), ("CERTIFICADO DE FÁBRICA",), ()),
    ("op.ext.1", "Contratación y acuerdos de nivel de servicio", (0, 1, 1), (), (), ()),
    ("op.ext.4", "Interconexión de sistemas", (0, 1, 1),
     ("CÁMARAS CONECTADAS POR INTERNET",), (), ()),
    ("op.mon.1", "Detección de intrusión", (1, 1, 1),
     ("INTENTOS DE ACCESO FALLIDOS", "ACCESO DESDE IP MALICIOSA", "ACCESO DESDE OTRO PAÍS",
      "CONEXIONES EN BUCLE"),
     ("CONEXIONES EN BUCLE",), ("eventos_log",)),
    ("mp.if.1", "Áreas separadas y con control de acceso", (1, 1, 1), (), (), ()),
    ("mp.if.4", "Energía eléctrica", (1, 1, 1), ("REINICIOS ANÓMALOS",), ("REINICIOS ANÓMALOS",), ()),
    ("mp.per.3", "Concienciación", (1, 1, 1), (), (), ()),
    ("mp.eq.4", "Otros dispositivos conectados a la red", (1, 1, 1),
     ("NINGUNA CÁMARA CONECTADA", "CÁMARAS PERDIDAS DESDE", "CÁMARAS CON IMAGEN DUDOSA"),
     ("CÁMARAS CON IMAGEN DUDOSA",), ("camaras_ip", "estado_camaras")),
    ("mp.com.1", "Perímetro seguro", (1, 1, 1),
     ("EXPUESTO DIRECTAMENTE", "PUERTO CRÍTICO EXPUESTO", "PUERTOS ABIERTOS EN INTERNET",
      "LOGIN DEL EQUIPO ABIERTO EN INTERNET", "LOGIN DE CÁMARAS ABIERTO EN INTERNET",
      "EQUIPO FICHADO EN SHODAN"),
     (), ("puertos_riesgo", "exposicion_ip_publica", "shodan")),
    ("mp.com.2", "Protección de la confidencialidad", (1, 1, 1),
     ("SIN HTTPS", "TLS ANTIGUO", "CIFRADO DÉBIL EN HTTPS", "CERTIFICADO HTTPS DISTINTO"), (),
     ("https_estado",)),
    ("mp.com.3", "Protección de la integridad y de la autenticidad", (1, 1, 1),
     ("MARCA DE AGUA DESACTIVADA",), ("MARCA DE AGUA DESACTIVADA",), ("marca_agua",)),
    ("mp.com.4", "Separación de flujos de información en la red", (0, 1, 1),
     ("CCTV SIN AISLAR", "CAMINO HASTA LOS PCS"), (), ("aislamiento_red",)),
    ("mp.info.1", "Datos personales", (1, 1, 1),
     ("CONSERVACIÓN SUPERIOR A 30 DÍAS", "GRABACIÓN DE AUDIO ACTIVADA"), (),
     ("retencion", "audio_grabacion")),
    ("mp.info.6", "Copias de seguridad", (1, 1, 1), (), (), ()),
]

# (id, medida, pregunta). Respuesta s / n / p (en parte); con s o p, el documento.
_ENS_CUESTIONARIO = [
    ("politica", "org.1", "¿Hay una política de seguridad aprobada que incluya la videovigilancia, "
                          "con los responsables designados?"),
    ("riesgos", "op.pl.1", "¿Se ha hecho un análisis de riesgos que incluya el CCTV?"),
    ("altas_bajas", "op.acc.4", "¿Hay un procedimiento para dar y retirar accesos a las cámaras "
                                "(altas y bajas de usuarios)?"),
    ("remoto", "op.acc.5", "¿El mantenedor entra con su propia cuenta y por un acceso remoto "
                           "seguro (VPN o doble factor)?"),
    ("incidentes", "op.exp.7", "¿Hay un procedimiento de gestión y notificación de incidentes "
                               "(incluida la notificación al CCN-CERT)?"),
    ("claves", "op.exp.10", "¿Las contraseñas y certificados de los equipos están custodiados "
                            "(gestor de contraseñas o sobre cerrado) y documentados?"),
    ("contrato", "op.ext.1", "¿El contrato con el mantenedor incluye cláusulas de seguridad y "
                             "acuerdos de nivel de servicio?"),
    ("local", "mp.if.1", "¿Los grabadores están en un local o armario cerrado con acceso "
                         "restringido?"),
    ("sai", "mp.if.4", "¿Los grabadores y switches tienen SAI (alimentación ininterrumpida)?"),
    ("formacion", "mp.per.3", "¿Las personas que ven las cámaras han recibido formación o "
                              "concienciación sobre su uso?"),
    ("rat", "mp.info.1", "¿El CCTV está en el registro de actividades de tratamiento y hay "
                         "carteles informativos?"),
    ("copias", "mp.info.6", "¿Se guardan copias de la configuración de los equipos y de las "
                            "grabaciones que se entregan?"),
]

_ENS_ORDEN = {"NC mayor": 0, "NC menor": 1, "Observación": 2, "No verificable": 3,
              "Cumple": 4, "No aplica": 5}
_ENS_COLOR = {"Cumple": "D9EAD3", "NC mayor": "F4C7C3", "NC menor": "FCE8B2",
              "Observación": "DDEBF7", "No verificable": "EDEDED", "No aplica": "FFFFFF"}
_ENS_PLAZO = {"NC mayor": "15 días", "NC menor": "30 días", "Observación": "90 días"}
_ENS_CATEGORIAS = ("BÁSICA", "MEDIA", "ALTA")


def _ruta_ens(cliente):
    base = os.path.join(os.path.dirname(_ruta_config_usuario()), "ens")
    nombre = re.sub(r"[^\w.-]+", "_", str(cliente or "sin_cliente")).strip("_")[:60] or "sin_cliente"
    return os.path.join(base, f"{nombre}.json")


def _leer_ens(cliente):
    try:
        with open(_ruta_ens(cliente), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _guardar_ens(cliente, datos):
    ruta = _ruta_ens(cliente)
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(datos, f, ensure_ascii=False, indent=1)


def _nombre_dev_ens(dev):
    modelo = str(dev.get("modelo") or "Equipo").split(",")[0].strip()
    ident = dev.get("serial") if dev.get("serial") not in (None, "", "N/D") else dev.get("destino")
    return f"{modelo} ({ident})"


def evaluar_ens(resultados, categoria, respuestas):
    """Estado de cada medida: [(código, título, aplica, estado, evidencia,
    hallazgos)], donde hallazgos = [(clasificación, equipo, alerta)]."""
    col = _ENS_CATEGORIAS.index(categoria)
    filas = []
    for codigo, titulo, aplica_en, prefijos, solo_obs, datos in _ENS_MEDIDAS:
        aplica = bool(aplica_en[col])
        hallazgos = []
        for dev in resultados:
            for alerta in dev.get("alertas") or []:
                prefijo = next((p for p in prefijos if p in alerta), None)
                if not prefijo:
                    continue
                if prefijo in solo_obs or not aplica:
                    clase = "Observación"
                elif _es_alerta_grave(alerta):
                    clase = "NC mayor"
                else:
                    clase = "NC menor"
                hallazgos.append((clase, _nombre_dev_ens(dev), alerta))
        preguntas = [q for q in _ENS_CUESTIONARIO if q[1] == codigo]
        resp = [(q, (respuestas.get(q[0]) or {})) for q in preguntas]
        for q, r in resp:
            if r.get("valor") == "n":
                hallazgos.append(("NC menor" if aplica else "Observación", "Organización",
                                  f"CUESTIONARIO: {q[2]} Respuesta: No"))
            elif r.get("valor") == "p":
                hallazgos.append(("Observación", "Organización",
                                  f"CUESTIONARIO: {q[2]} Respuesta: En parte"
                                  + (f" ({r['documento']})" if r.get("documento") else "")))
        hay_datos = any(_dato_real(dev.get(k)) for dev in resultados for k in datos) if datos else False
        cumple_cuest = resp and all(r.get("valor") == "s" for _q, r in resp)
        if hallazgos:
            estado = min((h[0] for h in hallazgos), key=lambda e: _ENS_ORDEN[e])
            evidencia = "; ".join(sorted({_categoria_alerta(h[2]) if h[1] != "Organización"
                                          else "cuestionario" for h in hallazgos}))
            evidencia = f"{len(hallazgos)} hallazgo(s): {evidencia}"
        elif not aplica:
            estado, evidencia = "No aplica", f"No exigida en categoría {categoria}"
        elif hay_datos or cumple_cuest:
            estado = "Cumple"
            partes = []
            if hay_datos:
                partes.append("revisado en " + ", ".join(_nombre_dev_ens(d) for d in resultados
                                                         if any(_dato_real(d.get(k)) for k in datos)))
            for q, r in resp:
                if r.get("valor") == "s":
                    partes.append("cuestionario" + (f": {r['documento']}" if r.get("documento") else ""))
            evidencia = "; ".join(partes)
        else:
            estado = "No verificable"
            evidencia = ("Falta la respuesta del cuestionario" if preguntas else
                         "El método usado no obtuvo ese dato; comprobar en persona")
        filas.append((codigo, titulo, aplica, estado, evidencia, hallazgos))
    return filas


def _plan_ens(filas, previo, hoy):
    """Plan de acciones correctoras: una acción por medida y tipo de problema.
    Las del plan anterior que ya no aparecen quedan como resueltas."""
    abiertas = {}
    for codigo, _t, _a, _e, _ev, hallazgos in filas:
        for clase, equipo, alerta in hallazgos:
            tipo = "Cuestionario" if equipo == "Organización" else _categoria_alerta(alerta)
            clave = f"{codigo}|{tipo}"
            item = abiertas.setdefault(clave, {
                "clave": clave, "medida": codigo, "clase": clase, "equipos": [],
                "accion": (_recomendacion_para_alerta(alerta) if equipo != "Organización" else
                           "Resolver lo que pide la pregunta «"
                           + alerta.replace("CUESTIONARIO: ", "").split(" Respuesta:")[0]
                           + "» y guardar el documento como evidencia."),
                "tipo": tipo})
            if _ENS_ORDEN[clase] < _ENS_ORDEN[item["clase"]]:
                item["clase"] = clase
            if equipo not in item["equipos"]:
                item["equipos"].append(equipo)
    anteriores = {p["clave"]: p for p in (previo or []) if p.get("clave")}
    plan, n = [], 0
    for clave, item in sorted(abiertas.items(), key=lambda kv: (_ENS_ORDEN[kv[1]["clase"]], kv[0])):
        n += 1
        ant = anteriores.get(clave)
        item.update(id=f"AC-{n:02d}",
                    responsable=(ant or {}).get("responsable") or
                    ("Responsable de seguridad" if item["tipo"] == "Cuestionario" else "Mantenedor"),
                    plazo=(ant or {}).get("plazo") or _ENS_PLAZO.get(item["clase"], "90 días"),
                    alta=(ant or {}).get("alta") or hoy,
                    estado=f"Abierta desde {(ant or {}).get('alta')}" if ant else "Nueva")
        plan.append(item)
    for clave, ant in anteriores.items():
        if clave not in abiertas and not str(ant.get("estado", "")).startswith("Resuelta"):
            plan.append(dict(ant, id=f"AC-{len(plan) + 1:02d}", estado=f"Resuelta ({hoy})"))
    return plan


def exportar_informe_ens(resultados, ruta_docx, categoria, datos_ens, autor=None):
    """Word 'Informe ENS'. datos_ens: organizacion, sistema, respuestas, plan
    previo. Devuelve (ruta, plan) o (None, None)."""
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    hoy = datetime.now().strftime("%d/%m/%Y")
    filas = evaluar_ens(resultados, categoria, datos_ens.get("respuestas") or {})
    plan = _plan_ens(filas, datos_ens.get("plan"), hoy)
    cuenta = {e: sum(1 for f in filas if f[3] == e) for e in _ENS_ORDEN}
    puntos = [puntuacion_seguridad(d.get("alertas")) for d in resultados]
    organizacion = datos_ens.get("organizacion") or "—"
    try:
        documento = docx.Document()
        _preparar_estilos(documento, organizacion, "Informe ENS del sistema de videovigilancia")
        p = documento.add_paragraph()
        r = p.add_run("Informe de conformidad con el ENS")
        r.bold, r.font.size, r.font.color.rgb = True, Pt(22), _rgb(_AZUL_OSCURO)
        p = documento.add_paragraph()
        r = p.add_run("Sistema de videovigilancia (CCTV) · Real Decreto 311/2022, Anexo II")
        r.font.size, r.font.color.rgb = Pt(13), _rgb(_AZUL_MEDIO)
        tipo = ("Autoevaluación (categoría BÁSICA)" if categoria == "BÁSICA" else
                "Evidencia técnica para la auditoría de conformidad (entidad certificadora "
                "acreditada)")
        fechas = sorted({str(d.get("_fecha_auditoria") or hoy) for d in resultados})
        cabecera = [("Organización", organizacion),
                    ("Sistema", datos_ens.get("sistema") or "Sistema de videovigilancia"),
                    ("Categoría del sistema", categoria), ("Tipo de informe", tipo),
                    ("Fecha de las revisiones", ", ".join(fechas)),
                    ("Realizado por", autor or "—"),
                    ("Equipos", ", ".join(_nombre_dev_ens(d) for d in resultados)),
                    ("Herramienta", f"Auditor Dahua, versión {_version_programa()}")]
        tabla = documento.add_table(rows=0, cols=2)
        _bordes_tabla(tabla, "FFFFFF")
        for a, b in cabecera:
            c = tabla.add_row().cells
            c[0].text, c[1].text = a, b
            c[1].paragraphs[0].runs[0].bold = True
        _anchos(tabla, (5, 12))
        documento.add_paragraph()
        banda = documento.add_table(rows=1, cols=1)
        celda = banda.rows[0].cells[0]
        celda.text = (f"Resultado: {cuenta['Cumple']} medidas cumplen · {cuenta['NC mayor']} no "
                      f"conformidades mayores · {cuenta['NC menor']} menores · "
                      f"{cuenta['Observación']} observaciones · {cuenta['No verificable']} sin "
                      f"verificar" + (f" · Puntuación técnica {round(sum(puntos) / len(puntos))}/100"
                                      if puntos else ""))
        pr = celda.paragraphs[0]
        pr.alignment = WD_ALIGN_PARAGRAPH.CENTER
        pr.runs[0].bold, pr.runs[0].font.color.rgb = True, _rgb("FFFFFF")
        _sombrear_celda(celda, "C0392B" if cuenta["NC mayor"] else
                        "D68910" if cuenta["NC menor"] else "27AE60")
        nota = documento.add_paragraph(
            "Este documento recoge la verificación técnica de los equipos de videovigilancia y "
            "las respuestas de la organización sobre las medidas que el programa no puede ver. "
            + ("Para la categoría BÁSICA sirve como autoevaluación (art. 38 del RD 311/2022)."
               if categoria == "BÁSICA" else
               f"Para la categoría {categoria} la certificación de conformidad la emite una "
               "entidad acreditada; este informe le sirve de evidencia y no la sustituye.")
            + " Cubre solo el sistema de videovigilancia, no el resto del sistema de información.")
        nota.runs[0].italic = True

        documento.add_heading("1. Alcance y metodología", level=1)
        for texto in (
                "Alcance: " + ", ".join(_nombre_dev_ens(d) for d in resultados)
                + ", sus cámaras IP y la red donde están conectados.",
                "Método técnico: conexión con el SDK oficial del fabricante y por la web del equipo; "
                "revisión de puertos desde la red local y, si se conoce, desde internet; consulta de "
                "la IP pública en Shodan y en servicios de reputación cuando hay claves configuradas.",
                "Método organizativo: cuestionario respondido por la organización (apartado 5), con "
                "el documento que respalda cada respuesta.",
                "Limitaciones: no se analiza el interior del firmware ni se hacen pruebas que puedan "
                "interrumpir la grabación. Las medidas «No verificable» necesitan comprobación "
                "presencial o documental. La aplicabilidad se da por la categoría del sistema; si "
                "el nivel de alguna dimensión es distinto, ajustarla en la declaración de "
                "aplicabilidad de la organización."):
            documento.add_paragraph(texto, style="List Bullet")

        documento.add_heading("2. Declaración de aplicabilidad (medidas que afectan al CCTV)", level=1)
        tabla = documento.add_table(rows=1, cols=5)
        _bordes_tabla(tabla)
        for c, t in zip(tabla.rows[0].cells, ("Medida", "Descripción", "Aplica", "Estado", "Evidencia")):
            c.text = t
            c.paragraphs[0].runs[0].bold = True
            _sombrear_celda(c, _GRIS_CABECERA)
        for codigo, titulo, aplica, estado, evidencia, _h in filas:
            c = tabla.add_row().cells
            c[0].text, c[1].text, c[2].text, c[3].text, c[4].text = (
                codigo, titulo, "Sí" if aplica else "No", estado, evidencia)
            c[3].paragraphs[0].runs[0].bold = True
            _sombrear_celda(c[3], _ENS_COLOR[estado])
            for celda in c:
                for run in celda.paragraphs[0].runs:
                    run.font.size = Pt(9)
        _anchos(tabla, (1.9, 4.3, 1.3, 2.4, 7.1))

        documento.add_heading("3. No conformidades y observaciones", level=1)
        n = 0
        for codigo, titulo, _a, _e, _ev, hallazgos in sorted(
                filas, key=lambda f: _ENS_ORDEN[f[3]]):
            for clase, equipo, alerta in sorted(hallazgos, key=lambda h: _ENS_ORDEN[h[0]]):
                n += 1
                prefijo = "NC" if clase.startswith("NC") else "OBS"
                p = documento.add_paragraph()
                r = p.add_run(f"{prefijo}-{n:02d} · {clase} · {codigo} {titulo} · {equipo}")
                r.bold, r.font.color.rgb = True, _rgb(_AZUL_OSCURO)
                documento.add_paragraph(f"Hallazgo: {alerta}")
        if not n:
            documento.add_paragraph("No se encontraron no conformidades ni observaciones.")

        documento.add_heading("4. Plan de acciones correctoras", level=1)
        if plan:
            tabla = documento.add_table(rows=1, cols=6)
            _bordes_tabla(tabla)
            for c, t in zip(tabla.rows[0].cells, ("ID", "Medida", "Acción", "Responsable", "Plazo",
                                                  "Seguimiento")):
                c.text = t
                c.paragraphs[0].runs[0].bold = True
                _sombrear_celda(c, _GRIS_CABECERA)
            for item in plan:
                c = tabla.add_row().cells
                accion = f"{item['tipo']}: {item['accion']}" + (
                    f" ({', '.join(item['equipos'][:3])})" if item.get("equipos") else "")
                for celda, texto in zip(c, (item["id"], item["medida"], accion, item["responsable"],
                                            item["plazo"], item["estado"])):
                    celda.text = texto
                    for run in celda.paragraphs[0].runs:
                        run.font.size = Pt(9)
                if str(item["estado"]).startswith("Resuelta"):
                    _sombrear_celda(c[5], _ENS_COLOR["Cumple"])
            _anchos(tabla, (1.4, 1.7, 8, 2.6, 1.6, 1.7))
            documento.add_paragraph(
                "Responsable y plazo propuestos: se pueden cambiar en el Word; en la próxima "
                "auditoría el seguimiento se actualiza solo («Resuelta» si el problema ya no "
                "aparece).").runs[0].italic = True
        else:
            documento.add_paragraph("Sin acciones pendientes.")

        documento.add_heading("5. Cuestionario organizativo", level=1)
        tabla = documento.add_table(rows=1, cols=4)
        _bordes_tabla(tabla)
        for c, t in zip(tabla.rows[0].cells, ("Medida", "Pregunta", "Respuesta", "Documento")):
            c.text = t
            c.paragraphs[0].runs[0].bold = True
            _sombrear_celda(c, _GRIS_CABECERA)
        nombres = {"s": "Sí", "n": "No", "p": "En parte"}
        for qid, medida, texto in _ENS_CUESTIONARIO:
            r = (datos_ens.get("respuestas") or {}).get(qid) or {}
            c = tabla.add_row().cells
            for celda, t in zip(c, (medida, texto, nombres.get(r.get("valor"), "Sin respuesta"),
                                    r.get("documento") or "—")):
                celda.text = t
                for run in celda.paragraphs[0].runs:
                    run.font.size = Pt(9)
        _anchos(tabla, (1.7, 9, 2, 4.3))

        documento.add_heading("Anexo A. Inventario de los equipos revisados", level=1)
        tabla = documento.add_table(rows=1, cols=5)
        _bordes_tabla(tabla)
        for c, t in zip(tabla.rows[0].cells, ("Equipo", "Firmware", "Dirección", "Cámaras",
                                              "Puntuación")):
            c.text = t
            c.paragraphs[0].runs[0].bold = True
            _sombrear_celda(c, _GRIS_CABECERA)
        for dev in resultados:
            camaras = _camaras_de_texto(dev.get("camaras_ip"))
            c = tabla.add_row().cells
            for celda, t in zip(c, (_nombre_dev_ens(dev), str(dev.get("firmware") or "—"),
                                    str(dev.get("destino") or "—"),
                                    str(len(camaras)) if camaras else "—",
                                    f"{puntuacion_seguridad(dev.get('alertas'))}/100")):
                celda.text = t
                for run in celda.paragraphs[0].runs:
                    run.font.size = Pt(9)
        _anchos(tabla, (5.5, 4.5, 3.5, 1.7, 1.8))
        documento.add_paragraph(
            "El detalle técnico de cada equipo está en su informe de auditoría (Word, CSV y la "
            "huella de evidencia que se guarda con él).")
        documento.save(ruta_docx)
    except Exception as ex:
        log.debug("Informe ENS", exc_info=True)
        print(f"[-] No se pudo generar el informe ENS: {ex}")
        return None, None
    return ruta_docx, plan


def _preguntar_ens(cliente, preguntar=_entrada):
    """Categoría, organización, sistema y cuestionario. Recuerda las
    respuestas por cliente: Enter deja la anterior."""
    datos = _leer_ens(cliente)
    anterior = datos.get("categoria") or "MEDIA"
    r = preguntar(f"Categoría del sistema: 1 = BÁSICA, 2 = MEDIA, 3 = ALTA [{anterior}]: ").strip()
    categoria = {"1": "BÁSICA", "2": "MEDIA", "3": "ALTA", "b": "BÁSICA", "m": "MEDIA",
                 "a": "ALTA"}.get(r.lower()[:1] if r else "", anterior)
    datos["categoria"] = categoria
    org = preguntar(f"Organización [{datos.get('organizacion') or cliente or ''}]: ").strip()
    datos["organizacion"] = org or datos.get("organizacion") or cliente or ""
    sis = preguntar(f"Sistema [{datos.get('sistema') or 'Sistema de videovigilancia'}]: ").strip()
    datos["sistema"] = sis or datos.get("sistema") or "Sistema de videovigilancia"
    respuestas = dict(datos.get("respuestas") or {})
    print("\n[i] Cuestionario (s = sí, n = no, p = en parte; Enter = dejar la respuesta anterior):")
    nombres = {"s": "sí", "n": "no", "p": "en parte"}
    for qid, medida, texto in _ENS_CUESTIONARIO:
        previa = respuestas.get(qid) or {}
        actual = nombres.get(previa.get("valor"), "sin respuesta")
        v = preguntar(f"  [{medida}] {texto} [{actual}]: ").strip().lower()[:1]
        if v in ("s", "n", "p"):
            previa = {"valor": v}
            if v in ("s", "p"):
                doc = preguntar("     Documento que lo respalda (nombre, versión o fecha; Enter = "
                                "ninguno): ").strip()
                if doc:
                    previa["documento"] = doc
            respuestas[qid] = previa
    datos["respuestas"] = respuestas
    return categoria, datos


def _generar_ens(resultados, ruta_docx, cliente, autor, preguntar=_entrada):
    categoria, datos = _preguntar_ens(cliente, preguntar)
    ruta, plan = exportar_informe_ens(resultados, ruta_docx, categoria, datos, autor)
    if not ruta:
        return None
    datos["plan"] = plan
    datos["fecha"] = datetime.now().strftime("%Y-%m-%d %H:%M")
    _guardar_ens(cliente, datos)
    print(f"[✔] Informe ENS guardado como '{ruta}'.")
    pdf = _word_a_pdf(ruta)
    if pdf:
        print(f"[✔] Informe ENS en PDF: '{pdf}'.")
    return ruta


def exportar_informe_cumplimiento(resultados, ruta_docx, cliente=None, autor=None):
    """Informe aparte para la administración o el responsable de seguridad:
    alcance y metodología, tabla de requisitos por equipo (RGPD, LOPDGDD,
    ENS, ISO 27001, UNE-EN 62676) con estado y evidencia, y la lista de
    comprobaciones presenciales. En PDF (con o sin Word); si no se pudo, .docx."""
    try:
        documento = docx.Document()
        _preparar_estilos(documento, cliente, "Informe de cumplimiento normativo")
        titulo = documento.add_paragraph()
        run = titulo.add_run("Informe de cumplimiento normativo")
        run.bold = True
        run.font.size = Pt(22)
        run.font.color.rgb = _rgb(_AZUL_OSCURO)
        sub = documento.add_paragraph()
        run = sub.add_run("Sistemas de videovigilancia")
        run.font.size = Pt(14)
        run.font.color.rgb = _rgb(_AZUL_MEDIO)
        filas = [("Cliente", cliente or _nombre_equipo_util(resultados) or "Sin indicar"),
                 ("Sitio", _sitio_de(resultados) or "—"),
                 ("Técnico", autor or "—"), ("Fecha", f"{datetime.now():%d/%m/%Y %H:%M}"),
                 ("Equipos revisados", ", ".join(str(d.get("serial") or d.get("destino"))
                                                 for d in resultados)),
                 ("Herramienta", f"Auditor Dahua, versión {_version_programa()}")]
        tabla = documento.add_table(rows=0, cols=2)
        _bordes_tabla(tabla, "FFFFFF")
        for etiqueta, valor in filas:
            celdas = tabla.add_row().cells
            celdas[0].text, celdas[1].text = etiqueta, valor
            celdas[1].paragraphs[0].runs[0].bold = True

        _agregar_aviso_legal(documento)
        documento.add_heading("1. Objeto y alcance", level=1)
        documento.add_paragraph(
            "Revisar la configuración de seguridad de los equipos de videovigilancia indicados "
            "y contrastarla con los requisitos de la normativa de protección de datos y de "
            "seguridad de la información que les son de aplicación.")
        documento.add_heading("2. Metodología", level=1)
        for texto in (
                "Revisión técnica remota y no intrusiva, con las credenciales de administración "
                "facilitadas por el cliente: no se prueban contraseñas, no se explotan "
                "vulnerabilidades y no se modifica la configuración durante la revisión.",
                "Acceso al equipo por su IP o por el túnel P2P de la nube del fabricante; lectura "
                "por el NetSDK oficial de Dahua y por su API web.",
                "Comprobación desde internet de los puertos publicados del equipo y de sus cámaras "
                "(solo si responden, sin intentar entrar).",
                "Los datos leídos se guardan como evidencia, con su huella SHA-256 en el archivo "
                "_huellas.txt de la carpeta del informe, para acreditar que no se alteraron."):
            documento.add_paragraph(texto, style="List Bullet")
        documento.add_heading("3. Marco normativo de referencia", level=1)
        import idioma
        for texto in ((
                "Normativa de protección de datos aplicable a la videovigilancia en el país del "
                "cliente.",
                "IEC 62676: sistemas de videovigilancia para aplicaciones de seguridad.",
                "ISO/IEC 27001:2022, controles del Anexo A, como referencia de buenas prácticas.",
                "CIS Controls v8 y NIST SP 800-53 como referencia de controles técnicos.")
                if not idioma.es_espana() else (
                "Reglamento (UE) 2016/679 (RGPD): arts. 5, 13, 28, 30, 32 y 37.",
                "Ley Orgánica 3/2018 (LOPDGDD): art. 22, tratamientos con fines de videovigilancia.",
                "Real Decreto 311/2022, Esquema Nacional de Seguridad (ENS): obligatorio en el "
                "sector público.",
                "UNE-EN IEC 62676: sistemas de videovigilancia para aplicaciones de seguridad.",
                "ISO/IEC 27001:2022, controles del Anexo A, como referencia de buenas prácticas.")):
            documento.add_paragraph(texto, style="List Bullet")

        documento.add_heading("4. Resultados por equipo", level=1)
        resumen_estados = {}
        for dev in resultados:
            documento.add_heading(_nombre_equipo_cliente(dev), level=2)
            tabla = documento.add_table(rows=1, cols=4)
            _bordes_tabla(tabla)
            for celda, texto in zip(tabla.rows[0].cells, ("Requisito", "Norma", "Estado", "Evidencia")):
                celda.text = texto
                celda.paragraphs[0].runs[0].bold = True
                _sombrear_celda(celda, _GRIS_CABECERA)
            for req, normas, estado, evidencia in _requisitos_cumplimiento(dev):
                resumen_estados[estado] = resumen_estados.get(estado, 0) + 1
                celdas = tabla.add_row().cells
                celdas[0].text, celdas[1].text = req, normas
                celdas[2].text, celdas[3].text = estado, evidencia
                celdas[2].paragraphs[0].runs[0].bold = True
                _sombrear_celda(celdas[2], _COLOR_ESTADO.get(estado, "FFFFFF"))
                for c in celdas:
                    for p in c.paragraphs:
                        for r in p.runs:
                            r.font.size = Pt(8.5)
            _anchos(tabla, (4.5, 3.8, 2.2, 6.5))
            documento.add_paragraph()
        documento.add_paragraph(
            "Resumen: " + ", ".join(f"{n} {e.lower()}" for e, n in
                                    sorted(resumen_estados.items(), key=lambda kv: kv[0])) + ".")

        documento.add_heading("5. Comprobaciones presenciales", level=1)
        documento.add_paragraph(
            "No se pueden verificar en remoto. Deben comprobarse en la instalación y marcarse:")
        tabla = documento.add_table(rows=1, cols=3)
        _bordes_tabla(tabla)
        for celda, texto in zip(tabla.rows[0].cells, ("Comprobación", "Norma", "Sí / No")):
            celda.text = texto
            celda.paragraphs[0].runs[0].bold = True
            _sombrear_celda(celda, _GRIS_CABECERA)
        for texto, norma in _COMPROBACIONES_PRESENCIALES:
            celdas = tabla.add_row().cells
            celdas[0].text, celdas[1].text = texto, norma
            _agregar_casilla(celdas[2].paragraphs[0], "Sí")
            _agregar_casilla(celdas[2].paragraphs[0], "No")
        _anchos(tabla, (10, 4, 3))

        documento.add_heading("6. Limitaciones", level=1)
        documento.add_paragraph(
            "Esta valoración es orientativa y se basa en la configuración leída en remoto en la "
            "fecha indicada. No constituye una auditoría formal de conformidad con el ENS ni "
            "asesoramiento jurídico. Los requisitos marcados como \"No verificable\" no pudieron "
            "comprobarse por la conexión con el equipo o porque el modelo no informa ese dato. "
            "El detalle técnico de cada punto está en el informe técnico que acompaña a este.")
        _agregar_bloque_firma(documento, autor, _sitio_de(resultados))
        documento.save(ruta_docx)
    except Exception as e:
        log.debug("Informe de cumplimiento", exc_info=True)
        print(f"[-] No se pudo armar el informe de cumplimiento: {e}")
        return None
    pdf = _word_a_pdf(ruta_docx)
    if pdf:
        # El Word se queda: ahí se marcan con un clic las comprobaciones
        # presenciales antes de entregar (el PDF las muestra sin marcar).
        print(f"[✔] Informe de cumplimiento normativo en PDF: '{pdf}' (y en Word, para marcar "
              f"las comprobaciones presenciales).")
        return pdf
    print(f"[✔] Informe de cumplimiento normativo (Word; no se pudo pasar a PDF): '{ruta_docx}'.")
    return ruta_docx


def exportar_reporte_word(resultados, ruta, modo_seguridad=True, resumen_conexion=None,
                          cliente=None, autor=None):
    """Informe en Word para entregar: portada, resumen para el cliente (en
    Modo Ciberseguridad) y anexo técnico con los datos de cada equipo en
    tablas, sus alertas y las imágenes de las cámaras. Reutiliza los datos
    ya calculados (dev['alertas'], etc.): no vuelve a consultar nada."""
    documento = docx.Document()
    if cliente is None and resultados:
        cliente = _nombre_equipo_util(resultados)
    _preparar_estilos(documento, cliente)
    _agregar_portada(documento, resultados, modo_seguridad, cliente, autor)
    _agregar_aviso_legal(documento)

    if modo_seguridad and resultados:
        _agregar_resumen_cliente(documento, resultados)
    anexo = documento.add_heading("Anexo técnico", level=1)
    # Salto "antes del título" y no un párrafo con salto: cuando el resumen
    # llenaba justo la página, el salto caía solo en la siguiente y quedaba
    # una página en blanco (visto real 05/11/2026).
    anexo.paragraph_format.page_break_before = bool(modo_seguridad and resultados)

    if resumen_conexion:
        documento.add_heading("Conexión con los equipos", level=2)
        for linea in _lineas_resumen_conexion(resumen_conexion):
            documento.add_paragraph(linea)
    if modo_seguridad and resultados:
        documento.add_heading("Resumen de hallazgos", level=2)
        for linea in generar_resumen_ejecutivo(resultados)[1:]:
            if linea.strip() and not linea.strip().startswith("=") and "sin alertas detectadas" not in linea:
                documento.add_paragraph(linea.strip().lstrip("•").strip(), style="List Bullet")

    for i, dev in enumerate(resultados, 1):
        sufijo = (f" — Riesgo {dev['nivel_riesgo']}" + (f" · {_texto_puntuacion(dev)}"
                  if dev.get("puntuacion") is not None else "")) if dev.get("nivel_riesgo") else ""
        titulo_equipo = documento.add_heading(f"{i}. {_nombre_equipo_cliente(dev)}{sufijo}", level=1)
        # Cada equipo empieza en página nueva; el primero sigue al resumen.
        titulo_equipo.paragraph_format.page_break_before = i > 1
        _agregar_indicios_compromiso(documento, dev)
        for titulo, campos in _SECCIONES_ANEXO:
            if titulo == "Datos de la auditoría" and not modo_seguridad:
                campos = [c for c in campos if c[1] != "cambio_historial"]
            if any(dev.get(clave) not in (None, "", "N/D") for _, clave in campos):
                documento.add_heading(titulo, level=2)
                camaras_aparte = bool(_filas_camaras_ip(dev.get("camaras_ip")))
                if titulo == "Identificación" and _qr_serial_png(dev.get("serial")):
                    _agregar_identificacion_con_qr(documento, dev, campos)
                elif titulo == "Usuarios" and dev.get("usuarios_auditoria"):
                    _agregar_tabla_datos(documento, dev, campos)
                    _agregar_tabla_usuarios(documento, dev)
                elif titulo == "Ubicación":
                    _agregar_tabla_datos(documento, dev, campos)
                    _agregar_enlaces_ubicacion(documento, dev)
                elif camaras_aparte and any(c == "camaras_ip" for _, c in campos):
                    _agregar_tabla_datos(documento, dev, [x for x in campos if x[1] != "camaras_ip"])
                    _agregar_tabla_camaras_ip(documento, dev)
                else:
                    _agregar_tabla_datos(documento, dev, campos)
        _agregar_tabla_accesos_internet(documento, dev)
        if modo_seguridad:
            _agregar_tabla_alertas(documento, dev)
            _agregar_movimiento_lateral_word(documento, dev)
        _agregar_capturas_word(documento, dev)

    _agregar_bloque_firma(documento, autor, _sitio_de(resultados))
    documento.save(ruta)


def _texto_movimiento_lateral_cliente(dev, res):
    """Un párrafo llano para el resumen del cliente."""
    con_servicios = [e for e in res.get("equipos") or [] if e.get("puertos")]
    graves = sum(1 for hs in (res.get("hallazgos") or {}).values()
                 for g, *_ in hs if g == "alta")
    texto = (f"el grabador {_nombre_equipo_cliente(dev)} tiene una puerta de entrada desde "
             f"internet ({', '.join(res['puertas'])}). ")
    if con_servicios:
        texto += (f"Quien entrase por ella estaría dentro de su red y vería {len(res['equipos'])} "
                  f"equipo(s), {len(con_servicios)} de ellos con servicios a la vista"
                  + (f" y {graves} punto(s) débil(es) importante(s)" if graves else "") + ". ")
    elif res.get("frase_red"):
        texto += f"{res['frase_red']}, según sus propios registros. "
    return texto + ("La medida que corta este camino es separar las cámaras y el grabador en "
                    "su propia red, y cerrar esa puerta de entrada.")


TEXTO_SIN_PUERTA_DE_ENTRADA = (
    "no aplica. El equipo no tiene ninguna entrada desde fuera (P2P, puertos o acceso "
    "abiertos en internet, vulnerabilidades conocidas ni contraseña débil o de fábrica), "
    "así que no hay un camino desde internet hasta la red del cliente a través del grabador.")


def _agregar_movimiento_lateral_word(documento, dev):
    """Apartado 'Qué vería un atacante desde el grabador' (ver movimiento_lateral.py):
    la cadena internet -> puerta de entrada -> grabador -> red y una ficha por equipo."""
    import movimiento_lateral as ml
    res = dev.get("movimiento_lateral")
    if not res and not ml.puertas_de_entrada(dev.get("alertas") or [], dev):
        # Que se vea que se comprobó y no que se olvidó (decidido 03/12/2026).
        p = documento.add_paragraph()
        p.add_run("Qué vería un atacante desde el grabador: ").bold = True
        p.add_run(TEXTO_SIN_PUERTA_DE_ENTRADA)
        return
    if not res or not res.get("puertas"):
        return
    documento.add_heading("Qué vería un atacante desde el grabador", level=2)
    documento.add_paragraph(res.get("resumen") or "")
    p = documento.add_paragraph()
    p.add_run("Cadena: ").bold = True
    p.add_run("internet → " + " / ".join(res["puertas"]) + " → grabador → red local → "
              + (f"{len(res['equipos'])} equipo(s)" if res.get("equipos") else "no revisada"))
    a = res.get("autorizacion")
    if a:
        documento.add_paragraph(
            f"Revisión de la red {a.get('red')} autorizada por el técnico {a.get('tecnico') or '—'} "
            f"el {a.get('fecha')}, solo mirando: sin probar contraseñas, sin iniciar sesión, sin "
            "explotar fallos y sin cambiar nada en ningún equipo.")
    conocidos = res.get("conocidos") or {}
    if res.get("frase_red"):
        documento.add_paragraph(f"{res['frase_red']} (según sus propios registros, no un escaneo):")
        for grupo, titulo in (("pcs", "PCs que se conectan a él"),
                              ("video", "Grabadores y otros equipos de vídeo"),
                              ("camaras", "Cámaras")):
            for ip, detalle in ml.ordenar_conocidos(grupo, conocidos.get(grupo)):
                documento.add_paragraph(f"{titulo}: {ip} ({detalle})", style="List Bullet")
    equipos = res.get("equipos") or []
    if not equipos:
        documento.add_paragraph("Los demás equipos de la red no se revisaron"
                                + (f": {res['motivo']}." if res.get("motivo") else "."))
    else:
        tabla = documento.add_table(rows=1, cols=3)
        _bordes_tabla(tabla)
        for celda, texto in zip(tabla.rows[0].cells, ("Equipo", "Lo que se ve sin contraseña",
                                                     "Qué significa y cómo cerrarlo")):
            celda.text = texto
            celda.paragraphs[0].runs[0].bold = True
        for e in equipos:
            if not e.get("puertos"):
                continue
            celdas = tabla.add_row().cells
            nombre = (e.get("nombre") or {}).get("equipo")
            celdas[0].text = f"{e['ip']}\n{e['tipo']}" + (f"\n{nombre}" if nombre else "")
            celdas[1].text = "; ".join(f"puerto {p}: {s}" for p, s in sorted(e["servicios"].items()))
            celdas[2].text = "\n".join(f"[{g}] {q}: {s}. Cómo cerrarlo: {c}."
                                       for g, q, s, c in ml.hallazgos_de(e)) or "—"
        _anchos(tabla, (3.5, 6.0, 7.5))
        sin = [e["ip"] for e in equipos if not e.get("puertos")]
        if sin:
            documento.add_paragraph(f"Además, {len(sin)} equipo(s) encendidos sin servicios "
                                    f"a la vista (móviles, tablets...): {', '.join(sin)}.")
    documento.add_paragraph(
        "Lo que corta el camino: 1) separar el CCTV en su propia red (VLAN o red de "
        "invitados); 2) cerrar la puerta de entrada del grabador; 3) corregir los puntos "
        "marcados [alta].")


def _agregar_hipervinculo(parrafo, url, texto):
    """Enlace que se puede pulsar en Word (python-docx no trae función)."""
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    rel = parrafo.part.relate_to(url, "http://schemas.openxmlformats.org/officeDocument/"
                                      "2006/relationships/hyperlink", is_external=True)
    enlace = OxmlElement("w:hyperlink")
    enlace.set(qn("r:id"), rel)
    run = OxmlElement("w:r")
    props = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "0563C1")
    subrayado = OxmlElement("w:u")
    subrayado.set(qn("w:val"), "single")
    props.append(color)
    props.append(subrayado)
    run.append(props)
    t = OxmlElement("w:t")
    t.text = texto
    run.append(t)
    enlace.append(run)
    parrafo._p.append(enlace)


def _agregar_enlaces_ubicacion(documento, dev):
    """Debajo de la tabla de Ubicación: enlaces al mapa (no se consulta nada)
    y la atribución obligatoria de DB-IP si se usó su base."""
    par = _ubic.par_de_texto(dev.get("coordenadas_equipo"))
    if par:
        p = documento.add_paragraph()
        p.add_run("Ver en el mapa: ").bold = True
        for n, (nombre, url) in enumerate(_ubic.enlaces_mapa(par)):
            if n:
                p.add_run(" · ")
            _agregar_hipervinculo(p, url, nombre)
    if dev.get("ubicacion_ip"):
        p = documento.add_paragraph()
        p.add_run("La ubicación por IP es aproximada: puede errar varios km y, con 4G/CGNAT, "
                  "indicar la central del operador. IP Geolocation by DB-IP "
                  "(https://db-ip.com), licencia CC BY 4.0.").font.size = Pt(8)


def _agregar_tabla_alertas(documento, dev):
    documento.add_heading("Alertas de seguridad", level=2)
    recomendaciones = dev.get("recomendaciones") or _recomendaciones_para_alertas(dev.get("alertas") or [])
    if not recomendaciones:
        documento.add_paragraph("Sin alertas de seguridad detectadas.")
        return
    tabla = documento.add_table(rows=1, cols=2)
    _bordes_tabla(tabla)
    for celda, texto in zip(tabla.rows[0].cells, ("Hallazgo", "Qué hacer")):
        celda.text = texto
        celda.paragraphs[0].runs[0].bold = True
        _sombrear_celda(celda, _GRIS_CABECERA)
    for alerta, recomendacion in recomendaciones:
        celdas = tabla.add_row().cells
        celdas[0].text = alerta
        grave = _es_alerta_grave(alerta)
        _sombrear_celda(celdas[0], _COLOR_RIESGO["Alto"] if grave else _COLOR_RIESGO["Medio"])
        celdas[1].text = recomendacion
        for celda in celdas:
            for run in celda.paragraphs[0].runs:
                run.font.size = Pt(9)
    _anchos(tabla, (8.5, 8.5))


def _filas_camaras_ip(texto):
    """Una fila por cámara del campo 'Cámaras IP' (una línea por cámara, datos
    separados por ' | '): {canal, nombre, ip, modelo, serial, fw, mac}."""
    filas = []
    for linea in str(texto or "").split("\n"):
        # El nombre entre paréntesis es opcional: los XVR suelen no tenerlo
        # (visto real 02/11/2026) y entonces la cámara no entraba en la tabla.
        # El nombre puede llevar paréntesis dentro («1 CTRA. GR-DÍLAR (GIMNASIO)»): se
        # corta en el «): » que lo cierra (visto real 01/12/2026: faltaban los canales 1-3).
        m = re.match(r"\s*Canal (\d+)(?: \((.*?)\))?: (.*)", linea)
        if not m:
            continue
        fila = {"canal": m.group(1), "nombre": m.group(2) or ""}
        for parte in m.group(3).split(" | "):
            clave, _, valor = parte.partition(" ")
            fila[{"IP": "ip", "Modelo": "modelo", "Serial": "serial", "FW": "fw",
                  "MAC": "mac"}.get(clave, clave.lower())] = valor.strip()
        filas.append(fila)
    return filas


def _agregar_tabla_camaras_ip(documento, dev):
    # Una fila por cámara y una columna por dato: en una sola celda, las 8
    # cámaras quedaban pegadas una a otra y no se leían.
    filas = _filas_camaras_ip(dev.get("camaras_ip"))
    if not filas:
        return False
    titulo_tabla = documento.add_paragraph("Cámaras IP")
    titulo_tabla.runs[0].bold = True
    titulo_tabla.paragraph_format.keep_with_next = True
    columnas = (("Canal", "canal"), ("Nombre", "nombre"), ("IP", "ip"), ("Modelo", "modelo"),
                ("Serial", "serial"), ("Firmware", "fw"), ("MAC", "mac"))
    tabla = documento.add_table(rows=1, cols=len(columnas))
    _bordes_tabla(tabla)
    for celda, (titulo, _) in zip(tabla.rows[0].cells, columnas):
        celda.text = titulo
        celda.paragraphs[0].runs[0].bold = True
        celda.paragraphs[0].runs[0].font.size = Pt(8.5)
        _sombrear_celda(celda, _GRIS_CABECERA)
    # Nombre del canal: si la cámara no trae uno propio se usa el título del
    # canal en el grabador (visto real 05/11/2026: salían "—" con los canales
    # llamados ENTRADA_PRINCIPAL, etc.).
    titulos = dict(re.findall(r"Canal (\d+): ([^\n]+)", str(dev.get("titulos_canal") or "")))
    for n, fila in enumerate(filas):
        celdas = tabla.add_row().cells
        for celda, (_, clave) in zip(celdas, columnas):
            valor = fila.get(clave, "")
            if clave == "nombre" and (not valor or valor == fila.get("serial")):
                valor = titulos.get(fila.get("canal"), "").strip() or "—"
            if clave == "mac" and not valor:
                valor = "—"  # cámaras por internet: el grabador no conoce su MAC
            if clave == "ip":
                valor = valor.replace(":", ":​")  # que corte después de ':' y no en medio
            if clave == "fw":
                valor = valor.replace(" (build ", "\n(build ")
            celda.text = valor
            for p in celda.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8)
            if n % 2:
                _sombrear_celda(celda, _GRIS_FILA)
    _anchos(tabla, (1.1, 2.6, 2.6, 3.1, 2.7, 3.0, 1.9))
    return True


def _linea_de_tiempo_compromiso(dev, sospechosas):
    """[(fecha 'AAAA-MM-DD HH:MM', texto)] con lo fechado que se sabe de las
    cuentas sospechosas: altas, últimos accesos y sesiones abiertas."""
    eventos = []
    for f in dev.get("usuarios_auditoria") or []:
        if f["usuario"] in sospechosas:
            m = re.match(r"(\d{2})/(\d{2})/(\d{4}) (\d{2}:\d{2})(.*)", str(f.get("creado") or ""))
            if m:
                eventos.append((f"{m.group(3)}-{m.group(2)}-{m.group(1)} {m.group(4)}",
                                f"se crea la cuenta {f['usuario']}{m.group(5)}"))
    texto_log = str(dev.get("eventos_log") or "")
    for n, fecha, resto in re.findall(r"(\S+) el (\d{4}-\d{2}-\d{2} \d{2}:\d{2})[^,|]*?(?: desde ([^,|]+))?(?=,|\||$)",
                                      texto_log.split("altas de usuario:", 1)[1] if "altas de usuario:" in texto_log else ""):
        if n in sospechosas:
            eventos.append((fecha, f"se crea la cuenta {n}" + (f" desde {resto.strip()}" if resto else "")))
    accesos = _accesos_por_cuenta(dev)
    for n in sospechosas:
        if n in accesos:
            a = accesos[n]
            m = re.match(r"(\d{2})/(\d{2}) (\d{2}:\d{2})", a)
            fecha = f"{date.today().year}-{m.group(2)}-{m.group(1)} {m.group(3)}" if m else a[:16]
            eventos.append((fecha, f"último acceso registrado de {n}"))
    for nombre, desde, fecha in re.findall(r"(\S+) desde (\S+)[^\n]*?conectado desde: (\d{4}-\d{2}-\d{2} \d{2}:\d{2})",
                                           str(dev.get("sesiones_activas") or "")):
        try:  # la sesión de la propia auditoría no es un indicio
            if datetime.now() - datetime.strptime(fecha, "%Y-%m-%d %H:%M") < timedelta(hours=2):
                continue
        except ValueError:
            pass
        eventos.append((fecha, f"sesión de {nombre} desde {desde} abierta (sigue abierta)"))
    return sorted(set(eventos))


def _agregar_indicios_compromiso(documento, dev):
    """Sección que junta las señales de que el equipo fue accedido por
    terceros, con línea de tiempo y pasos de limpieza. Solo si hay señales."""
    sospechosas = [n for n, _m in _cuentas_sospechosas(dev)]
    p2p_abierto = str(dev.get("p2p_sin_auth") or "").startswith("SÍ")
    usuario_nuevo = "USUARIO NUEVO" in str(dev.get("cambios_datos") or "")
    if not (sospechosas or usuario_nuevo):
        return False
    documento.add_heading("Indicios de compromiso", level=2)
    documento.add_paragraph(
        "Hay señales de que personas ajenas accedieron a este equipo con permisos de "
        "administrador. Conviene tratarlo como un incidente: confirmar con el cliente y "
        "limpiar el equipo en el orden indicado abajo.")
    puntos = []
    if dev.get("cuentas_sospechosas"):
        puntos.append(f"Cuentas sospechosas: {dev['cuentas_sospechosas']}.")
    if dev.get("cuentas_en_uso"):
        puntos.append(f"Siguen entrando con ellas: {dev['cuentas_en_uso']}.")
    if dev.get("cuentas_cruce"):
        puntos.append(f"Las mismas cuentas aparecen en otros equipos: {dev['cuentas_cruce']}.")
    if usuario_nuevo:
        puntos.append(f"Cambios desde la auditoría anterior: {dev['cambios_datos']}.")
    if p2p_abierto:
        puntos.append("El equipo acepta el túnel P2P sin contraseña: con solo el número de serie "
                      "se llega a él desde internet. Es la vía de entrada más probable.")
    claves = [f["usuario"] for f in (dev.get("usuarios_auditoria") or [])
              if "contraseña aparece" in f.get("obs", "")]
    if claves:
        puntos.append("El equipo entrega las contraseñas de los usuarios a quien es administrador: "
                      "hay que darlas por conocidas.")
    for p in puntos:
        documento.add_paragraph(p, style="List Bullet")
    linea = _linea_de_tiempo_compromiso(dev, sospechosas)
    if linea:
        par = documento.add_paragraph("Línea de tiempo")
        par.runs[0].bold = True
        desfase = _desfase_reloj_min(dev.get("hora_equipo"), dev.get("_hora_pc")) \
            if dev.get("hora_equipo") else None
        if desfase is not None and abs(desfase) >= _UMBRAL_RELOJ_MINUTOS:
            documento.add_paragraph(f"Ojo: las horas son las del equipo, y su reloj va "
                                    f"{abs(desfase):.0f} min {'adelantado' if desfase > 0 else 'atrasado'}.")
        for fecha, texto in linea:
            documento.add_paragraph(f"{fecha}: {texto}", style="List Bullet")
    par = documento.add_paragraph("Pasos de limpieza, en este orden")
    par.runs[0].bold = True
    pasos = []
    if p2p_abierto:
        pasos.append("Cerrar la entrada: desactivar el P2P (o desconectar el equipo de internet) "
                     "hasta actualizar el firmware.")
    else:
        pasos.append("Cerrar el acceso desde internet que no se use (P2P, reenvíos de puertos del "
                     "router, UPnP).")
    if sospechosas:
        pasos.append(f"Borrar las cuentas: {', '.join(sospechosas)}.")
    pasos.append("Cambiar las contraseñas de las cuentas que quedan por claves nuevas y únicas, "
                 "también donde se repitan (otros equipos, router, apps).")
    pasos.append("Actualizar el firmware a la última versión de Dahua.")
    pasos.append("Guardar este informe como evidencia antes de limpiar y volver a auditar en unos "
                 "días para confirmar que no reaparecen cuentas ni accesos.")
    for n, p in enumerate(pasos, 1):
        documento.add_paragraph(f"{n}. {p}")
    return True


def _agregar_tabla_usuarios(documento, dev):
    """Una fila por usuario del equipo: grupo, qué puede hacer, último acceso
    y observaciones (nunca la contraseña)."""
    filas = dev.get("usuarios_auditoria") or []
    if not filas:
        return False
    titulo_tabla = documento.add_paragraph("Detalle de usuarios")
    titulo_tabla.runs[0].bold = True
    titulo_tabla.paragraph_format.keep_with_next = True
    columnas = (("Usuario", "usuario"), ("Grupo", "grupo"), ("Puede", "permisos"),
                ("Creado", "creado"), ("Último acceso (7 días)", "ultimo"),
                ("Observaciones", "obs"))
    tabla = documento.add_table(rows=1, cols=len(columnas))
    _bordes_tabla(tabla)
    for celda, (titulo, _) in zip(tabla.rows[0].cells, columnas):
        celda.text = titulo
        celda.paragraphs[0].runs[0].bold = True
        celda.paragraphs[0].runs[0].font.size = Pt(8.5)
        _sombrear_celda(celda, _GRIS_CABECERA)
    for n, fila in enumerate(filas):
        celdas = tabla.add_row().cells
        for celda, (_, clave) in zip(celdas, columnas):
            celda.text = str(fila.get(clave, ""))
            for p in celda.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8)
            if n % 2:
                _sombrear_celda(celda, _GRIS_FILA)
    _anchos(tabla, (2.0, 1.5, 4.2, 2.6, 2.6, 4.1))
    return True


_PALABRAS_FALLO_LOGIN = ("fail", "fall", "error", "lock", "bloque", "incorrect", "invalid", "inválid")
# Inicio y cierre de sesión en el registro del equipo, en inglés y en castellano.
# Visto real 12/12/2026: ITC413 con firmware en castellano anota "Iniciar sesión"
# y "Cerrar sesión"; otros "Usuario conectado." / "Desconex. usuario" o
# "User logged in." / "Logout".
_PALABRAS_LOGIN = ("login", "log in", "logged in", "logon", "conectado",
                   "inicio de sesi", "inicio sesi", "iniciar sesi")
_PALABRAS_LOGOUT = ("logout", "log out", "desconex", "desconect", "cierre", "cerrar sesi")


def _fecha_corta(fecha):
    if isinstance(fecha, datetime):
        return fecha.strftime("%Y-%m-%d %H:%M")
    return str(fecha or "")[:16].replace("T", " ")


def _accesos_desde_internet(evidencia, sesiones_txt=None):
    """De cada login del registro del equipo con una IP de internet: quién,
    desde qué IP, cuándo por primera y última vez, y cuántas veces entró o
    falló. Sirve el registro del SDK ([fecha, operador, operación, contexto,
    detalle]) y el de la web (dicts). Lo que entra por P2P (la app con el
    número de serie) el equipo lo anota como 127.0.0.1 y no sale aquí."""
    accesos = {}
    for e in evidencia or []:
        if isinstance(e, dict):
            todo = " ".join(f"{k}={v}" for k, v in e.items())
            bajo, tipo = todo.lower(), str(e.get("Type") or "").lower()
            fecha = e.get("Time") or e.get("Date") or ""
            usuario = e.get("User") or e.get("Detail.UserName") or ""
            # Account.LockUser: la cuenta se bloqueó por contraseñas erróneas (visto real).
            es_sesion = ("login" in tipo or "login" in bajo or "conectado" in bajo
                         or "lockuser" in tipo)
            salida = any(p in bajo for p in ("logout", "desconect"))
            fallo = "lockuser" in tipo or any(p in bajo for p in _PALABRAS_FALLO_LOGIN)
            if "unlock" in tipo:
                continue
            texto_ips = todo
        elif isinstance(e, (list, tuple)) and len(e) >= 5:
            fecha, operador, operacion, contexto, detalle = (e[0], str(e[1] or ""), str(e[2] or ""),
                                                            str(e[3] or ""), str(e[4] or ""))
            op, cabecera = operacion.lower(), f"{operacion} {contexto}".lower()
            m = re.search(r"(?:Nombre(?: Usr| de usuario)?|Username|User Name)\s*:\s*([^\s\\\"]+)",
                          detalle)
            usuario = (m.group(1) if m else operador).strip()
            es_sesion = any(p in cabecera for p in _PALABRAS_LOGIN)
            if "remot" in op:  # "Info remoto: Canal 9 Usuario conectado" = una cámara
                continue
            salida = any(p in op for p in _PALABRAS_LOGOUT)
            fallo = any(p in cabecera for p in _PALABRAS_FALLO_LOGIN)
            texto_ips = f"{contexto} {detalle}"
        else:
            continue
        if not es_sesion or (salida and not fallo):
            continue
        for ip in dict.fromkeys(re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", texto_ips)):
            if not _ip_es_publica(ip):
                continue
            clave = (usuario or "sin usuario anotado", ip)
            cuando = _fecha_corta(fecha)
            a = accesos.setdefault(clave, {"usuario": clave[0], "ip": ip, "primera": cuando,
                                           "ultima": cuando, "correctos": 0, "fallidos": 0})
            if cuando:
                a["primera"] = min(filter(None, (a["primera"], cuando)))
                a["ultima"] = max(a["ultima"], cuando)
            a["fallidos" if fallo else "correctos"] += 1
    for s in _sesiones_de_internet(sesiones_txt):
        clave = (s["usuario"], s["ip"])
        a = accesos.setdefault(clave, {"usuario": s["usuario"], "ip": s["ip"], "primera": s["desde"],
                                       "ultima": s["desde"], "correctos": 0, "fallidos": 0})
        a["ahora"] = True
        if s["desde"]:
            a["ultima"] = max(a["ultima"] or "", s["desde"])
            a["primera"] = a["primera"] or s["desde"]
    filas = sorted(accesos.values(), key=lambda a: (bool(a.get("ahora")), a["ultima"]), reverse=True)
    for a in filas:
        a["lugar"], a["pais"] = _lugar_de_ip(a["ip"])
    return filas


def _sesiones_de_internet(sesiones_txt):
    """Sesiones abiertas ahora mismo desde una IP de internet, del texto de
    _leer_sesiones_activas_http ('admin desde 1.2.3.4 [IP de internet] (Web3.0) -
    conectado desde: 2026-11-26 10:00:00')."""
    sesiones = []
    for linea in str(sesiones_txt or "").splitlines():
        m = re.match(r"\s*(.+?) desde (\d{1,3}(?:\.\d{1,3}){3})\b.*?- conectado desde: (.*)$", linea)
        if m and _ip_es_publica(m.group(2)):
            desde = m.group(3).strip()
            sesiones.append({"usuario": m.group(1).strip(), "ip": m.group(2),
                             "desde": "" if desde == "?" else _fecha_corta(desde)})
    return sesiones


def _lugar_de_ip(ip):
    """(«Ciudad, País», «País») de la base DB-IP local (sin consultar internet),
    o ('', '') si no hay base o dato."""
    try:
        import ubicacion
        datos = ubicacion.ubicacion_por_ip(ip)
    except Exception:
        log.debug("País de %s no disponible", ip, exc_info=True)
        return "", ""
    if not datos:
        return "", ""
    lugar = ", ".join(dict.fromkeys(filter(None, (datos.get("ciudad"), datos.get("pais")))))
    return lugar, datos.get("pais") or ""


def _reputacion_corta(ip, dev=None):
    """'MALICIOSA (AbuseIPDB 100 %)', 'sin reportes (AbuseIPDB 0 %)' o '' si esa IP
    no se consultó (sin claves o fuera del cupo). Nunca consulta nada nuevo."""
    r = ((dev or {}).get("_reputacion_por_ip") or {}).get(ip) or _CACHE_REPUTACION.get(ip)
    if not r or (r.get("error") and "abuso" not in r and not r.get("gn_clase")):
        return ""
    fuentes = []
    if r.get("abuso") is not None:
        fuentes.append(f"AbuseIPDB {r['abuso']} %")
    if r.get("gn_clase") == "malicious":
        fuentes.append("GreyNoise: maliciosa")
    if r.get("tor"):
        fuentes.append("Tor")
    detalle = f" ({', '.join(fuentes)})" if fuentes else ""
    return ("MALICIOSA" if _es_maliciosa(r) else "sin reportes") + detalle


def _pais_de_referencia(dev):
    """País de la IP pública del equipo (o de la red del PC), para comparar."""
    ip, _marca = _ip_para_ubicacion(dev)
    return _lugar_de_ip(ip)[1] if ip else ""


def _evaluar_acceso_otro_pais(dev):
    """Login CORRECTO desde una IP de internet de un país distinto al del equipo:
    o alguien del cliente de viaje, o un intruso con la contraseña."""
    referencia = _pais_de_referencia(dev)
    if not referencia:
        return None
    fuera = [a for a in _accesos_desde_internet(dev.get("_evidencia_log"), dev.get("sesiones_activas"))
             if (a["correctos"] or a.get("ahora")) and a["pais"] and a["pais"] != referencia]
    if not fuera:
        return None
    lista = "; ".join(f"{a['usuario']} desde {a['ip']} ({a['lugar'] or a['pais']}, último "
                      f"{a['ultima'] or '?'}{', conectado ahora' if a.get('ahora') else ''})"
                      for a in fuera[:5])
    if len(fuera) > 5:
        lista += f" y {len(fuera) - 5} más"
    return (f"ACCESO DESDE OTRO PAÍS: {lista}; el equipo está en {referencia}. Si no es alguien "
            f"del cliente de viaje, alguien de fuera tiene la contraseña")


def _agregar_tabla_accesos_internet(documento, dev, tope=30):
    """Usuario, IP pública, lugar, reputación y fechas de los logins desde
    internet, y las sesiones abiertas desde internet en el momento de auditar."""
    filas = _accesos_desde_internet(dev.get("_evidencia_log"), dev.get("sesiones_activas"))
    if not filas:
        return False
    for f in filas:
        f["reputacion"] = _reputacion_corta(f["ip"], dev)
        f["ahora_txt"] = "SÍ" if f.get("ahora") else ""
    titulo_tabla = documento.add_paragraph("Inicios de sesión desde internet")
    titulo_tabla.runs[0].bold = True
    titulo_tabla.paragraph_format.keep_with_next = True
    columnas = (("Usuario", "usuario"), ("IP pública", "ip"), ("Lugar aproximado", "lugar"),
                ("Reputación", "reputacion"), ("Primera vez", "primera"), ("Última vez", "ultima"),
                ("Correctos", "correctos"), ("Fallidos", "fallidos"), ("Conectado ahora", "ahora_txt"))
    tabla = documento.add_table(rows=1, cols=len(columnas))
    _bordes_tabla(tabla)
    for celda, (titulo, _) in zip(tabla.rows[0].cells, columnas):
        celda.text = titulo
        celda.paragraphs[0].runs[0].bold = True
        celda.paragraphs[0].runs[0].font.size = Pt(8.5)
        _sombrear_celda(celda, _GRIS_CABECERA)
    referencia = _pais_de_referencia(dev)
    for n, fila in enumerate(filas[:tope]):
        celdas = tabla.add_row().cells
        for celda, (_, clave) in zip(celdas, columnas):
            valor = fila.get(clave)
            celda.text = str(valor if valor not in (None, "") else "—")
            for p in celda.paragraphs:
                for run in p.runs:
                    run.font.size = Pt(8)
                    # En negrita lo que pide mirar: IP maliciosa, otro país, sesión abierta.
                    if (clave == "reputacion" and str(valor).startswith("MALICIOSA")) \
                            or (clave == "lugar" and referencia and fila.get("pais")
                                and fila["pais"] != referencia) \
                            or (clave == "ahora_txt" and valor):
                        run.bold = True
            if n % 2:
                _sombrear_celda(celda, _GRIS_FILA)
    _anchos(tabla, (2.0, 2.2, 2.8, 2.4, 2.0, 2.0, 1.3, 1.3, 1.2))
    nota = (("" if len(filas) <= tope else f"Se muestran las {tope} más recientes de {len(filas)}. ")
            + "El lugar es aproximado (base de países local)"
            + (f"; en negrita, los de fuera de {referencia}" if referencia else "") + ". "
            + "La reputación sale de AbuseIPDB y GreyNoise si hay claves configuradas («—» = no "
              "consultada). «Conectado ahora» puede ser esta misma auditoría si se entró por la IP "
              "pública. Quien entra por la app con el número de serie (P2P) no sale aquí: el "
              "equipo lo anota como 127.0.0.1, sin su IP real.")
    p = documento.add_paragraph(nota)
    for run in p.runs:
        run.font.size = Pt(8)
        run.italic = True
    return True


def _canales_a_revisar(estado_camaras, num_canales):
    """Canales con cámara conectada. Si no se pudo leer el estado de las
    cámaras, todos; si se leyó y no hay ninguna conectada, ninguno (visto real
    01/11/2026: NVR5216 sin cámaras; antes se probaban los 16 canales igual)."""
    texto = str(estado_camaras or "")
    conectados = [int(m.group(1)) for m in re.finditer(r"Canal (\d+): CONNECTED", texto)]
    if conectados or re.search(r"Canal \d+: \w+", texto):
        return conectados
    try:
        return list(range(1, min(int(num_canales or 0), 64) + 1))
    except (TypeError, ValueError):
        return []


def _sin_camara_a_empty(estado_camaras, camaras_ip, canales_tipo):
    """Canales IP sin cámara agregada que el equipo da igual como CONNECTED
    (visto real 05/11/2026, NVR2104HS 1A0000APAZ00001: canal 4 vacío y
    'CONNECTED'): se marcan EMPTY para no revisarles grabación ni imagen."""
    texto = str(estado_camaras or "")
    con_camara = {int(c) for c in re.findall(r"^\s*Canal (\d+)", str(camaras_ip or ""), re.M)}
    desglose = str(canales_tipo or "").split(";")[0]
    if not con_camara or not re.search(r"\d+ IP\b", desglose):
        return estado_camaras
    m = re.search(r"(\d+) analógicos", desglose)
    analogicos = int(m.group(1)) if m else 0
    return re.sub(r"Canal (\d+): CONNECTED\b",
                  lambda x: x.group(0) if int(x.group(1)) <= analogicos
                  or int(x.group(1)) in con_camara else f"Canal {x.group(1)}: EMPTY", texto)


def _depurar_canales_vacios(dev):
    """Sobre el resultado final (ya unidas las pasadas por cortes del túnel):
    canales IP sin cámara -> EMPTY, y fuera de 'SIN GRABACIÓN EN 24 H'. Visto
    real 05/11/2026: la primera pasada no llegó a leer las cámaras IP, la
    corrección no se aplicó y su estado/grabación quedaron en el informe."""
    nuevo = _sin_camara_a_empty(dev.get("estado_camaras"), dev.get("camaras_ip"),
                                dev.get("canales_tipo"))
    if not nuevo or nuevo == dev.get("estado_camaras"):
        return
    dev["estado_camaras"] = nuevo
    vacios = {int(c) for c in re.findall(r"Canal (\d+): EMPTY", nuevo)}
    grab = str(dev.get("grabacion_estado") or "")
    m = re.search(r"SIN GRABACIÓN EN 24 H: (.*?)(?= \| |$)", grab)
    if not m:
        return
    quedan = [x for x in re.findall(r"Canal \d+ \([^)]*\)", m.group(1))
              if int(re.match(r"Canal (\d+)", x).group(1)) not in vacios]
    quitados = len(re.findall(r"Canal \d+ \(", m.group(1))) - len(quedan)
    grab = grab.replace(m.group(0), ("SIN GRABACIÓN EN 24 H: " + ", ".join(quedan)) if quedan else "")
    grab = re.sub(r"( \| )+", " | ", grab).strip(" |")
    grab = re.sub(r"de (\d+) canal\(es\) revisado",
                  lambda x: f"de {int(x.group(1)) - quitados} canal(es) revisado", grab, count=1)
    dev["grabacion_estado"] = grab


def _ninguna_camara_conectada(estado_camaras):
    texto = str(estado_camaras or "")
    return (bool(re.search(r"Canal \d+: \w+", texto))
            and not re.search(r"Canal \d+: CONNECTED\b", texto))


def _evaluar_p2p_sin_clave(texto):
    if texto and str(texto).startswith("SÍ"):
        return ("TÚNEL P2P SIN CONTRASEÑA: con solo el número de serie, cualquiera puede llegar a "
                "los puertos del equipo por la nube de Dahua (es lo que aprovechan herramientas "
                "como p2pwn)")
    return None


def _anotar_tunel_p2p(alertas, dev):
    """Completa la alerta del túnel sin contraseña con lo que la agrava o con
    lo que no la cierra (visto real 26/11/2026, XVR5104H-X1: Modo Cuenta
    activado y aun así el túnel por serie se abría; con CVE-2021-33044/33045 en
    el firmware, por ese túnel se llega a un login que se puede saltar)."""
    cves = " ".join(a for a in alertas if a.startswith("VULNERABILIDADES CONOCIDAS EN EL FIRMWARE"))
    salto_login = sorted(set(re.findall(r"CVE-2021-3304[45]", cves)))
    paas = str(dev.get("paas_estado") or "")
    nuevas = []
    for a in alertas:
        if a.startswith("TÚNEL P2P SIN CONTRASEÑA"):
            if salto_login:
                a += (f"; y como el firmware tiene {', '.join(salto_login)} (salto del login), por "
                      f"ese túnel se puede entrar sin saber la contraseña")
            if re.search(r"\bHabilitado", paas):
                a += ("; el Modo Cuenta (Dolynk) está activado, pero no impide este túnel por "
                      "número de serie")
        nuevas.append(a)
    return nuevas


def _evaluar_sin_camaras(estado_camaras):
    if _ninguna_camara_conectada(estado_camaras):
        return ("NINGUNA CÁMARA CONECTADA: el grabador no tiene ninguna cámara funcionando, "
                "así que no está grabando nada")
    return None


def _texto_alarmas_activas(tapadas, perdidas, estado_camaras):
    """Texto de "Alarmas activas" del reporte. tapadas/perdidas: canales (desde 1), o
    None si el equipo no contestó esa consulta. La pérdida de vídeo de un canal que
    "Estado de cámaras" ya da como no conectado (o sin cámara) no se repite."""
    if tapadas is None and perdidas is None:
        return None
    no_conectados = {int(c) for c, e in re.findall(r"Canal (\d+): (\w+)", str(estado_camaras or ""))
                     if e.upper() != "CONNECTED"}
    partes, revisado = [], []
    if tapadas is not None:
        revisado.append("cámara tapada")
        if tapadas:
            partes.append("CÁMARA TAPADA: " + ", ".join(f"canal {c}" for c in tapadas))
    if perdidas is not None:
        revisado.append("pérdida de vídeo")
        nuevas = [c for c in perdidas if c not in no_conectados]
        if nuevas:
            partes.append("PÉRDIDA DE VÍDEO: " + ", ".join(f"canal {c}" for c in nuevas))
    if partes:
        return " | ".join(partes)
    return "Ninguna ahora (" + " y ".join(revisado) + ")"


def _evaluar_alarmas_activas(texto):
    t = str(texto or "")
    partes = []
    m = re.search(r"CÁMARA TAPADA: ([^|]+)", t)
    if m:
        partes.append(f"tapada o con la imagen bloqueada en {m.group(1).strip()}")
    m = re.search(r"PÉRDIDA DE VÍDEO: ([^|]+)", t)
    if m:
        partes.append(f"sin vídeo en {m.group(1).strip()}")
    if partes:
        return ("CÁMARA TAPADA O SIN VÍDEO AHORA: " + "; ".join(partes)
                + " (alarma activa del propio equipo al auditar)")
    return None


def _canales_sin_imagen(dev):
    """Canales con cámara conectada que quedaron sin imagen."""
    capturas = {int(c) for c in (dev.get("capturas") or {})}
    conectados = [int(c) for c in re.findall(r"Canal (\d+): CONNECTED",
                                             str(dev.get("estado_camaras") or ""))]
    return [c for c in conectados if c not in capturas]


def _qr_serial_png(serial):
    """PNG (bytes) con el código QR del número de serie, o None si no hay
    segno o el serial no es válido."""
    if segno is None or not re.fullmatch(r"[A-Za-z0-9]{8,20}", str(serial or "")):
        return None
    buf = io.BytesIO()
    # Mismo formato que el QR que muestra la web del propio grabador (decodificado
    # de uno real): el serial en modo byte con corrección H. El mismo texto en
    # modo alfanumérico con corrección M no lo aceptaba DMSS.
    segno.make_qr(str(serial).upper(), error="h", mode="byte", boost_error=False).save(
        buf, kind="png", scale=10, border=4)
    return buf.getvalue()


def _agregar_identificacion_con_qr(documento, dev, campos):
    # Datos de identificación a la izquierda y, al lado, el código QR del
    # número de serie para agregar el equipo en DMSS (Agregar dispositivo →
    # Escanear código QR) sin tipear el serial.
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    marco = documento.add_table(rows=1, cols=2)
    marco.autofit = False
    celda_datos, celda_qr = marco.rows[0].cells
    _agregar_tabla_datos(celda_datos, dev, campos, anchos=(3.6, 9.4))
    # La celda trae un párrafo vacío antes de la tabla anidada: se quita para
    # que la tabla quede alineada arriba con el QR.
    vacio = celda_datos.paragraphs[0]
    if not vacio.text and len(celda_datos.paragraphs) > 1:
        vacio._element.getparent().remove(vacio._element)
    parrafo = celda_qr.paragraphs[0]
    parrafo.alignment = WD_ALIGN_PARAGRAPH.CENTER
    parrafo.add_run().add_picture(io.BytesIO(_qr_serial_png(dev.get("serial"))),
                                  width=Inches(1.25))
    pie = celda_qr.add_paragraph(f"{str(dev.get('serial')).upper()}\n"
                                 "Escanear con DMSS para agregar el equipo")
    pie.alignment = WD_ALIGN_PARAGRAPH.CENTER
    for run in pie.runs:
        run.font.size = Pt(8)
        run.font.color.rgb = _rgb(_GRIS_TEXTO)
    _anchos(marco, (13.2, 3.8))


def _agregar_capturas_word(documento, dev):
    # Una imagen por canal, de a dos por fila, con el número y nombre del
    # canal debajo, para ver qué enfoca cada cámara.
    capturas = dev.get("capturas") or {}
    if not capturas:
        return
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    nombres = dict(re.findall(r"Canal (\d+): ([^\n]+)", str(dev.get("titulos_canal") or "")))
    # El título y sus notas van pegados a la primera fila de imágenes, para que
    # no quede el título solo al pie de una página.
    encabezado = [documento.add_heading("Imagen de cada cámara", level=2)]
    if dev.get("revision_imagenes"):
        encabezado.append(documento.add_paragraph(dev["revision_imagenes"]))
    faltan = _canales_sin_imagen(dev)
    if faltan:
        encabezado.append(documento.add_paragraph(
            "Sin imagen (la cámara no la entregó a tiempo durante la auditoría): "
            + ", ".join(f"Canal {c}" for c in faltan)))
    for parrafo in encabezado:
        parrafo.paragraph_format.keep_with_next = True
    canales = sorted(capturas, key=int)
    # De a tres por fila: con dos, una fila de imágenes 4:3 no entraba en el
    # resto de la página y quedaba media página en blanco.
    tabla = documento.add_table(rows=0, cols=3)
    for i in range(0, len(canales), 3):
        celdas = tabla.add_row().cells
        for celda, canal in zip(celdas, canales[i:i + 3]):
            parrafo = celda.paragraphs[0]
            parrafo.alignment = WD_ALIGN_PARAGRAPH.CENTER
            try:
                parrafo.add_run().add_picture(capturas[canal], width=Inches(2.1))
            except Exception:
                log.debug("No se pudo insertar %s", capturas[canal], exc_info=True)
                parrafo.add_run("(imagen no disponible)")
            nombre = nombres.get(str(canal))
            pie = celda.add_paragraph(f"Canal {canal}" + (f" - {nombre}" if nombre else ""))
            pie.alignment = WD_ALIGN_PARAGRAPH.CENTER
            for run in pie.runs:
                run.font.size = Pt(8.5)
                run.font.color.rgb = _rgb(_GRIS_TEXTO)


def _puerto_web_de(dev):
    """Averigua qué puerto usar para abrir el equipo en el navegador. El
    campo 'puerto' del dict significa cosas distintas según el método:
    - Broadcast (opción 3): 'puerto' YA es el puerto HTTP que reportó el
      propio equipo (nHttpPort), se usa tal cual.
    - HTTP/CGI (opciones 1/2): 'puerto' es el puerto HTTP real que
      respondió, se usa tal cual.
    - NetSDK TCP directo (opción 4): 'puerto' es el puerto de NetSDK
      (37777 por defecto), NO el de la web; se asume 80 por defecto ya
      que no se consultó ningún puerto HTTP real con éxito.
    - P2P (opción 5): no hay IP directa, no aplica (se filtra aparte)."""
    metodo = dev.get('metodo', '')
    if 'HTTP/CGI' in metodo or 'SearchDevice' in metodo:
        return dev.get('puerto') or '80'
    return '80'


def _serial_de_dev(dev):
    """Extrae el número de serie de un resultado P2P, probando los campos en
    orden y, como último recurso, el 'P2P [SERIAL]' de 'destino'."""
    serial = dev.get('serial') or dev.get('ip_wan')
    if serial and str(serial).upper() not in ("N/D", "REMOTA P2P"):
        return str(serial)
    destino = str(dev.get('destino', ''))
    if destino.startswith('P2P ['):
        return destino[len('P2P ['):].rstrip(']')
    return None


# Si en la PC está instalado el complemento web de Dahua (WebSocketServer*.exe),
# la web lo detecta por un WebSocket a 127.0.0.1 y le pasa el video a él; por el
# túnel el complemento no conecta y el video queda en blanco (visto real,
# NVR4232, 20/10/2026). Este script, inyectado en la página, hace fallar esa
# detección para que la web use su reproductor propio (WebSocket
# /rtspoverwebsocket), que sí pasa por el túnel. Deja pasar los WebSocket al
# propio puerto de la página y a los puertos rtspport/tcpport de la URL.
_SCRIPT_SIN_COMPLEMENTO = (
    b"<script>(function(){var W=window.WebSocket;if(!W)return;"
    b"var q=new URLSearchParams(location.search),ok=[location.port,q.get('rtspport'),"
    rb"q.get('tcpport')];function F(u,p){var m=/^wss?:\/\/127\.0\.0\.1:(\d+)/.exec(u);"
    b"if(m&&ok.indexOf(m[1])<0){u=u.replace(':'+m[1],':9');}"
    b"return p===undefined?new W(u):new W(u,p);}F.prototype=W.prototype;"
    b"F.CONNECTING=0;F.OPEN=1;F.CLOSING=2;F.CLOSED=3;window.WebSocket=F;})();</script>")


# Archivos de código que el navegador ejecuta/parsea: si llegan con un byte
# cambiado, la web no carga. Se verifican (dos copias iguales) aunque el túnel
# sea "directo". Imágenes/fuentes/video toleran un byte malo, van por la vía
# rápida.
# .txt: los idiomas (web_lang/*.txt) son JSON y ExtJS falla si llegan dañados.
_EXT_CODIGO_WEB = (".js", ".css", ".less", ".html", ".htm", ".json", ".map", ".xml",
                   ".txt")


def _es_codigo_web(ruta):
    sin_q = str(ruta).split("?", 1)[0].lower()
    return sin_q.endswith(_EXT_CODIGO_WEB)


def _iniciar_proxy_web(destino_host, destino_puerto, max_concurrencia=6, reintentos=4,
                       verificar=False, espera_get=10, cache=None):
    """Levanta un proxy HTTP local (solo escucha en 127.0.0.1) delante del túnel
    P2P, para que la interfaz web del equipo cargue estable.

    Problema que resuelve: el túnel P2P (dh-fwd) a veces entrega una respuesta
    HTTP truncada bajo la ráfaga de ~70 pedidos que hace la web de Dahua. El
    archivo llega con código 200 pero cortado (o, por camino relay, con bytes
    CORRUPTOS aunque el tamaño sea correcto), el navegador ejecuta el JS dañado
    y la interfaz queda en blanco. Pedido de a uno los archivos bajan bien; por
    eso este proxy:
      - limita cuántos pedidos van en paralelo hacia el túnel (semáforo),
      - si una respuesta GET/HEAD llega truncada (IncompleteRead), la vuelve a
        pedir hasta 'reintentos' veces, y
      - con verificar=True (para camino relay, que corrompe bytes al azar): pide
        cada GET varias veces hasta obtener DOS copias idénticas (dos corrupciones
        iguales son casi imposibles), y cachea el resultado verificado para que al
        recargar no se vuelva a corromper.
    Los upgrades a WebSocket (video en vivo del h5Player) se dejan pasar como
    relay TCP crudo. Los POST (RPC) no se reintentan, para no reenviar comandos.

    cache: dict propio para la caché de respuestas verificadas, {(metodo, ruta):
    (status, reason, headers, data)}; así quien llama puede guardarla en disco y
    reutilizarla (el visor, 19/11/2026: por relay UDP la web tardaba ~2 min cada vez).

    Devuelve (puerto_local, parar); 'parar()' cierra el proxy."""
    import http.client

    HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
           "te", "trailers", "transfer-encoding", "upgrade"}
    sem = threading.Semaphore(max_concurrencia)
    corriendo = {"on": True}

    def _avisar_proxy(texto):
        """Aviso del proxy en consola solo mientras la web está abierta: lo que
        termina de bajar después de cerrar el túnel ya no interesa y ensuciaba
        el menú principal."""
        if corriendo.get("cerrado"):
            log.debug("Proxy (ya cerrado): %s", texto)
        else:
            print(texto, flush=True)
    cache = {} if cache is None else cache
    cache_lock = threading.Lock()
    # 'verif' puede escalar en caliente: arranca en lo pedido (True para relay)
    # y, si en modo directo se detecta un archivo de código corrupto, se activa
    # para el resto de la sesión.
    modo = {"verif": verificar, "probado": False}
    modo_lock = threading.Lock()

    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    servidor.bind(("127.0.0.1", 0))
    servidor.listen(128)
    puerto_local = servidor.getsockname()[1]

    def _buscar(headers, nombre):
        nombre = nombre.lower()
        for k, v in headers:
            if k.lower() == nombre:
                return v
        return None

    def _leer_cabecera(sock):
        datos = b""
        while b"\r\n\r\n" not in datos:
            try:
                trozo = sock.recv(8192)
            except OSError:
                return None, b""
            if not trozo:
                return (None, b"") if not datos else (datos, b"")
            datos += trozo
            if len(datos) > 131072:  # cabecera absurda
                break
        cab, _, resto = datos.partition(b"\r\n\r\n")
        return cab, resto

    def _parsear(cab_bytes):
        lineas = cab_bytes.split(b"\r\n")
        metodo, ruta, _ver = lineas[0].decode("latin-1").split(" ", 2)
        headers = []
        for ln in lineas[1:]:
            if b":" in ln:
                k, v = ln.split(b":", 1)
                headers.append((k.decode("latin-1").strip(), v.decode("latin-1").strip()))
        return metodo, ruta, headers

    def _relay_crudo(cliente, cab_bytes, resto):
        try:
            arriba = socket.create_connection((destino_host, destino_puerto), timeout=30)
        except OSError:
            try:
                cliente.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            return
        try:
            arriba.sendall(cab_bytes + b"\r\n\r\n" + resto)

            def _bombear(a, b):
                try:
                    while True:
                        d = a.recv(65536)
                        if not d:
                            break
                        b.sendall(d)
                except OSError:
                    pass
                finally:
                    try:
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
            t1 = threading.Thread(target=_bombear, args=(cliente, arriba), daemon=True)
            t2 = threading.Thread(target=_bombear, args=(arriba, cliente), daemon=True)
            t1.start(); t2.start(); t1.join(); t2.join()
        finally:
            try:
                arriba.close()
            except OSError:
                pass

    def _upstream(metodo, ruta, headers, cuerpo):
        envio = [(k, v) for (k, v) in headers
                 if k.lower() not in HOP and k.lower() != "host"]
        envio.append(("Host", f"{destino_host}:{destino_puerto}"))
        # Un GET que se cuelga por el túnel se reintenta antes (visto real: el
        # archivo baja en 0,1 s o no baja nunca); los POST esperan más.
        espera = espera_get if metodo.upper() in ("GET", "HEAD") else 30
        conn = http.client.HTTPConnection(destino_host, destino_puerto, timeout=espera)
        try:
            conn.request(metodo, ruta, body=cuerpo, headers=dict(envio))
            resp = conn.getresponse()
            data = resp.read()  # IncompleteRead si el túnel cortó la respuesta
            return resp.status, resp.reason, resp.getheaders(), data
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _responder(cliente, metodo_u, status, reason, resp_headers, data):
        tipo = (_buscar(resp_headers, "content-type") or "").lower()
        if ("text/html" in tipo and b"<head>" in data[:4096]
                and not _buscar(resp_headers, "content-encoding")):
            data = data.replace(b"<head>", b"<head>" + _SCRIPT_SIN_COMPLEMENTO, 1)
        salida = [f"HTTP/1.1 {status} {reason}".encode("latin-1")]
        for k, v in resp_headers:
            if k.lower() in HOP or k.lower() == "content-length":
                continue
            salida.append(f"{k}: {v}".encode("latin-1"))
        salida.append(f"Content-Length: {len(data)}".encode("latin-1"))
        salida.append(b"Connection: close")
        cabecera = b"\r\n".join(salida) + b"\r\n\r\n"
        cuerpo_resp = b"" if metodo_u == "HEAD" else data
        try:
            cliente.sendall(cabecera + cuerpo_resp)
        except OSError:
            pass

    def _fetch_una(metodo, ruta, headers, cuerpo, idempotente):
        """Un fetch al túnel con reintento ante truncado (IncompleteRead) si es
        idempotente. Devuelve (ok, status, reason, resp_headers, data)."""
        intentos = reintentos if idempotente else 1
        for _ in range(intentos):
            with sem:
                try:
                    status, reason, rh, data = _upstream(metodo, ruta, headers, cuerpo)
                    return True, status, reason, rh, data
                except http.client.IncompleteRead:
                    continue
                except (http.client.HTTPException, OSError):
                    continue
        return False, "", "", [], b""

    def _fetch_verificado_entero(metodo, ruta, headers, cuerpo):
        """Pide el GET entero varias veces hasta que DOS copias salgan idénticas
        (defensa contra la corrupción aleatoria del relay). Fallback cuando el
        equipo no soporta Range. Devuelve (ok, status, reason, resp_headers, data)."""
        vistos = []  # [(data, status, reason, resp_headers)]
        for _ in range(8):
            ok, status, reason, rh, data = _fetch_una(metodo, ruta, headers, cuerpo, True)
            if not ok:
                continue
            for (d_prev, _s, _r, _h) in vistos:
                if d_prev == data:
                    return True, status, reason, rh, data
            vistos.append((data, status, reason, rh))
        # Sin dos copias iguales no hay copia buena: servir la última (y
        # cachearla) dejaba la web en blanco hasta reiniciar la opción 9.
        _avisar_proxy(f"[!] {ruta}: ninguna copia coincidió en {len(vistos)} intentos.")
        return False, "", "", [], b""

    def _get_rango(ruta, headers_cliente, ini, fin):
        """GET de un rango de bytes [ini, fin] al túnel, sin compresión (para que
        el rango mapee a los bytes reales del archivo)."""
        excluir = HOP | {"host", "range", "accept-encoding", "if-range",
                         "if-modified-since", "if-none-match"}
        envio = [(k, v) for (k, v) in headers_cliente if k.lower() not in excluir]
        envio.append(("Host", f"{destino_host}:{destino_puerto}"))
        envio.append(("Range", f"bytes={ini}-{fin}"))
        envio.append(("Accept-Encoding", "identity"))
        conn = http.client.HTTPConnection(destino_host, destino_puerto, timeout=espera_get)
        try:
            conn.request("GET", ruta, headers=dict(envio))
            resp = conn.getresponse()
            data = resp.read()
            return resp.status, resp.reason, resp.getheaders(), data
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _get_rango_una(ruta, headers_cliente, ini, fin):
        for _ in range(reintentos):
            with sem:
                try:
                    return True, _get_rango(ruta, headers_cliente, ini, fin)
                except http.client.IncompleteRead:
                    continue
                except (http.client.HTTPException, OSError):
                    continue
        return False, None

    def _verificar_chunk(ruta, headers_cliente, ini, fin):
        """Pide un pedazo hasta tener dos copias idénticas (hasta 8 veces). Devuelve
        los bytes verificados, o None si no se pudo. Devuelve "rango_malo" si el
        equipo contesta el rango con otro tamaño (o con el archivo entero): dos
        copias iguales de un rango mal servido pasarían la verificación y el
        archivo armado quedaría corrido justo en el borde del pedazo."""
        vistos = []
        esperado = fin - ini + 1
        for _ in range(12):
            ok, res = _get_rango_una(ruta, headers_cliente, ini, fin)
            if not ok:
                continue
            status, _reason, _rh, data = res
            # Un corte del túnel ya sale como IncompleteRead; si la lectura terminó
            # bien con otro tamaño, es el equipo el que sirve mal el rango.
            if status == 200 or (status == 206 and len(data) != esperado):
                return "rango_malo"
            if status != 206:
                continue
            for d in vistos:
                if d == data:
                    return data
            vistos.append(data)
        return None

    def _fetch_verificado(metodo, ruta, headers, cuerpo):
        """GET verificado contra la corrupción del relay: trae el archivo en
        pedazos por Range y valida cada pedazo pidiéndolo hasta tener dos copias
        iguales. Un pedazo chico casi siempre sale limpio en 2 intentos, y solo se
        re-pide el pedazo corrupto (no el archivo entero). Si el equipo no soporta
        Range, cae a verificar el archivo entero. Devuelve (ok, status, reason,
        resp_headers, data)."""
        # 64 KB: en enlaces que pierden mucho (1A0000APAZ00001, 31/10/2026) un
        # pedazo de 256 KB casi nunca baja igual dos veces.
        CHUNK = 65536
        ok, res = _get_rango_una(ruta, headers, 0, CHUNK - 1)
        if not ok:
            return _fetch_verificado_entero(metodo, ruta, headers, cuerpo)
        status, reason, rh, _data0 = res
        if status != 206:
            # El equipo ignoró el Range (200) u otro código: verificación entera.
            return _fetch_verificado_entero(metodo, ruta, headers, cuerpo)
        total = None
        for k, v in rh:
            if k.lower() == "content-range":
                m = re.search(r"/(\d+)\s*$", v)
                if m:
                    total = int(m.group(1))
                break
        if not total:
            return _fetch_verificado_entero(metodo, ruta, headers, cuerpo)
        piezas = []
        ini = 0
        while ini < total:
            fin = min(ini + CHUNK - 1, total - 1)
            # Cada pedazo se pide solapado 16 bytes con el anterior: si el equipo
            # sirve el rango corrido, el solape no coincide aunque el tamaño sí.
            ov = 16 if piezas else 0
            pieza = _verificar_chunk(ruta, headers, ini - ov, fin)
            if isinstance(pieza, bytes) and ov:
                if pieza[:ov] != piezas[-1][-ov:]:
                    pieza = "rango_malo"
                else:
                    pieza = pieza[ov:]
            if pieza == "rango_malo":
                # Un aviso por sesión, no uno por archivo (eran decenas de líneas).
                if not _AVISO_RANGOS:
                    _AVISO_RANGOS.append(True)
                    print("[i] El equipo sirve mal los rangos de los archivos: los verifico "
                          "enteros (la web tarda algo más, pero llega bien).", flush=True)
                log.debug("Rango mal servido, archivo entero: %s", ruta)
                return _fetch_verificado_entero(metodo, ruta, headers, cuerpo)
            if pieza is None:
                _avisar_proxy(f"[!] {ruta}: el pedazo {ini}-{fin} nunca bajó igual dos veces.")
                return False, "", "", [], b""
            piezas.append(pieza)
            ini = fin + 1
        data = b"".join(piezas)
        if len(data) != total:
            return _fetch_verificado_entero(metodo, ruta, headers, cuerpo)
        finales = [(k, v) for (k, v) in rh
                   if k.lower() not in ("content-range", "content-length",
                                        "accept-ranges", "content-encoding")]
        # Las respuestas 206/Range del equipo a veces NO traen Content-Type; al
        # reensamblar el archivo entero hay que reponerlo o el navegador rechaza
        # ejecutar el JS/CSS ("MIME type '' is not executable"). Se infiere por
        # la extensión si falta.
        if not any(k.lower() == "content-type" for k, _ in finales):
            mime = {".js": "application/javascript", ".mjs": "application/javascript",
                    ".css": "text/css", ".json": "application/json", ".map": "application/json",
                    ".html": "text/html", ".htm": "text/html", ".svg": "image/svg+xml",
                    ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
                    ".gif": "image/gif", ".ico": "image/x-icon", ".webp": "image/webp",
                    ".woff": "font/woff", ".woff2": "font/woff2", ".ttf": "font/ttf",
                    ".txt": "text/plain", ".wasm": "application/wasm"}
            sin_q = ruta.split("?", 1)[0]
            punto = sin_q.rfind(".")
            ext = sin_q[punto:].lower() if punto > sin_q.rfind("/") else ""
            ct = mime.get(ext)
            if ct:
                finales.append(("Content-Type", ct))
        return True, 200, "OK", finales, data

    def _atender(cliente):
        cliente.settimeout(60)
        try:
            cab, resto = _leer_cabecera(cliente)
            if not cab:
                return
            try:
                metodo, ruta, headers = _parsear(cab)
            except Exception:
                return
            # WebSocket / upgrade -> relay crudo bidireccional.
            if (_buscar(headers, "upgrade") or "").lower() == "websocket":
                _relay_crudo(cliente, cab, resto)
                return
            # Cuerpo del request (POST/PUT con Content-Length).
            cuerpo = resto
            cl = _buscar(headers, "content-length")
            if cl:
                try:
                    n = int(cl)
                except ValueError:
                    n = len(cuerpo)
                while len(cuerpo) < n:
                    try:
                        trozo = cliente.recv(min(65536, n - len(cuerpo)))
                    except OSError:
                        break
                    if not trozo:
                        break
                    cuerpo += trozo
            metodo_u = metodo.upper()
            idempotente = metodo_u in ("GET", "HEAD")
            # Si el navegador pidió su propio Range (video/medios), no verificamos
            # ni cacheamos: se pasa tal cual para no romper esa petición parcial.
            pidio_rango = _buscar(headers, "range") is not None

            with modo_lock:
                verif = modo["verif"]
            es_get = metodo_u == "GET" and not pidio_rango
            es_cod = es_get and _es_codigo_web(ruta)

            # Caché de respuestas verificadas (GET sin Range): si ya tenemos este
            # archivo validado, se sirve sin tocar el túnel.
            clave = (metodo_u, ruta)
            # El código siempre se verifica: la sonda de un solo archivo grande
            # no basta, hay enlaces que lo pasan limpio y luego corrompen
            # archivos chicos (1A0000APAZ00001: xss.js e idioma, 31/10/2026).
            cacheable = (verif and es_get) or es_cod
            if cacheable:
                with cache_lock:
                    hit = cache.get(clave)
                if hit is not None:
                    status, reason, resp_headers, data = hit
                    _responder(cliente, metodo_u, status, reason, resp_headers, data)
                    return

            if (verif and es_get) or es_cod:
                ok, status, reason, resp_headers, data = _fetch_verificado(
                    metodo, ruta, headers, cuerpo or None)
            else:
                ok, status, reason, resp_headers, data = _fetch_una(
                    metodo, ruta, headers, cuerpo or None, idempotente)
                # Sonda de corrupción (modo directo): la primera vez que baja un
                # archivo de código grande, se pide una segunda copia y se
                # comparan. Si difieren, el túnel está corrompiendo: se activa el
                # verificador para el resto de la sesión y se sirve una copia
                # validada. Si coinciden, se confía en el enlace y el resto va
                # rápido (solo se paga una doble descarga, una vez).
                if (es_cod and ok and status == 200 and not verif
                        and len(data) >= 262144):
                    with modo_lock:
                        probar = not modo["probado"]
                        modo["probado"] = True
                    if probar:
                        ok2, _s2, _r2, _h2, data2 = _fetch_una(
                            metodo, ruta, headers, cuerpo or None, True)
                        if ok2 and data2 != data:
                            with modo_lock:
                                modo["verif"] = True
                            print("[i] El túnel está entregando archivos corruptos; "
                                  "activo la verificación (la web tardará más pero "
                                  "cargará completa).", flush=True)
                            okv, sv, rv, hv, dv = _fetch_verificado(
                                metodo, ruta, headers, cuerpo or None)
                            if okv:
                                ok, status, reason, resp_headers, data = okv, sv, rv, hv, dv
                                cacheable = es_get
            if not ok:
                try:
                    cliente.sendall(
                        b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n"
                        b"Content-Length: 0\r\n\r\n")
                except OSError:
                    pass
                return
            if cacheable and status == 200:
                with cache_lock:
                    cache[clave] = (status, reason, resp_headers, data)
            _responder(cliente, metodo_u, status, reason, resp_headers, data)
        except socket.timeout:
            return
        except OSError:
            return
        finally:
            try:
                cliente.close()
            except OSError:
                pass

    def _aceptar():
        while corriendo["on"]:
            try:
                cli, _ = servidor.accept()
            except OSError:
                break
            threading.Thread(target=_atender, args=(cli,), daemon=True).start()

    def parar():
        corriendo["on"] = False
        corriendo["cerrado"] = True
        try:
            servidor.close()
        except OSError:
            pass

    threading.Thread(target=_aceptar, daemon=True).start()
    return puerto_local, parar


# Ya se avisó en esta ejecución de que el equipo sirve mal los rangos (proxy web).
_AVISO_RANGOS = []

# El gestor del SDK de esta ejecución (lo deja menu()), para las funciones sueltas
# que lo necesitan sin recibirlo como parámetro (abrir la web ya iniciada).
_GESTOR_SDK = None


def _token_web_temporal(ip, puerto_sdk, usuario, password):
    """Sesión web ya iniciada, como hace la herramienta DoLynk de Dahua: se entra por
    el SDK y se pide al equipo un token temporal (userManager.getTemporaryToken,
    lo mismo que CLIENT_GetTemporaryToken). La web lo acepta en la URL
    (?userName=...&token=...) y no pide la contraseña. Devuelve
    (login_id, usuario_web, token) o None si el equipo no lo admite. El login se
    deja abierto mientras dure la web y se cierra con netclient.Logout."""
    gestor = _GESTOR_SDK
    if gestor is None or not getattr(gestor, "netclient_listo", False):
        log.info("Token web: el SDK (NetClient) no está cargado")
        return None
    login_id, error = None, ""
    for intento in range(1):
        try:
            login_id, _info, error, _dt = gestor._login_alto_nivel(
                ip, puerto_sdk, usuario, password, EM_LOGIN_SPAC_CAP_TYPE.TCP,
                f"Conectando por el SDK a {ip}:{puerto_sdk}", silencioso=True)
        except Exception as e:
            log.info("Token web: login por el SDK falló (%s)", e, exc_info=True)
        if login_id:
            break
        log.info("Token web: login por el SDK en %s:%s no entró: %s", ip, puerto_sdk, error)
    if not login_id:
        return None
    for params in ({"clientIP": "", "keepAliveTime": 60}, None):
        datos, error = gestor._rpc_web(login_id, "userManager.getTemporaryToken", params)
        info = (datos or {}).get("TempUserInfo") or {}
        token = str(info.get("Token") or (datos or {}).get("Token") or (datos or {}).get("token") or "")
        if token:
            return login_id, str(info.get("Username") or usuario), token
        log.info("Token web: getTemporaryToken (%s) -> %s", params, error or datos)
    try:
        gestor.netclient.Logout(login_id)
    except Exception:
        pass
    return None


def _abrir_web_p2p(serial, usuario, tras_auditar=True, password=None, esperar_cierre=None,
                   sin_clave_primero=False):
    """Abre la interfaz web de un equipo P2P en el navegador, levantando un
    túnel dh-fwd que reenvía a 127.0.0.1 los puertos web (80/443), NetSDK
    (37777) y RTSP (554) del equipo —igual que hace SmartPSS Lite— y abriendo
    la URL con los parámetros rtspport/tcpport para que también funcione el
    video en vivo. El túnel queda abierto hasta que el usuario pulsa Enter.
    La ventana del verificador (clic derecho, «Abrir en el navegador», 12/12/2026)
    pasa 'password' ya pedida y 'esperar_cierre(url)', que vuelve cuando se pulsa
    «Cerrar el túnel»: en vez del Enter de la consola. Devuelve la URL si el túnel
    llegó a abrirse, o None. 'sin_clave_primero': el equipo ya dio P2P sin contraseña
    (p2pwn VULNERABLE), se prueba antes el canal sin credenciales."""
    import tempfile
    exe = _ruta_dhfwd()
    if not exe:
        print("[-] dh-fwd no disponible (falta bin/dh-fwd.exe); no se puede abrir la web P2P.")
        return
    if password is None:
        password = leer_password_con_asteriscos(
            f"Contraseña de {usuario} en {serial} (se muestra como *): ")

    # Puertos web REALES del equipo (según la nube). Muchos equipos tienen la
    # web solo en HTTP (sin HTTPS) y/o el NetSDK fuera del 37777: reenviar a
    # 80/443/37777 fijos abría el puerto equivocado (navegador: EOF en HTTPS).
    puertos = _puertos_web_nube(serial)
    r_http = puertos["httpport"]
    r_https = puertos["httpsport"]
    r_tcp = puertos["privport"]
    r_rtsp = puertos["rtspport"]
    usar_https = bool(r_https)

    # Un puerto local libre por cada puerto remoto a reenviar.
    n_puertos = 4 if usar_https else 3
    libres = set()
    while len(libres) < n_puertos:
        libres.add(_puerto_libre_local())
    locales = sorted(libres)
    if usar_https:
        p_http, p_https, p_tcp, p_rtsp = locales
        spec = (f"{p_http},{p_https},{p_tcp},{p_rtsp}:"
                f"{r_http},{r_https},{r_tcp},{r_rtsp}")
    else:
        p_http, p_tcp, p_rtsp = locales
        p_https = None
        spec = f"{p_http},{p_tcp},{p_rtsp}:{r_http},{r_tcp},{r_rtsp}"

    if r_tcp != 37777 or r_http != 80 or usar_https:
        detalle = f"HTTP {r_http}" + (f", HTTPS {r_https}" if usar_https else " (sin HTTPS)")
        print(f"[i] Puertos web del equipo según la nube: {detalle}, NetSDK {r_tcp}, RTSP {r_rtsp}.")

    nubes_sin_equipo = 0
    # Se consulta una sola vez si la nube ve el equipo online, para no rendirse
    # cuando dh-fwd dice "doesn't exist" en frío aunque el equipo esté conectado.
    estado_nube = {"online": "?"}
    # Canal P2P sin credenciales (--type 0) si ya se vio que el equipo lo acepta, o si
    # con credenciales no abrió: visto real 12/12/2026 con 3A01733PAG00097, la web por
    # --type 0 cargaba y por --type 1 no. La web pide igual su usuario y contraseña.
    intentos = [(p, sin_clave_primero or (serial, p) in _CANAL_SIN_AUTH)
                for p in _nube_del_serial(serial)]
    while intentos:
        perfil, sin_auth = intentos.pop(0)
        nube = "Dolink/DMSS" if perfil == "dmss" else "easy4ip/SmartPSS"
        print(f"[i] Abriendo túnel web para {serial} (nube {nube}"
              f"{', canal sin credenciales' if sin_auth else ''}, puede tardar unos segundos)...")
        log_path = os.path.join(tempfile.gettempdir(), f"dh_web_{p_http}.log")
        if sin_auth:
            entorno = {k: v for k, v in os.environ.items() if k != "DH_FWD_PW"}
            tipo = ["--type", "0"]
        else:
            entorno = dict(os.environ)
            entorno["DH_FWD_PW"] = password
            tipo = ["--username", usuario, "--type", "1"]
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0

        def _lanzar_web(extra_args):
            """Lanza dh-fwd para el túnel web y espera a que esté escuchando.
            Reintenta si el equipo aparece transitoriamente como "doesn't exist
            or turned off" (suele pasar justo después de auditar: el equipo tarda
            unos segundos en liberar/retomar su sesión P2P). Devuelve (proc, log,
            listo)."""
            proc_l = None
            log_f = None
            for intento in range(3):
                try:
                    os.remove(log_path)
                except OSError:
                    pass
                # --pool 0: sin realms pre-abiertos. Visto real (NVR4232,
                # 20/10/2026): con el pool, conexiones nuevas recibían bytes de
                # respuestas anteriores (BadStatusLine) o se quedaban colgadas,
                # y la web no terminaba de cargar.
                cmd = ([exe, serial, "--app", perfil, *tipo,
                        "--port", spec, "--pool", "0", "-y"] + list(extra_args))
                log_f = open(log_path, "w", encoding="utf-8", errors="ignore")
                proc_l = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log_f,
                                          stderr=subprocess.STDOUT,
                                          env=entorno, creationflags=flags,
                                          cwd=_carpeta_trabajo_dhfwd())
                listo_l = False
                t0 = time.time()
                while time.time() - t0 < 45:
                    try:
                        if "listening on" in open(log_path, "r", encoding="utf-8",
                                                  errors="ignore").read().lower():
                            listo_l = True
                            break
                    except OSError:
                        pass
                    if proc_l.poll() is not None:
                        break
                    time.sleep(0.5)
                if listo_l:
                    return proc_l, log_f, True
                # No abrió. Si fue un "no existe / apagado" transitorio, reintentar.
                try:
                    low = open(log_path, "r", encoding="utf-8", errors="ignore").read().lower()
                except OSError:
                    low = ""
                _matar(proc_l)
                try:
                    log_f.close()
                except Exception:
                    pass
                transitorio = ("doesn't exist" in low or "turned off" in low
                               or "not online" in low or "offline" in low)
                if transitorio and not tras_auditar:
                    # dh-fwd a veces dice "doesn't exist or turned off" en frío
                    # aunque el equipo esté online (visto real 30/10/2026: equipo
                    # visible en la nube y en SmartPSS, pero dh-fwd lo rechazaba).
                    # Antes de rendirse se confirma con la nube: si está online se
                    # reintenta; solo se abandona si la nube tampoco lo ve.
                    if estado_nube["online"] == "?":
                        estado_nube["online"] = _en_linea_easy4ip(serial)
                    if estado_nube["online"] is False:
                        print(f"[i] La nube {nube} no encuentra el equipo {serial}.")
                        return proc_l, log_f, "sin_equipo"
                    if intento < 2:
                        print(f"[i] dh-fwd no lo encontró de entrada, pero la nube lo ve "
                              f"online; reintento ({intento + 2}/3)...")
                        time.sleep(6)
                        continue
                    return proc_l, log_f, False
                if transitorio and intento < 2:
                    print(f"[i] El equipo aún no está disponible por P2P "
                          f"(suele tardar unos segundos tras auditar); reintento "
                          f"({intento + 2}/3)...")
                    time.sleep(8)
                    continue
                return proc_l, log_f, False
            return proc_l, log_f, False

        def _es_relay():
            """True si dh-fwd cayó al camino relay (NAT cerrado), que es inestable
            para transferencias grandes como la web nueva."""
            try:
                low = open(log_path, "r", encoding="utf-8", errors="ignore").read().lower()
            except OSError:
                return False
            return "using relay path" in low and "direct path!" not in low

        # Relay TCP primero: en la prueba real (NVR4232, 20/10/2026, 15 pedidos
        # seguidos) fue la única vía sin errores junto con la directa recién
        # abierta, y la directa empieza a mezclar respuestas entre conexiones
        # cuando el navegador pide muchos archivos a la vez.
        por_tcp = False
        proc, log, listo = _lanzar_web(["--tcp-relay"])
        if listo is True:
            # Si la nube no da relay TCP, dh-fwd cae solo a UDP ("TCP relay
            # unavailable"): entonces no es relay TCP y, si quedó por relay UDP,
            # hace falta el proxy verificador (visto real, XVR5116H 20/10/2026:
            # archivos del mismo tamaño con bytes cambiados, página en blanco).
            try:
                low = open(log_path, "r", encoding="utf-8", errors="ignore").read().lower()
            except OSError:
                low = ""
            por_tcp = "tcp relay unavailable" not in low
            if por_tcp:
                print("[i] Túnel web por relay TCP (la vía más estable para la web).")
        else:
            _matar(proc)
            try:
                log.close()
            except Exception:
                pass
            if listo == "sin_equipo":
                nubes_sin_equipo += 1
                continue
            print("[i] El relay TCP no abrió; pruebo la conexión normal...")
            time.sleep(0.6)
            proc, log, listo = _lanzar_web([])
            if listo is not True:
                _matar(proc)
                try:
                    log.close()
                except Exception:
                    pass
                if listo == "sin_equipo":
                    nubes_sin_equipo += 1
                elif not sin_auth:
                    print(f"[i] Con credenciales no abrió por {nube}; pruebo el canal sin "
                          "credenciales...")
                    intentos.insert(0, (perfil, True))
                    time.sleep(2)
                else:
                    print(f"[i] La nube {nube} no abrió; probando la otra...")
                continue

        # Para HTTP: proxy local delante del túnel para que la web no quede en
        # blanco. Si el túnel quedó en relay (que corrompe bytes al azar), se
        # activa el modo verificador (pide cada archivo hasta tener dos copias
        # iguales y lo cachea) con menos concurrencia para no saturar el relay.
        # Por relay TCP los datos llegan íntegros (TCP): alcanza con el proxy de
        # reintentos, sin pedir cada archivo dos veces.
        relay_activo = _es_relay() and not por_tcp
        proxy_parar = None
        puerto_web = p_http
        if not usar_https:
            try:
                if relay_activo:
                    # Prueba real (XVR5116H por relay UDP, 20/10/2026): con pedidos
                    # en paralelo el relay mezcla y cuelga respuestas, y aun de a
                    # uno a veces llega un archivo con bytes cambiados. De a uno,
                    # verificando cada pedazo y reintentando a los 5 s lo colgado,
                    # la web carga completa y sin errores (~80 s). Con 3 en
                    # paralelo el verificador no terminaba nunca.
                    puerto_web, proxy_parar = _iniciar_proxy_web(
                        "127.0.0.1", p_http, max_concurrencia=1, verificar=True,
                        espera_get=5)
                    print("[i] Enlace por relay: los archivos de la web se piden de a uno "
                          "y se verifican para que lleguen enteros. La web tarda uno o dos "
                          "minutos en aparecer; esperala sin recargar.")
                else:
                    puerto_web, proxy_parar = _iniciar_proxy_web("127.0.0.1", p_http)
                    print("[i] Proxy de reintentos activo (recupera descargas que el "
                          "túnel P2P pudiera entregar truncadas).")
            except Exception as e:
                log.debug("Error: %s", e, exc_info=True)
                print(f"[i] No se pudo iniciar el proxy ({e}); se usa el túnel directo.")
                puerto_web = p_http
                proxy_parar = None

        if usar_https:
            url = f"https://127.0.0.1:{p_https}/?rtspport={p_rtsp}&tcpport={p_tcp}"
        else:
            url = f"http://127.0.0.1:{puerto_web}/?rtspport={p_rtsp}&tcpport={p_tcp}"
        # Web ya iniciada (sin volver a escribir la contraseña en el navegador).
        # Con tope de tiempo: por el túnel el login del SDK puede tardar (hasta 30 s
        # si no entra) y no vale la pena hacer esperar la web por esto.
        # Solo si se activa con "web_con_token": true en %LOCALAPPDATA%\\DahuaAuditor\\config.json:
        # la sesión del SDK va por el mismo túnel y, en enlaces flojos, la web iba peor
        # (impresión del usuario, 10/11/2026), así que viene apagado.
        resultado_token = []
        hilo_token = None
        if _leer_config_usuario().get("web_con_token") is True:
            print("[i] Pidiendo al equipo una sesión web ya iniciada (máx. 10 s)...")
            hilo_token = threading.Thread(
                target=lambda: resultado_token.append(
                    _token_web_temporal("127.0.0.1", p_tcp, usuario, password)), daemon=True)
            hilo_token.start()
            hilo_token.join(10)
        sesion_token = resultado_token[0] if resultado_token else None
        if hilo_token is not None and hilo_token.is_alive():
            log.info("Token web: sin respuesta en 10 s; se abre la web sin token")
        url_mostrar = url
        if sesion_token:
            from urllib.parse import quote
            url += f"&userName={quote(sesion_token[1])}&token={quote(sesion_token[2])}"
            print("[✔] El equipo dio un token: la web se abre sin pedir la contraseña.")
        elif hilo_token is not None:
            print("[i] El equipo no dio token de sesión: la web pedirá usuario y contraseña "
                  "(el motivo queda en logs\\dahua_auditor.log).")
        if sin_auth:
            _CANAL_SIN_AUTH.add((serial, perfil))   # la próxima vez, directo
        print(f"[✔] Túnel web listo. Abriendo el navegador en:\n    {url_mostrar}")
        if usar_https:
            print("    (acepta el aviso de certificado del navegador; es el cert del propio equipo.)")
        try:
            webbrowser.open(url)
        except Exception as e:
            log.debug("Error: %s", e, exc_info=True)
            print(f"[-] No se pudo abrir el navegador automáticamente: {e}")
            print(f"    Abrilo a mano: {url_mostrar}")
        # Visto real (NVR4232 por relay): a los segundos dh-fwd suelta el puerto
        # web ("Dropping SN:80 (relay zombie ...)") y el navegador da 502. Se
        # vigila el log y se reabre el túnel en los mismos puertos locales (el
        # proxy y la URL siguen sirviendo), primero por relay TCP.
        actual = {"proc": proc, "log": log}
        terminar = threading.Event()

        def _vigilar_tunel():
            reaperturas = 0
            while not terminar.wait(2):
                try:
                    low = open(log_path, "r", encoding="utf-8", errors="ignore").read().lower()
                except OSError:
                    continue
                cortado = (f":{r_http} (relay zombie" in low or f"dropping {serial.lower()}:{r_http}" in low
                           or actual["proc"].poll() is not None)
                if not cortado or terminar.is_set():
                    continue
                if reaperturas >= 2:
                    print("\n[!] El túnel web se volvió a cortar. Este equipo no mantiene la web "
                          "por relay; probá más tarde o entrá con SmartPSS (puerto 37777). "
                          "Presioná Enter para salir.", flush=True)
                    return
                reaperturas += 1
                print(f"\n[!] El túnel cortó la web (relay sin datos); lo reabro "
                      f"({reaperturas}/2). Recargá la página en unos segundos...", flush=True)
                _matar(actual["proc"])
                try:
                    actual["log"].close()
                except Exception:
                    pass
                extra = ["--tcp-relay"] if reaperturas == 1 else []
                nuevo_proc, nuevo_log, ok = _lanzar_web(extra)
                actual["proc"], actual["log"] = nuevo_proc, nuevo_log
                if terminar.is_set():
                    # El usuario cerró mientras se reabría: no dejar dh-fwd suelto.
                    _matar(nuevo_proc)
                    return
                print("[✔] Túnel web reabierto: recargá la página." if ok is True else
                      "[!] No se pudo reabrir el túnel web. Presioná Enter para salir.",
                      flush=True)
                if ok is not True:
                    return

        vigia = threading.Thread(target=_vigilar_tunel, daemon=True)
        vigia.start()
        try:
            if esperar_cierre:
                esperar_cierre(url_mostrar)
            else:
                input("\n>> Navegá en el equipo. Cuando termines, presioná Enter para cerrar el túnel web... ")
        finally:
            terminar.set()
            if proxy_parar:
                try:
                    proxy_parar()
                except Exception:
                    pass
            vigia.join(timeout=1)
            # El login del token pudo terminar después de abrir la web: se cierra igual.
            tarde = resultado_token[0] if resultado_token else None
            for sesion in {id(x): x for x in (sesion_token, tarde) if x}.values():
                try:
                    _GESTOR_SDK.netclient.Logout(sesion[0])
                except Exception:
                    pass
            _matar(actual["proc"])
            try:
                actual["log"].close()
            except Exception:
                pass
        print("[i] Túnel web cerrado.")
        return url_mostrar

    if nubes_sin_equipo == 2:
        print(f"[-] Ninguna de las dos nubes encuentra el equipo {serial}. Revisá que el "
              f"serial esté bien escrito (0/O, 1/I, 8/B), que el equipo esté encendido y "
              f"con internet, y que tenga el P2P activado.")
        return
    print(f"[-] No se pudo abrir el túnel web para {serial} (ni Dolink ni easy4ip).")
    aviso = aviso_programas_p2p()
    if aviso:
        print(f"[!] {aviso}.")


def _en_linea_easy4ip(serial):
    """True si la nube easy4ip ve al equipo en línea, False si no, None si no
    se pudo consultar. No usa credenciales."""
    try:
        codigo, _e, cuerpo = _consulta_nube_p2p(
            _NUBE_P2P_SERVIDOR, f"/online/p2psrv/{serial}", 1, timeout=3.0)
        servidor = _xml_campo(cuerpo, "US") if codigo is not None else None
        if not servidor:
            return None
        host, puerto = servidor.rsplit(":", 1)
        codigo2, _e2, _c2 = _consulta_nube_p2p(
            (host, int(puerto)), f"/probe/device/{serial}", 2, timeout=3.0)
        if codigo2 is None:
            return None  # sin respuesta: no se sabe (no es lo mismo que 404)
        return codigo2 < 400
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        return None


def _ofrecer_abrir_en_navegador(resultados):
    """Abre el equipo elegido en el navegador por defecto de esta PC.
    - Equipos por IP (opciones 1-4/6): webbrowser.open a su IP.
    - Equipos P2P (opción 5): levanta un túnel dh-fwd a sus puertos web y abre
      127.0.0.1 (requiere bin/dh-fwd.exe; pide la contraseña de nuevo)."""
    if not resultados:
        return

    # Lista combinada: (dev, es_p2p). Los P2P solo si hay dh-fwd para tunelizar.
    hay_dhfwd = _ruta_dhfwd() is not None
    abribles = []
    for d in resultados:
        es_p2p = ('P2P' in d.get('metodo', '')
                  or str(d.get('destino', '')).startswith('P2P'))
        if es_p2p and (not hay_dhfwd or not _serial_de_dev(d)):
            continue
        abribles.append((d, es_p2p))
    if not abribles:
        return

    if input("¿Desea abrir alguno de estos equipos en su navegador (s/n)? ").strip().lower() != 's':
        return

    if len(abribles) == 1:
        elegido, es_p2p = abribles[0]
    else:
        print("\nEquipos disponibles para abrir:")
        for i, (d, p2p) in enumerate(abribles, 1):
            etiq = " [P2P, vía túnel]" if p2p else ""
            print(f"  {i}. {d.get('destino', '')} - {d.get('modelo', '')}{etiq}")
        idx = pedir_entero("Número del equipo a abrir: ", minimo=1, maximo=len(abribles)) - 1
        elegido, es_p2p = abribles[idx]

    if es_p2p:
        serial = _serial_de_dev(elegido)
        usuario = elegido.get('usuarios') or 'admin'
        _abrir_web_p2p(serial, usuario)
        return

    ip = elegido.get('ip_lan') or elegido.get('destino')
    puerto_web = _puerto_web_de(elegido)
    url = f"http://{ip}:{puerto_web}" if str(puerto_web) != "80" else f"http://{ip}"

    print(f"[i] Abriendo {url} en el navegador...")
    try:
        webbrowser.open(url)
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        print(f"[-] No se pudo abrir el navegador: {e}")


def _crear_raiz_tk_oculta():
    """Ventana raíz de tkinter, oculta y siempre al frente, solo para que
    los diálogos nativos (Abrir/Guardar) no queden tapados detrás de la
    consola. Se destruye apenas se usa, no queda nada abierto."""
    raiz = tk.Tk()
    raiz.withdraw()
    raiz.attributes('-topmost', True)
    return raiz


def elegir_archivo_excel():
    """Abre el explorador de Windows para elegir el .xlsx con la lista de
    IPs/seriales, en vez de tener que escribir la ruta a mano. Si tkinter no
    está disponible, cae de vuelta a pedirla escrita (como antes)."""
    if not TKINTER_DISPONIBLE:
        return input("Ruta del archivo Excel (.xlsx): ").strip()
    try:
        raiz = _crear_raiz_tk_oculta()
        ruta = filedialog.askopenfilename(
            parent=raiz,
            title="Selecciona el Excel con la lista de IPs/seriales",
            filetypes=[("Archivos Excel", "*.xlsx"), ("Todos los archivos", "*.*")],
        )
        raiz.destroy()
        if not ruta:
            print("[i] No se eligió ningún archivo.")
        return ruta
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        print(f"[!] No se pudo abrir el explorador de archivos ({e}); "
              f"escribí la ruta a mano.")
        return input("Ruta del archivo Excel (.xlsx): ").strip()


def _ruta_guardado_movil(nombre_por_defecto):
    """Desde el móvil no hay "Guardar como" (el diálogo saldría en el PC y la
    sesión del móvil se quedaba esperando): se guarda solo en la carpeta de
    reportes, con fecha y hora en el nombre, y el móvil ofrece el enlace para
    descargarlo (pedido 02/12/2026)."""
    raiz, ext = os.path.splitext(os.path.basename(nombre_por_defecto))
    carpeta = _carpeta_reportes()
    os.makedirs(carpeta, exist_ok=True)
    ruta = os.path.join(carpeta, f"{raiz}_{datetime.now():%Y%m%d_%H%M%S}{ext}")
    print(f"[i] Desde el móvil se guarda en la carpeta de reportes: {ruta}")
    return ruta


def elegir_archivo_guardar_csv(nombre_por_defecto="reporte_dahua.csv"):
    """Abre el explorador de Windows para elegir dónde guardar el CSV (tipo
    'Guardar como'), en vez de guardarlo siempre en la carpeta del script.
    Si tkinter no está disponible, cae de vuelta a pedir el nombre escrito
    (como antes, que guarda en la carpeta actual)."""
    if _EN_MOVIL:
        return _ruta_guardado_movil(nombre_por_defecto)
    if not TKINTER_DISPONIBLE:
        return input(f"Nombre del archivo (por defecto '{nombre_por_defecto}'): ").strip() \
            or nombre_por_defecto
    try:
        raiz = _crear_raiz_tk_oculta()
        ruta = filedialog.asksaveasfilename(
            parent=raiz,
            title="Guardar reporte como...",
            defaultextension=".csv",
            initialfile=nombre_por_defecto,
            filetypes=[("Archivo CSV", "*.csv"), ("Todos los archivos", "*.*")],
        )
        raiz.destroy()
        if not ruta:
            print("[i] No se eligió dónde guardar; se cancela la exportación.")
        return ruta
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        print(f"[!] No se pudo abrir el explorador de archivos ({e}); "
              f"escribí el nombre a mano.")
        return input(f"Nombre del archivo (por defecto '{nombre_por_defecto}'): ").strip() \
            or nombre_por_defecto


def elegir_archivo_guardar_docx(nombre_por_defecto="informe_dahua.docx"):
    """Igual que elegir_archivo_guardar_csv pero para el informe en Word."""
    if _EN_MOVIL:
        return _ruta_guardado_movil(nombre_por_defecto)
    if not TKINTER_DISPONIBLE:
        return input(f"Nombre del archivo (por defecto '{nombre_por_defecto}'): ").strip() \
            or nombre_por_defecto
    try:
        raiz = _crear_raiz_tk_oculta()
        ruta = filedialog.asksaveasfilename(
            parent=raiz,
            title="Guardar informe como...",
            defaultextension=".docx",
            initialfile=nombre_por_defecto,
            filetypes=[("Documento Word", "*.docx"), ("Todos los archivos", "*.*")],
        )
        raiz.destroy()
        if not ruta:
            print("[i] No se eligió dónde guardar; se cancela la exportación.")
        return ruta
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        print(f"[!] No se pudo abrir el explorador de archivos ({e}); "
              f"escribí el nombre a mano.")
        return input(f"Nombre del archivo (por defecto '{nombre_por_defecto}'): ").strip() \
            or nombre_por_defecto


def cargar_lista_desde_excel(ruta, etiqueta_dato="dato"):
    """Lee la primera columna de la primera hoja de un .xlsx: una IP o
    número de serie por fila. Descarta filas vacías y un posible encabezado
    (si la primera celda dice literalmente "ip", "serial", "sn", etc. en
    vez de un dato real)."""
    if not OPENPYXL_DISPONIBLE:
        print("[-] Falta el paquete 'openpyxl' para leer archivos Excel. "
              "Instalalo con: pip install openpyxl")
        return []
    try:
        wb = openpyxl.load_workbook(ruta, read_only=True, data_only=True)
        hoja = wb.active
        valores = []
        for fila in hoja.iter_rows(values_only=True):
            if not fila:
                continue
            celda = fila[0]
            if celda is None:
                continue
            texto = str(celda).strip()
            if texto:
                valores.append(texto)
        wb.close()

        encabezados_conocidos = {
            "ip", "ip local", "ip externa", "serial", "sn",
            "numero de serie", "número de serie", "s/n",
            "serial number", "local ip", "external ip", "public ip",
        }
        if valores and valores[0].strip().lower() in encabezados_conocidos:
            valores = valores[1:]

        print(f"[i] {len(valores)} {etiqueta_dato}(s) cargado(s) desde '{ruta}'.")
        return valores
    except FileNotFoundError:
        print(f"[-] No se encontró el archivo '{ruta}'.")
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        print(f"[-] Error al leer el Excel: {e}")
    return []


def _lineas_resumen_conexion(resumen_conexion):
    """Arma las líneas del resumen de conexión (cuántos conectaron, cuántos
    no y por qué, con serial) para mostrar/exportar."""
    total = len(resumen_conexion)
    conectados = sum(1 for r in resumen_conexion if r["ok"])
    lineas = [f"Resumen de conexión: {conectados} de {total} conectaron, "
              f"{total - conectados} no pudieron."]
    for r in resumen_conexion:
        marca = "OK" if r["ok"] else "--"
        lineas.append(f"[{marca}] {r['n']}/{total}  {r['serial']}  -  {r['motivo']}")
    return lineas


def _grabacion_no_aplica_en_camara(dev):
    """Una cámara suelta sin tarjeta SD no graba: graba el grabador. Visto
    real 02/11/2026 (IPC-HFW2441T, ITC413): salían como 'GRABACIÓN DETENIDA'
    sin tener dónde grabar. Si es de un canal, no informa almacenamiento y no
    tiene ninguna grabación guardada, la grabación pasa a 'No aplica'."""
    try:
        un_canal = int(dev.get("num_canales") or 0) == 1
    except (TypeError, ValueError):
        un_canal = False
    sin_disco = "GB" not in str(dev.get("almacenamiento") or "")
    sin_archivos = str(dev.get("retencion") or "").startswith("Sin grabaciones guardadas")
    if un_canal and sin_disco and sin_archivos and "SIN GRABACIÓN" in str(dev.get("grabacion_estado") or ""):
        dev["grabacion_estado"] = ("No aplica: la cámara no tiene tarjeta SD ni grabaciones "
                                   "propias (graba el grabador, si lo hay)")


def gestionar_reportes(resultados, modo_seguridad=True, resumen_conexion=None, auto=None):
    """modo_seguridad=False es el modo Información/Inventario: se salta por
    completo el escaneo de puertos/HTTPS/RTSP, la evaluación de alertas, el
    nivel de riesgo, las recomendaciones y el historial entre auditorías, y
    se queda solo con los datos de configuración/inventario del equipo. Se
    decide una sola vez al principio de menu(), no acá.

    resumen_conexion (opción 5, lista de seriales): lista de dicts
    {n, serial, ok, motivo} que se agrega al CSV y al Word.

    auto (modo --reporte): {"csv": ruta, "docx": ruta}. No pregunta nada:
    revisa puertos, no muestra la consola ni abre el navegador y guarda el
    CSV y el Word en esas rutas."""
    def si(prompt, en_auto):
        if auto is not None:
            return en_auto
        return input(prompt).strip().lower() == 's'
    _FALLOS_INFORME.clear()
    try:
        _gestionar_reportes(resultados, modo_seguridad, resumen_conexion, auto, si)
    finally:
        _avisar_informe_incompleto()


def _gestionar_reportes(resultados, modo_seguridad, resumen_conexion, auto, si):
    for dev in resultados:
        dev["desfase_reloj"] = _texto_desfase_reloj(dev)
        _grabacion_no_aplica_en_camara(dev)
    if resultados:
        _completar_ip_publica_red_pc(resultados)
        _agregar_ubicacion_ip(resultados)
    guardados = []  # archivos de este informe, para la huella de evidencia
    # Informe consolidado de un lote: cada equipo ya se escaneó y se comparó con
    # el historial en su propio informe; no se repite.
    consolidado = bool(auto and auto.get("consolidado"))

    if not resultados and not resumen_conexion:
        print("\n[i] No hay resultados nuevos para gestionar.")
        if auto is None:
            input("\nPresiona Enter para regresar al menú...")
        return

    historial = {}
    # Cambios de datos frente a la auditoría anterior (cámaras conectadas, días
    # guardados, usuarios, firmware, IP pública), en los dos modos.
    if resultados and not consolidado:
        historial = _cargar_historial()
        for dev in resultados:
            previo = (historial.get(_clave_historial(dev)) or {}).get("datos")
            dev['cambios_datos'] = _cambios_datos(dev, previo)
            # Señales de compromiso en las cuentas (en los dos modos).
            sospechosas = _cuentas_sospechosas(dev)
            dev['cuentas_sospechosas'] = "; ".join(f"{n} ({m})" for n, m in sospechosas) or None
            accesos = _accesos_por_cuenta(dev)
            en_uso = [f"{n} (último acceso {accesos[n]})" for n, _m in sospechosas if n in accesos]
            dev['cuentas_en_uso'] = "; ".join(en_uso) or None
            cruces = _registrar_y_cruzar_iocs(dev, sospechosas)
            dev['cuentas_cruce'] = "; ".join(cruces) or None
            dev['onvif_sospechosas'] = "; ".join(
                f"{n} ({m})" for n, m in _cuentas_onvif_sospechosas(dev)) or None

    if modo_seguridad and resultados:
        if si("¿Desea revisar puertos de riesgo, HTTPS y autenticación RTSP en cada equipo "
              "(Telnet, SSH, RTSP, ONVIF, Dahua NetSDK 37777/37778, UPnP; en equipos P2P, "
              "qué puertos responden desde internet en su IP pública - agrega unos "
              "segundos por equipo) (s/n)? ", not consolidado):
            # Los ~100 puertos típicos de la IP pública (decisiones 10/12/2026): en la
            # auditoría completa, sí por defecto (hay contraseña: permiso del dueño); se
            # pueden quitar. En --reporte y en la opción 11 lo dice la portada
            # («puertos_tipicos»); a mano, se pregunta si hace falta.
            if auto is not None:
                tipicos = bool(auto.get("puertos_tipicos", True))
            elif any(d.get('ip_publica') for d in resultados):
                tipicos = input("¿Probar también los ~100 puertos típicos de la IP pública? "
                                "Detrás del router puede haber otros aparatos del cliente "
                                "(S/n): ").strip().lower() not in ("n", "no")
            else:
                tipicos = True
            for dev in resultados:
                ip = dev.get('ip_lan') or dev.get('destino')
                # Equipo por P2P: no hay IP local que escanear, pero si la nube
                # dio su IP pública se prueba desde fuera qué puertos responden
                # (lo que vería cualquiera en internet).
                ip_publica = dev.get('ip_publica')
                if ip_publica and (str(dev.get('destino', '')).startswith("P2P")
                                   or str(ip).startswith("127.")):
                    puertos = _puertos_a_probar_en_ip_publica(dev)
                    dev['exposicion_ip_publica'] = _probar_exposicion_publica(ip_publica, puertos,
                                                                              tipicos)
                    continue
                # No hay IP real para escanear en resultados P2P (solo se
                # conoce el número de serie, la IP la resuelve la nube de Dahua).
                if not ip or ip == "Remota P2P" or str(ip).startswith("P2P"):
                    continue
                # 127.x = equipo auditado a través del túnel P2P: escanear
                # esa IP sería escanear esta misma PC, no el equipo.
                if str(ip).startswith("127."):
                    print(f"[i] {ip} es el túnel P2P: no se escanean puertos (serían los de esta PC).")
                    continue
                print(f"[i] Revisando puertos de riesgo, HTTPS y RTSP en {ip}...")
                # Entrado por su IP pública sin los típicos: solo los puertos del propio
                # equipo (en esa IP, los demás pueden ser de otros aparatos del cliente).
                solo_equipo = (not tipicos and ip_publica and ip_publica == dev.get('destino'))
                dev['puertos_riesgo'] = _escanear_puertos_riesgo(
                    ip, solo=_PUERTOS_DE_RIESGO_DEL_EQUIPO if solo_equipo else None)
                dev['_ip_puertos_riesgo'] = ip  # dice si lo abierto es la red local o internet
                puerto_https = 443
                try:
                    web_txt, puerto_https_web, webs = _detectar_web_local(
                        ip, puertos=_PUERTOS_WEB_DEL_EQUIPO if solo_equipo else None)
                    dev['web_local'] = web_txt
                    puerto_https = puerto_https_web or 443
                    print(f"     {web_txt}")
                    if webs and not dev.get('puertos_equipo'):
                        partes = [f"{'HTTPS' if e == 'https' else 'HTTP'} {p}" for e, p in webs]
                        if str(dev.get('puerto') or "").isdigit():
                            partes.append(f"NetSDK {dev['puerto']}")
                        dev['puertos_equipo'] = ", ".join(partes)
                except Exception:
                    log.debug("Detección de la web local falló en %s", ip, exc_info=True)
                dev['https_estado'] = _verificar_https(ip, puerto=puerto_https)
                cert_dss = _verificar_certificado_dss(ip)
                if cert_dss:
                    dev['certificado_dss'] = cert_dss
                    print(f"     {cert_dss}")
                dev['rtsp_estado'] = _verificar_rtsp_sin_auth(ip)
                if not str(ip).startswith("127."):
                    try:
                        aisl = revisar_aislamiento(ip)
                    except Exception:
                        log.info("Aislamiento de red falló", exc_info=True)
                        aisl = None
                    if aisl:
                        dev['aislamiento_red'] = aisl
                # Conectado a una IP pública (reenvío de puertos en el router):
                # además, qué responde desde internet, incluido el puerto por el
                # que se entró (visto real 31/10/2026: NetSDK y web en el 5004,
                # que la revisión de puertos de fábrica no veía).
                if ip_publica and ip_publica == dev.get('destino'):
                    puertos = _puertos_a_probar_en_ip_publica(dev)
                    try:
                        puertos.setdefault(int(dev.get('puerto')), "NetSDK (usado para auditar)")
                    except (TypeError, ValueError):
                        pass
                    dev['exposicion_ip_publica'] = _probar_exposicion_publica(ip_publica, puertos,
                                                                              tipicos)

        # Shodan InternetDB (sin clave) y DNS del equipo.
        for dev in resultados:
            propia = _ip_publica_de(dev)
            if propia:
                try:
                    dev['shodan'] = _texto_shodan(propia, shodan_internetdb(propia))
                except Exception:
                    log.info("Shodan falló", exc_info=True)
            try:
                dev['dns_estado'] = revisar_dns(dev)
            except Exception:
                log.info("Revisión de DNS falló", exc_info=True)

        # Reputación (OSINT) de la IP pública y de las IPs de internet del registro.
        claves = _claves_osint()
        if any(claves.values()):
            for dev in resultados:
                try:
                    texto_rep = reputacion_equipo(dev, claves)
                except Exception:
                    log.info("Reputación de IPs falló", exc_info=True)
                    texto_rep = None
                if texto_rep:
                    dev['reputacion_ips'] = texto_rep

        # Se recalcula siempre (no depende de haber escaneado puertos/HTTPS/RTSP):
        # junta credenciales débiles, exposición pública, firmware viejo, reloj
        # desincronizado, ONVIF expuesto, usuario por defecto y almacenamiento en
        # riesgo en una sola lista por equipo, que alimenta tanto el detalle como
        # el resumen ejecutivo y el nivel de riesgo de abajo.
        for dev in resultados:
            # Cada chequeo también se guarda en su propia clave (además de la
            # lista combinada 'alertas'), así el CSV puede ponerlo en su propia
            # columna en vez de un solo texto largo.
            ip_para_exposicion = dev.get('ip_lan') or dev.get('destino')
            dev['exposicion_publica'] = _evaluar_exposicion_publica(ip_para_exposicion)
            dev['firmware_alerta'] = _evaluar_firmware_antiguo(dev.get('firmware'))
            dev['reloj_alerta'] = _evaluar_reloj_desincronizado(dev.get('hora_equipo'),
                                                                dev.get('_hora_pc'))
            dev['puertos_criticos_alerta'] = (
                _evaluar_puertos_criticos(
                    dev.get('puertos_riesgo'), dev.get('_ip_puertos_riesgo') or dev.get('destino'),
                    dev.get('p2p_sin_auth'))
                if 'puertos_riesgo' in dev else "N/D (no se escaneó)"
            )
            dev['https_alerta'] = (
                _evaluar_https(dev.get('https_estado'))
                if 'https_estado' in dev else "N/D (no se escaneó)"
            )
            dev['rtsp_alerta'] = (
                _evaluar_rtsp_expuesto(dev.get('rtsp_estado'))
                if 'rtsp_estado' in dev else "N/D (no se escaneó)"
            )
            dev['onvif_alerta'] = _evaluar_onvif_expuesto(dev.get('usuarios_onvif'))
            dev['usuario_default_alerta'] = _evaluar_usuario_default_presente(
                dev.get('usuarios_detalle'), dev.get('clave_admin'))
            dev['almacenamiento_alerta'] = _evaluar_almacenamiento_riesgo(
                dev.get('almacenamiento'), dev.get('grabacion_estado'))
            dev['ntp_alerta'] = _evaluar_ntp_desactivado(dev.get('ntp_estado'))
            dev['onvif_login_alerta'] = _evaluar_onvif_sin_login(dev.get('onvif_login_check'))
            dev['access_filter_alerta'] = _evaluar_sin_filtro_acceso(
                dev.get('access_filter'), bool(dev['exposicion_publica'])
            )
            dev['upnp_alerta'] = _evaluar_upnp_habilitado(dev.get('upnp_estado'))
            dev['snmp_alerta'] = _evaluar_snmp_habilitado(dev.get('snmp_estado'))
            dev['bloqueo_login_alerta'] = _evaluar_sin_bloqueo_login(dev.get('bloqueo_login_estado'))
            dev['puerto_defecto_alerta'] = _evaluar_puerto_por_defecto(dev)
            _depurar_canales_vacios(dev)
            dev['grabacion_alerta'] = (_evaluar_grabacion_detenida(dev.get('grabacion_estado'))
                                       or _evaluar_sobrescritura_deshabilitada(dev.get('grabacion_estado')))
            dev['puertos_internet_alerta'] = (
                _evaluar_puertos_abiertos_internet(dev.get('exposicion_ip_publica'))
                if 'exposicion_ip_publica' in dev else "N/D (no se probó)"
            )
            dev['vulnerabilidades'] = resumen_vulnerabilidades(dev)
            dev['vulnerabilidades_alerta'] = _evaluar_vulnerabilidades(dev['vulnerabilidades'])
            dev['camaras_alerta'] = " | ".join(filter(None, (
                _evaluar_camaras_contrasena_debil(dev.get('credenciales_camaras')),
                _evaluar_contrasenas_camaras_visibles(dev.get('credenciales_camaras')),
                _evaluar_firmware_camaras(dev.get('camaras_ip'))))) or None
            dev['alertas'] = evaluar_alertas_dispositivo(dev)
            dev['nivel_riesgo'] = _calcular_nivel_riesgo(dev['alertas'])
            dev['puntuacion'] = puntuacion_seguridad(dev['alertas'])
            previa = ((historial.get(_clave_historial(dev)) or {}).get('evolucion') or [{}])[-1]
            dev['puntuacion_anterior'] = previa.get('puntuacion')
            dev['recomendaciones'] = _recomendaciones_para_alertas(dev['alertas'])
            dev['recomendaciones_txt'] = (
                " | ".join(f"{alerta}: {recomendacion}" for alerta, recomendacion in dev['recomendaciones'])
                if dev['recomendaciones'] else None
            )

        # Compara contra la última corrida guardada (por número de serie o, si
        # no hay, por destino) antes de reordenar, para que el historial quede
        # atado al equipo y no a su posición en la lista.
        if not consolidado:
            _comparar_con_historial(resultados, historial)
        # "Qué vería un atacante desde el grabador": solo a mano (nunca en --reporte
        # ni en lotes) y solo con la autorización que se pide ahí mismo.
        if _hay_operador_un_equipo(resultados, auto, consolidado):
            _movimiento_lateral_interactivo(resultados, preguntar=(auto or {}).get("_preguntar"))

        # De más grave a menos grave, para que lo más urgente aparezca primero
        # tanto en consola como en el CSV y el Word.
        _ORDEN_RIESGO = {"Alto": 0, "Medio": 1, "Bajo": 2}
        resultados.sort(key=lambda d: _ORDEN_RIESGO.get(d.get('nivel_riesgo'), 3))

    if si("¿Desea ver el reporte en consola (s/n)? ", False):
        mostrar_reporte_consola(resultados)

    if auto is None:
        _ofrecer_abrir_en_navegador(resultados)

    if si("¿Desea exportar a CSV (s/n)? ", True):
        nombre = auto["csv"] if auto else elegir_archivo_guardar_csv("reporte_dahua.csv")
        if not nombre:
            input("\nPresiona Enter para regresar al menú...")
            return
        try:
            with open(nombre, mode='w', newline='', encoding='utf-8-sig') as f:
                w = csv.writer(f)
                # Una columna por cada dato posible, con su propio nombre.
                # No todas las opciones (1/2 HTTP, 3 Broadcast, 4/5 NetSDK)
                # traen los mismos datos; la celda queda vacía cuando ese
                # dispositivo no tiene ese dato, en vez de perderlo dentro
                # de un texto largo con "|".
                columnas = [
                    ("Destino", "destino"), ("Puerto", "puerto"),
                ]
                if modo_seguridad:
                    columnas.append(("Nivel_Riesgo", "nivel_riesgo"))
                    columnas.append(("Puntuacion", "puntuacion"))
                    columnas.append(("Puntuacion_Anterior", "puntuacion_anterior"))
                    columnas.append(("Expuesto_A_Internet", "exposicion_publica"))
                # Mismo agrupamiento lógico que la consola y el Word:
                # Identificación → Seguridad de puertos → Usuarios → Canales
                # → Sistema/almacenamiento → Acceso remoto/nube → Metadata.
                # Las columnas de alertas (Alerta_*) van al final de todo,
                # como cierre del reporte, en vez de mezcladas con los datos.
                columnas += [
                    ("Nombre_Equipo", "nombre_equipo"),
                    ("Modelo", "modelo"), ("Serial", "serial"), ("Tipo", "tipo_dispositivo"),
                    ("Firmware", "firmware"), ("CVE_Conocidos", "vulnerabilidades"),
                    ("IP LAN", "ip_lan"), ("IP WAN", "ip_wan"),
                    ("IP_Publica", "ip_publica"), ("IP_Publica_Red_PC", "ip_publica_red_pc"),
                    ("Puertos_Equipo", "puertos_equipo"),
                    ("Web_Equipo", "web_local"),
                    ("Estado_Init", "estado_init"),
                    ("MAC", "mac"), ("Vendor", "vendor"),
                    ("Mascara", "submask"), ("Gateway", "gateway"), ("DHCP", "dhcp"),
                    ("Definicion", "definicion"), ("Grupo_Maquina", "grupo_maquina"),
                    ("Pais", "pais"), ("Origen", "origen"),
                    ("Ubicacion_Equipo", "ubicacion_equipo"), ("Coordenadas", "coordenadas_equipo"),
                    ("Ubicacion_IP", "ubicacion_ip"),
                    ("Usuario_Autenticado", "usuarios"), ("Usuarios_En_Dispositivo", "usuarios_detalle"),
                    ("Usuarios_ONVIF", "usuarios_onvif"), ("Sesiones_Activas", "sesiones_activas"),
                    ("Permisos_Usuarios", "permisos_usuarios"), ("Registro_Eventos", "eventos_log"),
                    ("Dias_Guardados", "retencion"), ("Telnet_Estado", "telnet_estado"),
                    ("Salud_Disco", "salud_disco"), ("DDNS", "ddns_estado"),
                    ("Cambios_Datos", "cambios_datos"), ("Usuarios_Auditoria", "usuarios_auditoria"),
                    ("P2P_Sin_Clave", "p2p_sin_auth"), ("Envio_Datos", "salidas_datos"),
                    ("Registro_Plataformas", "registro_plataformas"),
                    ("Mantenimiento", "mantenimiento_estado"),
                    ("ONVIF_Sospechosas", "onvif_sospechosas"), ("P2P_Camaras", "p2p_camaras"),
                    ("Camaras_Internet", "camaras_internet"),
                    ("Cuentas_Sospechosas", "cuentas_sospechosas"), ("Cuentas_En_Uso", "cuentas_en_uso"),
                    ("Cuentas_En_Otros_Equipos", "cuentas_cruce"),
                    ("Nº_Canales", "num_canales"), ("Canales_Tipo", "canales_tipo"),
                    ("Canales_Video_In", "canales_video_in"), ("Canales_Video_Out", "canales_video_out"),
                    ("Canales_Alarma_In", "canales_alarma_in"), ("Canales_Alarma_Out", "canales_alarma_out"),
                    ("Canales_Detalle", "canales_detalle"),
                    ("Nombres_Canal", "titulos_canal"), ("Resolucion_Grabacion", "resolucion_canal"),
                    ("Camaras_IP", "camaras_ip"), ("Claves_Camaras", "credenciales_camaras"),
                    ("Hora_Camaras", "hora_camaras_estado"), ("Corregido", "correcciones"),
                    ("Estado_Camaras", "estado_camaras"),
                    ("Discos_HDD", "discos_hdd"), ("Almacenamiento", "almacenamiento"),
                    ("Grabacion", "grabacion_estado"),
                    ("NTP_Estado", "ntp_estado"), ("Red", "red_estado"), ("Reset_Pwd", "reset_pwd"),
                    ("Alarmas_In", "alarmas_in"), ("Alarmas_Out", "alarmas_out"),
                    ("Hora_Equipo", "hora_equipo"),
                    ("Filtro_Acceso", "access_filter"), ("Login_ONVIF", "onvif_login_check"),
                    ("SSH_Estado", "sshd_estado"), ("UPnP_Estado", "upnp_estado"),
                    ("P2P_Clasico_Estado", "p2p_clasico_estado"), ("Modo_Cuenta_PaaS", "paas_estado"),
                    ("SNMP_Estado", "snmp_estado"), ("Multicast_Estado", "multicast_estado"),
                    ("Bloqueo_Login_Estado", "bloqueo_login_estado"),
                    ("Recuperacion_Clave", "recuperacion_clave"),
                    ("Audio_Grabacion", "audio_grabacion"), ("Marca_Agua", "marca_agua"),
                    ("Reputacion_IPs", "reputacion_ips"), ("Shodan", "shodan"),
                    ("DNS", "dns_estado"), ("Aislamiento_Red", "aislamiento_red"),
                    ("Movimiento_Lateral", "movimiento_lateral_resumen"),
                    ("Metodo", "metodo"),
                    ("Descripcion", "camaras"),
                ]
                if modo_seguridad:
                    columnas += [
                        ("Alerta_Credenciales", "alerta_credenciales"),
                        ("Puertos_Riesgo", "puertos_riesgo"),
                        ("Alerta_Puertos_Criticos", "puertos_criticos_alerta"),
                        ("HTTPS_Estado", "https_estado"), ("Alerta_HTTPS", "https_alerta"),
                        ("Certificado_DSS", "certificado_dss"),
                        ("RTSP_Estado", "rtsp_estado"), ("Alerta_RTSP", "rtsp_alerta"),
                        ("Alerta_Firmware", "firmware_alerta"),
                        ("Alerta_Reloj", "reloj_alerta"),
                        ("Alerta_ONVIF", "onvif_alerta"),
                        ("Alerta_Usuario_Default", "usuario_default_alerta"),
                        ("Alerta_Almacenamiento", "almacenamiento_alerta"),
                        ("Alerta_NTP", "ntp_alerta"),
                        ("Alerta_ONVIF_Sin_Login", "onvif_login_alerta"),
                        ("Alerta_Sin_Filtro_Acceso", "access_filter_alerta"),
                        ("Alerta_UPnP", "upnp_alerta"),
                        ("Alerta_SNMP", "snmp_alerta"),
                        ("Alerta_Bloqueo_Login", "bloqueo_login_alerta"),
                        ("Alerta_Puerto_Defecto", "puerto_defecto_alerta"),
                        ("Alerta_Grabacion", "grabacion_alerta"),
                        ("Alerta_Camaras_IP", "camaras_alerta"),
                        ("Alerta_CVE", "vulnerabilidades_alerta"),
                        ("Exposicion_IP_Publica", "exposicion_ip_publica"),
                        ("Alerta_Puertos_Internet", "puertos_internet_alerta"),
                        ("Recomendaciones", "recomendaciones_txt"),
                        ("Cambio_Vs_Auditoria_Anterior", "cambio_historial"),
                    ]
                import idioma  # en inglés, cabecera y textos del CSV en inglés
                w.writerow([idioma.columna_csv(nombre_col) for nombre_col, _ in columnas])
                for d in resultados:
                    # Columnas de alerta: la clave SIEMPRE existe (se calculó
                    # para los 5 métodos en gestionar_reportes), pero vale
                    # None cuando no hay nada raro que avisar - eso no es lo
                    # mismo que "N/D" (dato no aplicable a este método).
                    claves_de_alerta = {
                        "alerta_credenciales", "puertos_criticos_alerta",
                        "exposicion_publica", "firmware_alerta",
                        "reloj_alerta", "onvif_alerta",
                        "https_alerta", "rtsp_alerta",
                        "usuario_default_alerta", "almacenamiento_alerta",
                        "ntp_alerta", "onvif_login_alerta", "access_filter_alerta",
                        "upnp_alerta", "snmp_alerta", "bloqueo_login_alerta",
                        "puerto_defecto_alerta", "recomendaciones_txt",
                        "grabacion_alerta", "puertos_internet_alerta", "camaras_alerta",
                        "vulnerabilidades_alerta",
                    }
                    fila = []
                    for _, clave in columnas:
                        valor = d.get(clave, "N/D")
                        if isinstance(valor, list) and valor and isinstance(valor[0], dict):
                            valor = " | ".join(", ".join(f"{k}: {v}" for k, v in x.items())
                                               for x in valor)
                        if clave in claves_de_alerta and valor is None:
                            valor = "Sin alertas detectadas"
                        fila.append(valor)
                    # Lo que contesta el equipo (nombre, modelo...): sin fórmulas de Excel.
                    w.writerow([celda_csv(idioma.traducir(v) if isinstance(v, str) else v)
                                for v in fila])
                # Resumen de conexión al final del CSV (solo opción 5 / lista).
                if resumen_conexion:
                    w.writerow([])
                    w.writerow([idioma.columna_csv("RESUMEN DE CONEXIÓN")])
                    w.writerow([idioma.columna_csv(c) for c in ("N", "Serial", "Estado", "Motivo")])
                    total_rc = len(resumen_conexion)
                    for r in resumen_conexion:
                        w.writerow([celda_csv(v) for v in (
                            f"{r['n']}/{total_rc}", r["serial"],
                            idioma.traducir("Conectado" if r["ok"] else "No conectó"),
                            idioma.traducir(r["motivo"]))])
            print(f"[✔] Guardado con éxito como '{nombre}'.")
            guardados.append(nombre)
        except Exception as e:
            _fallo_informe("guardar el CSV", e)

    if si("¿Desea exportar el informe como documento Word (.docx) (s/n)? ", True):
        if not DOCX_DISPONIBLE:
            print("[-] Falta el paquete 'python-docx' para esto. "
                  "Instalalo con: pip install python-docx")
        else:
            ruta_docx = auto["docx"] if auto else elegir_archivo_guardar_docx("informe_dahua.docx")
            if ruta_docx:
                cliente = autor = None
                try:
                    if auto:
                        # Portada: lo pedido en la opción 11 o, si no, el nombre
                        # del equipo y el autor de la última vez.
                        cliente = auto.get("cliente")
                        autor = auto.get("autor") or _leer_config_usuario().get("autor_informe") or None
                    else:
                        cliente, autor = _pedir_cliente_y_autor(resultados)
                        for dev in resultados:  # para el inventario de la opción 7
                            if cliente:
                                dev.setdefault("_cliente", cliente)
                        _pedir_sitio(resultados)   # opciones 4/5/6: también el sitio
                    exportar_reporte_word(resultados, ruta_docx, modo_seguridad, resumen_conexion,
                                          cliente=cliente, autor=autor)
                    print(f"[✔] Informe guardado con éxito como '{ruta_docx}'.")
                    guardados.append(ruta_docx)
                    # El mismo informe en PDF (con Word o, sin Word, con docx_a_pdf), para
                    # entregar sin que se pueda editar. El .docx se conserva.
                    pdf_informe = _word_a_pdf(ruta_docx)
                    if pdf_informe:
                        print(f"[✔] Informe en PDF: '{pdf_informe}'.")
                        guardados.append(pdf_informe)
                    else:
                        print("[i] No se pudo generar el PDF del informe; queda el .docx.")
                    _INFORMES_TAREA.append(pdf_informe or ruta_docx)
                    if auto and modo_seguridad and not consolidado:
                        resumen = exportar_resumen_cliente(
                            resultados, os.path.splitext(ruta_docx)[0] + _sufijo("_resumen_cliente") + ".docx",
                            cliente, autor)
                        if resumen:
                            guardados.append(resumen)
                        plan = exportar_plan_accion(
                            resultados, os.path.splitext(ruta_docx)[0] + _sufijo("_plan_accion") + ".xlsx",
                            cliente, autor)
                        if plan:
                            guardados.append(plan)
                        cumplimiento = exportar_informe_cumplimiento(
                            resultados, os.path.splitext(ruta_docx)[0] + _sufijo("_cumplimiento") + ".docx",
                            cliente, autor)
                        if cumplimiento:
                            guardados.append(cumplimiento)
                        for dev in resultados:
                            if _hay_indicios_brecha(dev):
                                brecha = exportar_borrador_brecha(
                                    dev, os.path.splitext(ruta_docx)[0] + _sufijo("_borrador_brecha") + ".docx",
                                    cliente, autor)
                                if brecha:
                                    guardados.append(brecha)
                except Exception as e:
                    _fallo_informe("guardar el informe Word y sus anexos", e)
                # Cada paso por separado: que uno falle (antes, la pregunta del ENS)
                # no se lleva por delante la evidencia y las huellas.
                try:
                    # Informe ENS: en las opciones 4/5/6 y en la 11 (en un lote, solo
                    # en el consolidado, con todos los equipos).
                    import idioma
                    ofrecer_ens = idioma.es_espana() and modo_seguridad and _interactivo() and (
                        (not auto and not consolidado)
                        or (auto and "autor" in auto and not auto.get("_lote")))
                    if ofrecer_ens and input("¿Generar también el informe ENS (Esquema Nacional "
                                             "de Seguridad) (s/n, por defecto n)? "
                                             ).strip().lower() == "s":
                        ens = _generar_ens(resultados,
                                           os.path.splitext(ruta_docx)[0] + "_ENS.docx",
                                           cliente, autor)
                        if ens:
                            guardados.append(ens)
                except KeyboardInterrupt:
                    print("[i] Sin informe ENS.")
                except Exception as e:
                    _fallo_informe("generar el informe ENS", e)
                if not consolidado:
                    try:
                        guardados += _guardar_movimiento_lateral(resultados, ruta_docx, cliente)
                    except Exception as e:
                        _fallo_informe("guardar «Qué vería un atacante desde el grabador»", e)
                    try:
                        _guardar_evidencia(resultados, ruta_docx, guardados, cliente, autor)
                    except Exception as e:
                        _fallo_informe("guardar la evidencia y las huellas SHA-256", e)

    # Se guarda al final, con las alertas YA calculadas de esta corrida, para
    # que la próxima vez _comparar_con_historial() tenga con qué comparar. En
    # modo Inventario no hay alertas que comparar, así que no tiene sentido
    # tocar el historial.
    # Solo si hubo equipos auditados: con 0 resultados 'historial' no se llegó
    # a cargar (vale {}) y guardarlo borraba todo el historial (visto real:
    # un intento con la contraseña vacía dejó el historial en blanco).
    if modo_seguridad and resultados and not consolidado:
        _guardar_historial(_actualizar_historial(resultados, historial))
    elif resultados and not consolidado:
        # Inventario: se guardan los datos (para el consolidado y la próxima
        # comparación) sin tocar las alertas ni la evolución del riesgo.
        _guardar_historial(_actualizar_historial_inventario(resultados, historial))


# ==========================================
# ESCANEO EN PARALELO (compartido por las opciones 1, 2, 4 y 6 cuando el
# objetivo es un segmento de red completo)
# ==========================================

def _escanear_paralelo(ips, funcion_probar, max_hilos=15):
    """Prueba una lista de IPs en paralelo (hasta max_hilos a la vez) en vez
    de una por una, mostrando el avance en vivo. funcion_probar(ip) debe
    devolver el dict del equipo si respondió, o None/falsy si no.

    Se limita a max_hilos en simultáneo (en vez de lanzar las 254 juntas) a
    propósito: probar TODAS a la vez saturaría la placa de red de esta PC de
    entrada, y en el caso de NetSDK además no está garantizado que el
    wrapper soporte una cantidad ilimitada de logins concurrentes sin
    problemas. Con un tope moderado se gana la mayor parte de la velocidad
    sin arriesgar eso.

    Devuelve (encontrados, fallidos): listas de los dicts encontrados y de
    las IPs que no dieron resultado, respectivamente. El orden de
    "encontrados" depende de qué IP respondió primero, no del orden de la
    lista original (es la naturaleza de correr cosas en paralelo).
    """
    total = len([ip for ip in ips if ip])
    encontrados = []
    fallidos = []
    completados = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_hilos) as ex:
        futuros = {ex.submit(funcion_probar, ip): ip for ip in ips if ip}
        for futuro in concurrent.futures.as_completed(futuros):
            ip = futuros[futuro]
            completados += 1
            try:
                res = futuro.result()
            except Exception as e:
                log.debug("Error: %s", e, exc_info=True)
                res = None
                fallidos.append(f"{ip} (error: {e})")
                sys.stdout.write(
                    f"\r[i] Probando {completados}/{total}... "
                    f"{len(encontrados)} encontrado(s) hasta ahora.        "
                )
                sys.stdout.flush()
                continue
            if res:
                encontrados.append(res)
            else:
                fallidos.append(ip)
            sys.stdout.write(
                f"\r[i] Probando {completados}/{total}... "
                f"{len(encontrados)} encontrado(s) hasta ahora.        "
            )
            sys.stdout.flush()
    sys.stdout.write("\n")
    return encontrados, fallidos


# ==========================================
# SELECCIÓN DE OBJETIVOS DE RED (compartida por las opciones 1, 2 y 4)
# ==========================================


# ==========================================
# MENÚ PRINCIPAL INTERACTIVO
# ==========================================

# ==========================================
# TÚNEL P2P AUTOMÁTICO (opción 5)
# ==========================================
# La opción 5 ya no usa el login P2P del NetSDK (falla siempre en ~2 s sin
# salir a la red). En su lugar levanta, por su cuenta y sin otra consola, el
# túnel de dh-p2p-main/tunel_37777.py: ese túnel arma el canal P2P por
# número de serie y expone el puerto NetSDK del equipo en 127.0.0.1, y después
# el auditor hace el login TCP normal contra esa dirección (como la opción 4).
# El túnel corre como subproceso: con el .py es "python netsd.py --tunnel-p2p",
# con el .exe es el propio ejecutable relanzado con ese argumento.

def _preparar_import_tunel():
    """Asegura que 'tunel_37777' (y su 'helpers') se puedan importar, tanto
    corriendo el .py (están en terceros/dh_p2p) como el .exe compilado
    (van empaquetados, importables directo)."""
    bases = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        bases.append(meipass)
        bases.append(os.path.join(meipass, "dh-p2p-main"))
        bases.append(os.path.join(meipass, "pruebas", "dh-p2p-main"))
    # Corriendo como .exe (--onedir): la carpeta del túnel viaja al lado del
    # ejecutable (build.bat la copia), no empaquetada dentro del .exe.
    if getattr(sys, "frozen", False):
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        bases.append(os.path.join(exe_dir, "pruebas", "dh-p2p-main"))
        bases.append(os.path.join(exe_dir, "dh-p2p-main"))
    aqui = os.path.dirname(os.path.abspath(__file__))
    bases.append(os.path.join(aqui, "terceros", "dh_p2p"))   # este repositorio
    bases.append(os.path.join(aqui, "dh-p2p-main"))
    bases.append(aqui)
    for d in bases:
        if os.path.isfile(os.path.join(d, "tunel_37777.py")) and d not in sys.path:
            sys.path.insert(0, d)


def _tunel_disponible():
    """(ok, motivo) según si se puede usar el túnel: módulo presente y
    dependencias instaladas. Si no, la opción 5 cae al login P2P del SDK."""
    _preparar_import_tunel()
    try:
        import importlib.util
        if importlib.util.find_spec("tunel_37777") is None:
            return False, "no se encontró tunel_37777.py (carpeta terceros/dh_p2p)"
    except Exception as e:
        log.debug("Error: %s", e, exc_info=True)
        return False, str(e)
    for paquete, pip in (("cryptography", "cryptography"), ("xmltodict", "xmltodict")):
        try:
            __import__(paquete)
        except ImportError:
            return False, f"falta el paquete '{paquete}' (instalalo con: pip install {pip})"
    return True, ""


def _ruta_log_tunel(puerto):
    import tempfile
    return os.path.join(tempfile.gettempdir(), f"dh_tunel_{puerto}.log")


def _ruta_senal_tunel(puerto):
    import tempfile
    return os.path.join(tempfile.gettempdir(), f"dh_tunel_{puerto}.listo")


def _ejecutar_tunel_subproceso():
    """Punto de entrada del subproceso que SOLO abre el túnel (no el menú).
    argv: --tunnel-p2p <serial> <puerto_local> <usuario>. La contraseña llega
    por la variable de entorno DH_TUNNEL_PW para no exponerla en la línea de
    comandos. Corre para siempre (sirviendo el túnel) hasta que el padre lo
    cierre.

    Importante: NO se escribe nada a la tubería hacia el padre. Mandar toda la
    salida del túnel por una tubería interfiere con el timing del handshake
    P2P (probado: el túnel suelto en una consola abre bien, pero lanzado con la
    salida entubada se colgaba en el paso 6/6). Entonces la salida va a un
    archivo de log y el "listo" se avisa creando un archivo-señal; el padre
    mira esos archivos en vez de leer la tubería."""
    serial = sys.argv[2]
    puerto_local = int(sys.argv[3])
    usuario = sys.argv[4] if len(sys.argv) > 4 else "admin"
    modo = sys.argv[5] if len(sys.argv) > 5 else "direct"
    password = os.environ.get("DH_TUNNEL_PW", "")
    _preparar_import_tunel()
    import tunel_37777

    log_path = _ruta_log_tunel(puerto_local)
    senal_path = _ruta_senal_tunel(puerto_local)

    class _SalidaArchivo:
        """Escribe todo a un archivo (rápido, como la consola) y, cuando ve
        'TÚNEL LISTO', crea el archivo-señal para avisar al padre."""
        def __init__(self, log, senal):
            self.log = log
            self.senal = senal
            self.avisado = False

        def write(self, s):
            try:
                self.log.write(s)
            except Exception:
                pass
            if not self.avisado and "TÚNEL LISTO" in s:
                self.avisado = True
                try:
                    with open(self.senal, "w") as f:
                        f.write("ok")
                except Exception:
                    pass

        def flush(self):
            try:
                self.log.flush()
            except Exception:
                pass

    try:
        log = open(log_path, "w", encoding="utf-8", errors="ignore")
    except Exception:
        log = None
    if log is not None:
        sys.stdout = _SalidaArchivo(log, senal_path)
    try:
        tunel_37777.main(serial, usuario, password, puerto_local, 37777, "easy4ip", modo)
    finally:
        if log is not None:
            try:
                log.close()
            except Exception:
                pass


def _puerto_libre_local():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


def _lanzar_tunel(serial, usuario, password, puerto_local, modo="direct"):
    """Lanza el subproceso del túnel (el propio programa en 'modo túnel'). La
    salida va a DEVNULL a propósito: el túnel escribe su log a un archivo y
    avisa que está listo con un archivo-señal. NO se usa una tubería porque
    entubar la salida interfiere con el timing del handshake P2P (probado: el
    túnel suelto abre bien, entubado se colgaba en 6/6). 'modo' es 'direct'
    (P2P directo) o 'relay' (por servidor agente, para NAT cerrado)."""
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--tunnel-p2p", serial, str(puerto_local), usuario, modo]
    else:
        cmd = [sys.executable, os.path.abspath(__file__), "--tunnel-p2p",
               serial, str(puerto_local), usuario, modo]
    entorno = dict(os.environ)
    entorno["DH_TUNNEL_PW"] = password
    entorno["PYTHONIOENCODING"] = "utf-8"
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    return subprocess.Popen(
        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=entorno, creationflags=flags,
    )


def _matar(proc):
    try:
        proc.terminate()
    except Exception:
        pass


def _progreso_tunel(log_path, pos):
    """Lee lo nuevo del log del túnel desde 'pos', muestra las líneas de
    progreso ([túnel] ...), y detecta un fallo terminal que NO conviene
    reintentar. Devuelve (nueva_posicion, motivo_fallo); motivo_fallo es
    "credenciales" si el equipo rechazó usuario/contraseña, o None."""
    fallo = None
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(pos)
            nuevo = f.read()
            pos = f.tell()
        for ln in nuevo.splitlines():
            s = ln.strip()
            if s.startswith("[túnel]"):
                print(f"    {s}")
            # El equipo rechaza la credencial al armar el canal P2P. Reintentar
            # solo gastaría intentos y puede bloquear la cuenta (LockInfo).
            if ("DevPwd_InvalidDigest" in s or "DevPwd_InvalidSalt" in s
                    or "rechazó usuario" in s):
                fallo = "credenciales"
    except Exception:
        pass
    return pos, fallo


def _intentar_tunel_una_vez(sdk_manager, serial, usuario, password, modo, espera_max):
    """Un intento de túnel en un modo ('direct' o 'relay'). Devuelve:
      ("ok", dict)    auditoría conseguida
      ("cred", None)  el equipo rechazó usuario/contraseña (no reintentar)
      ("fail", None)  no abrió por otro motivo (se puede reintentar)"""
    puerto_local = _puerto_libre_local()
    senal_path = _ruta_senal_tunel(puerto_local)
    log_path = _ruta_log_tunel(puerto_local)
    for p in (senal_path, log_path):
        try:
            os.remove(p)
        except OSError:
            pass

    proc = _lanzar_tunel(serial, usuario, password, puerto_local, modo)

    listo = False
    fallo_cred = False
    pos = 0
    t0 = time.time()
    while time.time() - t0 < espera_max:
        if os.path.exists(senal_path):
            listo = True
            break
        muerto = proc.poll() is not None
        pos, fallo = _progreso_tunel(log_path, pos)
        if fallo == "credenciales":
            fallo_cred = True
            break
        if muerto:
            break
        time.sleep(0.4)

    if fallo_cred:
        _matar(proc)
        return "cred", None

    if not listo:
        _matar(proc)
        return "fail", None

    print(f"[✔] Túnel P2P listo (127.0.0.1:{puerto_local}). Auditando el equipo...")
    try:
        res = sdk_manager.conectar_y_extraer_configuracion(
            "127.0.0.1", puerto_local, usuario, password)
        if res:
            res["destino"] = f"P2P [{serial}]"
            res["ip_lan"] = "Remota P2P"
            # IP pública y puertos reales del equipo (los informa el túnel,
            # vía la nube). Así el reporte muestra dónde está el equipo en
            # internet y por qué puertos, en vez del puerto local del túnel.
            datos = _datos_publicos_tunel(log_path)
            ip_pub = datos.get("ip_publica")
            res["ip_wan"] = ip_pub or serial
            if ip_pub:
                res["ip_publica"] = ip_pub
            netsdk = datos.get("netsdk")
            if netsdk and netsdk not in ("", "0"):
                res["puerto"] = netsdk
            partes_puertos = [f"{lbl} {datos[k]}" for k, lbl in
                              (("http", "HTTP"), ("netsdk", "NetSDK"),
                               ("rtsp", "RTSP"), ("tls", "TLS"))
                              if datos.get(k) not in (None, "", "0")]
            if partes_puertos:
                res["puertos_equipo"] = ", ".join(partes_puertos)
            etiqueta = "relay" if modo == "relay" else "directo"
            res["metodo"] = f"NetSDK oficial (login TCP vía túnel P2P {etiqueta}, por número de serie)"
        return "ok", res
    finally:
        _matar(proc)
        try:
            os.remove(senal_path)
        except OSError:
            pass


def _datos_publicos_tunel(log_path):
    """Lee del log del túnel la línea '[túnel] DATOS ...' con la IP pública y
    los puertos del equipo (los que ve la nube). Devuelve un dict o {}."""
    datos = {}
    try:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            contenido = f.read()
    except Exception:
        return datos
    m = re.search(r"\[túnel\] DATOS (.+)", contenido)
    if not m:
        return datos
    for par in m.group(1).split():
        if "=" in par:
            k, v = par.split("=", 1)
            datos[k] = v
    return datos


_MAX_LOG_DHFWD = 10 * 1024 * 1024  # = registro_log.MAX_BYTES


def _carpeta_trabajo_dhfwd():
    """Carpeta desde la que se lanza dh-fwd: escribe su propio 'dh-fwd.log' en la
    carpeta actual y nunca lo recorta (visto real 09/11/2026: 11,8 MB en la carpeta
    del proyecto, dentro de MEGA). Se lanza desde logs\\ y, si pasa de 10 MB, el
    log se rota antes de lanzarlo (registro_log.rotar_archivo: 5 copias, dh-fwd.log.1
    a .5). El dh-fwd.log que hubiera quedado en la carpeta del programa se mueve
    también a logs\\."""
    import registro_log
    # El portable (sobre todo el .exe de un solo archivo, que corre en una carpeta
    # temporal que se borra al cerrar): en logs\\ de su carpeta de datos.
    base = _carpeta_datos_portable() if _modo_portable() else _carpeta_programa()
    carpeta = os.path.join(base, "logs")
    try:
        os.makedirs(carpeta, exist_ok=True)
        ruta = os.path.join(carpeta, "dh-fwd.log")
        viejo = os.path.join(_carpeta_programa(), "dh-fwd.log")
        if os.path.isfile(viejo):
            if os.path.exists(ruta):
                os.replace(ruta, ruta + ".1")
            os.replace(viejo, ruta)
        registro_log.rotar_archivo(ruta, _MAX_LOG_DHFWD)
    except OSError:
        # (otro dh-fwd puede tenerlo abierto: se rota la próxima vez)
        log.debug("No se pudo rotar dh-fwd.log", exc_info=True)
    return carpeta if os.path.isdir(carpeta) else None


def programas_dahua_abiertos(nombres=None):
    """Programas de Dahua abiertos en el PC que mantienen sesiones P2P con los
    equipos (SmartPSS, SmartPSS Lite, DSS). Un grabador pequeño admite pocas: con
    SmartPSS abierto, dh-fwd recibía "randsalt: Info field absent" / 404 hasta unos
    minutos después de cerrarlo (FARMACIA TARSIA, 24/11/2026). 'nombres': para las
    pruebas; si no, los procesos del PC. Lista de nombres para mostrar ([] si no hay
    o no se puede saber)."""
    if nombres is None:
        try:
            import psutil
            nombres = [p.info.get("name") or "" for p in psutil.process_iter(["name"])]
        except Exception:
            return []
    vistos = set()
    for nombre in nombres:
        n = (nombre or "").lower()
        if n.startswith("smartpsslite"):
            vistos.add("SmartPSS Lite")
        elif n.startswith("smartpss"):
            vistos.add("SmartPSS")
        elif n.startswith("dss") and n.endswith(".exe"):
            vistos.add("DSS")
    return sorted(vistos)


def aviso_programas_p2p(programas=None):
    """Texto de aviso si hay SmartPSS/DSS abiertos ("" si no)."""
    programas = programas_dahua_abiertos() if programas is None else programas
    if not programas:
        return ""
    return (f"{' y '.join(programas)} está abierto en este PC: ocupa conexiones P2P de "
            "los equipos y un grabador pequeño puede rechazar las del auditor (\"404\", "
            "\"no existe o está apagado\"). Si falla, ciérralo del todo (también el icono "
            "junto al reloj) y espera unos 3 minutos antes de reintentar")


def _ruta_dhfwd():
    """Ubica dh-fwd.exe: empaquetado (_MEIPASS\\bin o junto al .exe en \\bin) o
    en el proyecto (bin\\ junto a netsd.py). Devuelve la ruta o None."""
    cands = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        cands += [os.path.join(meipass, "bin", "dh-fwd.exe"),
                  os.path.join(meipass, "dh-fwd.exe")]
    if getattr(sys, "frozen", False):
        d = os.path.dirname(os.path.abspath(sys.executable))
        cands += [os.path.join(d, "bin", "dh-fwd.exe"),
                  os.path.join(d, "dh-fwd.exe")]
    aqui = os.path.dirname(os.path.abspath(__file__))
    cands += [os.path.join(aqui, "bin", "dh-fwd.exe"),
              os.path.join(aqui, "dh-fwd.exe")]
    verificador = _huellas_internas() is not None
    for c in cands:
        if os.path.isfile(c):
            if _dhfwd_confiable(c):
                return c
            if not verificador:
                return None
            # En el verificador: si el de fuera no es el bueno, el interno (siguiente).
    return None


# Resultado del control de dh-fwd.exe, una vez por ejecución: {ruta: bool}.
_dhfwd_verificado = {}


def _dhfwd_confiable(ruta):
    """dh-fwd.exe es un programa de terceros: se recuerda su SHA-256 la primera
    vez y, si después cambia, se avisa y se pide confirmación antes de usarlo
    (sin consola para preguntar, como en --reporte, no se usa). Así un binario
    reemplazado sin saberlo no recibe las contraseñas de los equipos."""
    if ruta in _dhfwd_verificado:
        return _dhfwd_verificado[ruta]
    try:
        actual = _sha256_archivo(ruta)
    except OSError:
        _dhfwd_verificado[ruta] = False
        return False
    h = _huellas_internas()
    if h is not None:
        # Verificador: la huella va dentro del .exe desde que se compiló; nada se
        # aprende ni se guarda en el PC del cliente.
        esperada = getattr(h, "DHFWD_SHA256", None)
        ok = bool(esperada) and actual == esperada
        if not ok:
            print(f"\n[!] {ruta} no es el dh-fwd.exe que va con este verificador "
                  "(huella distinta): no se usa.")
            log.warning("dh-fwd.exe rechazado: %s tiene %s, se esperaba %s", ruta, actual,
                        esperada)
        _dhfwd_verificado[ruta] = ok
        return ok
    config = _leer_config_usuario()
    conocido = config.get("dhfwd_sha256")
    ok = True
    if not conocido:
        config["dhfwd_sha256"] = actual
        _guardar_config_usuario(config)
        log.info("dh-fwd.exe registrado con SHA-256 %s", actual)
    elif conocido != actual:
        print(f"\n[!] ATENCIÓN: {ruta} cambió desde la última vez que se usó.")
        print(f"    Antes: {conocido}\n    Ahora: {actual}")
        print("    Si no lo reemplazaste vos (por ejemplo, al actualizarlo), no lo uses.")
        log.warning("dh-fwd.exe cambió: %s -> %s", conocido, actual)
        interactivo = _interactivo()
        if interactivo and input("    ¿Lo reemplazaste vos y querés usarlo (s/n)? ").strip().lower() == "s":
            config["dhfwd_sha256"] = actual
            _guardar_config_usuario(config)
        else:
            print("    No se usará dh-fwd en esta ejecución.")
            ok = False
    _dhfwd_verificado[ruta] = ok
    return ok


def _valor_cgi(v):
    """Valor de una respuesta CGI 'clave=valor' al tipo que daría el JSON."""
    v = v.strip()
    if v in ("true", "false"):
        return v == "true"
    if re.fullmatch(r"-?(0|[1-9]\d{0,17})", v):
        return int(v)
    if re.fullmatch(r"-?\d+\.\d+", v):
        return float(v)
    return v


def _plano_a_anidado(texto):
    """'a.b[0].c=valor' (formato de los CGI de Dahua) -> {'a': {'b': [{'c': valor}]}}."""
    raiz = {}
    for linea in texto.splitlines():
        if "=" not in linea:
            continue
        clave, valor = linea.split("=", 1)
        pasos = []
        for parte in clave.strip().split("."):
            m = re.fullmatch(r"([^\[\]]+)((?:\[\d+\])*)", parte)
            if not m:
                pasos.append(parte)
                continue
            pasos.append(m.group(1))
            pasos += [int(i) for i in re.findall(r"\[(\d+)\]", m.group(2))]
        nodo = raiz
        for i, paso in enumerate(pasos):
            ultimo = i == len(pasos) - 1
            siguiente = None if ultimo else ([] if isinstance(pasos[i + 1], int) else {})
            if isinstance(paso, int):
                if not isinstance(nodo, list):
                    break
                while len(nodo) <= paso:
                    nodo.append(None)
                if ultimo:
                    nodo[paso] = _valor_cgi(valor)
                else:
                    if not isinstance(nodo[paso], (dict, list)):
                        nodo[paso] = siguiente
                    nodo = nodo[paso]
            else:
                if not isinstance(nodo, dict):
                    break
                if ultimo:
                    nodo[paso] = _valor_cgi(valor)
                else:
                    if not isinstance(nodo.get(paso), (dict, list)):
                        nodo[paso] = siguiente
                    nodo = nodo[paso]
    return raiz


def _params_a_cgi(params, prefijo=""):
    """Parámetros JSON-RPC -> parámetros de URL de los CGI (a.b[0]=x)."""
    salida = {}
    if isinstance(params, dict):
        for k, v in params.items():
            salida.update(_params_a_cgi(v, f"{prefijo}.{k}" if prefijo else k))
    elif isinstance(params, list):
        for i, v in enumerate(params):
            salida.update(_params_a_cgi(v, f"{prefijo}[{i}]"))
    elif params is not None:
        salida[prefijo] = str(params).lower() if isinstance(params, bool) else params
    return salida


class _ClienteWeb:
    """Hace de NetClient para las lecturas de configuración, pero por la web
    del equipo (CGI): así las mismas funciones que leen por el NetSDK sirven
    cuando el NetSDK no responde (visto real 01/11/2026, 3C0000CPAZ00003).
    Solo lectura: no implementa nada que cambie el equipo."""
    # Objeto JSON-RPC -> CGI, cuando no se llaman igual.
    _CGI = {"storage": "storageDevice"}

    def __init__(self, ip, puerto, usuario, password):
        self.base = f"http://{ip}:{puerto}/cgi-bin"
        self.auth = HTTPDigestAuth(usuario, password)
        self.error = ""

    def _get(self, cgi, params):
        # Por un túnel P2P, dh-fwd a veces pierde el relay y se reconecta solo
        # (visto real 05/11/2026, 1A0000APAZ00001: "relay zombie"): mientras
        # tanto el puerto local rechaza la conexión. Se espera y se reintenta
        # en vez de dar el dato por no disponible.
        # Si ya se esperó una vez sin éxito, no se vuelve a esperar en cada
        # lectura (la auditoría no se alarga minutos con el equipo caído).
        for espera in ((0,) if getattr(self, "_caido", False) else (0, 3, 6, 10)):
            if espera:
                time.sleep(espera)
            try:
                r = requests.get(f"{self.base}/{cgi}.cgi", params=params, auth=self.auth,
                                 timeout=20.0, verify=False, headers={"Connection": "close"})
                self._caido = False
                break
            except requests.ConnectionError as e:
                self.error = f"sin respuesta por la web ({type(e).__name__})"
                log.debug("Web %s: %s; reintento", cgi, type(e).__name__)
            except requests.RequestException as e:
                self.error = f"sin respuesta por la web ({type(e).__name__})"
                return None
        else:
            self._caido = True
            return None
        if r.status_code != 200 or r.text.lstrip().lower().startswith(("error", "<")):
            log.debug("Web %s %s: HTTP %s %s", cgi, params, r.status_code, r.text[:120])
            # Un 400 es lo que da el equipo cuando no tiene esa función o
            # config ("not support" hace que algunas lecturas no la listen).
            self.error = ("el equipo no lo tiene por la web: not support" if r.status_code == 400
                          else f"la web respondió HTTP {r.status_code}: "
                               + " ".join(r.text.split())[:60])
            return None
        log.debug("Web %s %s: %s", cgi, params, r.text[:400])
        return r.text

    def _config(self, nombre):
        texto = self._get("configManager", {"action": "getConfig", "name": nombre})
        if texto is None:
            return None
        tabla = _plano_a_anidado(texto).get("table", {})
        return tabla.get(nombre) if isinstance(tabla, dict) else None

    @staticmethod
    def _escribir(buffer, tam, datos):
        crudo = json.dumps(datos, ensure_ascii=False).encode("utf-8")
        if len(crudo) + 1 > tam:
            return False
        ctypes.memmove(buffer, crudo + b"\x00", len(crudo) + 1)
        return True

    def GetNewDevConfig(self, _login, comando, canal, buffer, tam, _x=0, _t=0):
        tabla = self._config(comando)
        if tabla is None:
            self.error = self.error or f"{comando} no disponible por la web"
            return False
        if isinstance(tabla, list) and isinstance(canal, int) and canal >= 0:
            tabla = tabla[canal] if canal < len(tabla) else None
        if not self._escribir(buffer, tam, {"params": {"table": tabla}}):
            self.error = "There is no sufficient buffer"
            return False
        return True

    def TransmitInfoForWeb(self, _login, entrada, _n, salida, tam, _x=None, _t=0):
        try:
            pedido = json.loads(bytes(entrada.value).decode("utf-8"))
            objeto, _, accion = pedido["method"].rpartition(".")
        except (ValueError, KeyError, AttributeError):
            self.error = "pedido no reconocido"
            return False
        if "factory" in objeto or not objeto:
            self.error = f"{pedido.get('method')} no se usa por la web"
            return False
        if pedido["method"] == "configManager.getConfig":
            tabla = self._config((pedido.get("params") or {}).get("name"))
            if tabla is None:
                return False
            params = {"table": tabla}
        else:
            texto = self._get(self._CGI.get(objeto, objeto),
                              {"action": accion, **_params_a_cgi(pedido.get("params"))})
            if texto is None:
                return False
            params = _plano_a_anidado(texto)
            if objeto == "storage":
                params = params.get("list", params)
        if not self._escribir(salida, tam, {"result": True, "params": params}):
            self.error = "There is no sufficient buffer"
            return False
        return True

    def GetLastErrorMessage(self):
        return self.error


def _buscar_grabaciones_web(cliente, canal, inicio, fin, cuantos=100):
    """Grabaciones de un canal (1-based) entre dos fechas, por
    mediaFileFind.cgi. Devuelve [(inicio, fin)], o None si la búsqueda falló."""
    texto = cliente._get("mediaFileFind", {"action": "factory.create"})
    m = re.search(r"result=(\d+)", texto or "")
    if not m:
        return None
    obj = m.group(1)
    try:
        ok = cliente._get("mediaFileFind", {
            "action": "findFile", "object": obj, "condition.Channel": canal,
            "condition.StartTime": f"{inicio:%Y-%m-%d %H:%M:%S}",
            "condition.EndTime": f"{fin:%Y-%m-%d %H:%M:%S}", "condition.Types[0]": "dav"})
        if ok is None:
            # Sin archivos en el rango el equipo contesta error: no es un fallo.
            return [] if "not support" in cliente.error else None
        texto = cliente._get("mediaFileFind", {"action": "findNextFile", "object": obj,
                                               "count": cuantos}) or ""
        items = _plano_a_anidado(texto).get("items") or []
        salida = []
        for it in items:
            try:
                salida.append((datetime.strptime(str(it["StartTime"]), "%Y-%m-%d %H:%M:%S"),
                               datetime.strptime(str(it["EndTime"]), "%Y-%m-%d %H:%M:%S")))
            except (KeyError, TypeError, ValueError):
                continue
        return salida
    finally:
        cliente._get("mediaFileFind", {"action": "close", "object": obj})
        cliente._get("mediaFileFind", {"action": "destroy", "object": obj})


class _AuditorWeb(DahuaNetSDKManager):
    """Las lecturas del auditor NetSDK, pero con _ClienteWeb: sirve para
    completar la auditoría por la web cuando el login del NetSDK no pasa."""

    def __init__(self, ip, puerto, usuario, password):  # sin cargar DLLs
        self.netclient = _ClienteWeb(ip, puerto, usuario, password)
        self.timeout_consulta = 20000
        self._timeouts_seguidos = 0

    def _leer_grabaciones_recientes(self, login_id, canales, hora_equipo_txt, silencioso=True):
        try:
            ref = datetime.strptime(str(hora_equipo_txt).strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ref = datetime.now()
        ultimas = {}
        for c in canales:
            # Primero la última hora: el equipo da los más antiguos primero y
            # con grabación por movimiento 24 h pueden ser más de 100 archivos
            # (la "última" saldría horas atrás aunque siga grabando).
            for horas in (1, 24):
                archivos = _buscar_grabaciones_web(self.netclient, c, ref - timedelta(hours=horas),
                                                   ref + timedelta(minutes=10))
                if archivos is None:
                    ultimas[c] = _CONSULTA_FALLIDA
                    break
                ultimas[c] = max((f for _i, f in archivos), default=None)
                if ultimas[c] is not None:
                    break
        return ultimas, ref

    def _leer_retencion(self, login_id, canales, estado_camaras, hora_equipo_txt):
        try:
            ref = datetime.strptime(str(hora_equipo_txt).strip(), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            ref = datetime.now()
        conectados = [int(m.group(1)) for m in re.finditer(
            r"Canal (\d+): CONNECTED", str(estado_camaras or ""))] or [1]
        canal = conectados[0]
        # El equipo devuelve los más antiguos primero: con pedir pocos alcanza.
        archivos = _buscar_grabaciones_web(self.netclient, canal, ref - timedelta(days=400), ref, 5)
        if archivos is None:
            return f"No disponible ({self.netclient.GetLastErrorMessage()})"
        if not archivos:
            return f"Sin grabaciones guardadas en el canal {canal}"
        mas_vieja = min(i for i, _f in archivos)
        return (f"Guarda {(ref - mas_vieja).days} día(s) de grabación (canal {canal}, "
                f"desde {mas_vieja:%Y-%m-%d})")

    def estado_camaras(self, total=0, analogicos=None, ip_con_camara=()):
        """'Canal N: CONNECTED' una línea por canal, como _leer_info_extra.
        Si el firmware no tiene getCameraState (visto real 02/11/2026,
        XVR5116HS-I3 de 2022), se deduce de la pérdida de video: los canales
        en VideoLoss no tienen cámara o está desconectada."""
        params, _err = self._rpc_web(0, "LogicDeviceManager.getCameraState",
                                     {"uniqueChannels": [-1]})
        estados = (params or {}).get("states") or []
        lineas = []
        for e in estados:
            if isinstance(e, dict) and isinstance(e.get("channel"), int):
                estado = str(e.get("connectionState") or "UNKNOWN").upper()
                lineas.append(f"Canal {e['channel'] + 1}: {estado}")
        if lineas or not total:
            return "\n".join(lineas) or None
        texto = self.netclient._get("eventManager", {"action": "getEventIndexes",
                                                     "code": "VideoLoss"})
        # Sin canales en pérdida de video el equipo contesta "Error: No Events"
        # (visto real 02/11/2026): ninguno perdido.
        if texto is None and not re.search(r"not support|no events", self.netclient.error, re.I):
            return None
        perdidos = {int(n) + 1 for n in re.findall(r"channels\[\d+\]=(\d+)", texto or "")}

        def estado(c):
            # Canales IP sin cámara agregada: no hay nada que grabar.
            if analogicos is not None and c > analogicos and c not in ip_con_camara:
                return "EMPTY"
            return "UNCONNECT" if c in perdidos else "CONNECTED"
        return "\n".join(f"Canal {c}: {estado(c)}" for c in range(1, total + 1))


def _completar_auditoria_web(res, ip, puerto, usuario, password, serial, capturar=False):
    """Agrega al resultado de la auditoría web (comprobar_dahua_http) lo que
    normalmente da el NetSDK: cámaras, discos, grabación, días guardados,
    red, servicios e imágenes. No pisa lo que ya venga."""
    web = _AuditorWeb(ip, puerto, usuario, password)
    cortadas = []  # lecturas que no llegaron porque se cortó la conexión

    def poner(clave, funcion, *args):
        incompleta = clave == "grabacion_estado" and 0 < _no_revisados(res.get(clave)) < 999
        if res.get(clave) != "N/D" and not _dato_falta(res.get(clave)) and not incompleta \
                and "sin respuesta por la web" not in str(res.get(clave)):
            return
        cortadas.append((clave, funcion, args))
        try:
            valor = funcion(*args)
        except Exception as e:
            log.debug("Lectura web de %s falló", clave, exc_info=True)
            valor = f"No disponible ({e})"
        if incompleta and _no_revisados(valor) >= _no_revisados(res.get(clave)):
            return  # la nueva no es mejor: se queda la que había
        if valor not in (None, ""):
            res[clave] = valor

    print("    [i] Completando por la web: cámaras, discos, grabación, red y servicios...")
    canales_tipo = None
    try:
        camaras_ip, canales_tipo = web._leer_camaras_ip(0)
        for clave, valor in (("camaras_ip", camaras_ip), ("canales_tipo", canales_tipo)):
            if _dato_falta(res.get(clave)):
                res[clave] = valor
    except Exception:
        log.debug("Cámaras IP por la web", exc_info=True)
    poner("titulos_canal", web._leer_titulos_canal, 0)
    desglose = str(canales_tipo or "").split(";")[0]
    total = (sum(int(n) for n in re.findall(r"(\d+) (?:analógicos|IP)\b", desglose))
             or len(re.findall(r"Canal \d+:", str(res.get("titulos_canal") or ""))))
    m = re.search(r"(\d+) analógicos", desglose)
    ip_con_camara = {int(c) for c in re.findall(r"^Canal (\d+)", str(res.get("camaras_ip") or ""), re.M)}
    poner("estado_camaras", web.estado_camaras, total, int(m.group(1)) if m else None,
          ip_con_camara)
    estado = res.get("estado_camaras")
    canales = len(re.findall(r"Canal \d+:", str(estado or ""))) or total
    if canales:
        res.setdefault("num_canales", canales)
        res["num_canales_txt"] = f"{canales} ({canales_tipo})" if canales_tipo else str(canales)
    poner("resolucion_canal", web._leer_resolucion_canal, 0, res.get("num_canales") or total)
    poner("usuarios_onvif", _leer_usuarios_onvif_soap, ip, puerto, usuario, password)
    poner("almacenamiento", web._leer_almacenamiento_via_rpc, 0, "por la web")
    poner("grabacion_estado", web._leer_estado_grabacion, 0, res.get("num_canales") or 0,
          estado, res.get("hora_equipo"))
    poner("retencion", web._leer_retencion, 0, res.get("num_canales") or 0, estado,
          res.get("hora_equipo"))
    poner("red_estado", web._leer_config_red, 0)
    poner("ntp_estado", web._leer_config_ntp, 0)
    poner("access_filter", web._leer_access_filter, 0)
    poner("onvif_login_check", web._leer_onvif_login_check, 0)
    poner("sshd_estado", web._leer_sshd_config, 0)
    poner("telnet_estado", web._leer_telnet_config, 0)
    poner("upnp_estado", web._leer_upnp_config, 0)
    poner("snmp_estado", web._leer_snmp_config, 0)
    poner("multicast_estado", web._leer_multicast_config, 0)
    poner("p2p_clasico_estado", web._leer_estado_p2p_clasico, 0)
    poner("paas_estado", web._leer_estado_paas, 0)
    poner("recuperacion_clave", web._leer_recuperacion_clave, 0)
    poner("audio_grabacion", web._leer_audio_grabacion, 0)
    poner("marca_agua", web._leer_marca_agua, 0)
    poner("bloqueo_login_estado", web._leer_politica_bloqueo_login, 0)
    poner("registro_plataformas", web._leer_registro_plataformas, 0)
    poner("mantenimiento_estado", web._leer_mantenimiento, 0)
    if getattr(web, "_nombre_maquina", None):
        res.setdefault("nombre_equipo", web._nombre_maquina)
    if getattr(web, "_mac_red", None):
        res.setdefault("mac", web._mac_red)
    if not res.get("ddns_estado"):
        try:
            ddns, ip_pub, fuente = web._leer_ip_publica_equipo(0)
            res["ddns_estado"] = ddns
            if ip_pub:
                res["_ip_publica_equipo"], res["_fuente_ip_equipo"] = ip_pub, fuente
        except Exception:
            log.debug("DDNS por la web", exc_info=True)
    if not res.get("ubicacion_equipo") and not res.get("coordenadas_equipo"):
        try:
            ubic, coords = web._leer_ubicacion(0)
            if ubic:
                res["ubicacion_equipo"] = ubic
            if coords:
                res["coordenadas_equipo"] = coords
        except Exception:
            log.debug("Ubicación por la web", exc_info=True)
    poner("hora_camaras_estado", lambda: web._leer_sincronizacion_hora_camaras(0)[0])
    # Segunda pasada por lo que se perdió en un corte del túnel.
    repetir = [(c, f, a) for c, f, a in cortadas
               if "sin respuesta por la web" in str(res.get(c) or "")]
    if repetir:
        print(f"    [i] Se cortó la conexión con el equipo; reintento {len(repetir)} lectura(s)...")
        time.sleep(5)
        web.netclient._caido = False
        for clave, funcion, args in repetir:
            poner(clave, funcion, *args)
    if capturar and not res.get("capturas"):
        print("    [i] Imágenes de las cámaras por la web...")
        capturas = _capturar_imagenes_http(ip, (puerto,), usuario, password,
                                           res.get("num_canales") or 0, estado, serial)
        res["capturas"] = capturas
        res["revision_imagenes"] = revisar_capturas(capturas) if capturas else (
            "No aplica: ninguna cámara conectada" if _ninguna_camara_conectada(estado)
            else "Ninguna imagen: el equipo no las entregó por la web")
    return res


def _auditar_por_tunel_web(exe, serial, usuario, password, perfil, espera=40.0,
                           capturar=False):
    """Plan B cuando el túnel abre pero el login NetSDK no pasa por él (visto
    real 01/11/2026, 3C0000CPAZ00003: por el 37777 no responde, por el 80 sí):
    se audita por la web del equipo (HTTP/CGI, como la opción 1) a través de un
    túnel al puerto HTTP. Trae menos datos que el NetSDK, pero da informe."""
    import tempfile
    puerto_http = _puertos_web_nube(serial).get("httpport") or 80
    puerto_local = _puerto_libre_local()
    log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_webaud_{puerto_local}.log")
    print(f"[i] Pruebo auditar por la web del equipo (túnel al puerto {puerto_http})...")
    time.sleep(3)  # que el equipo libere el canal del túnel anterior
    proc, log_f = _lanzar_dhfwd(exe, serial, usuario, password, puerto_local, perfil, log_path,
                                puerto_http, sin_auth=(serial, perfil) in _CANAL_SIN_AUTH)
    try:
        limite = time.monotonic() + espera
        listo = False
        while time.monotonic() < limite and proc.poll() is None:
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    listo = "listening on" in f.read().lower()
            except OSError:
                listo = False
            if listo:
                break
            time.sleep(0.5)
        if not listo:
            print("[i] El túnel a la web tampoco abrió.")
            return None
        time.sleep(1.0)
        res = comprobar_dahua_http("127.0.0.1", puerto_local, usuario, password)
        if res:
            # Lo que por el SDK sale del registro y de la config, acá por la web.
            print("    [i] Leyendo registro de eventos y destinos de envío por la web...")
            texto_u = str(res.get("usuarios_detalle") or "")
            nombres = re.findall(r"^\s*(\S+) \(", texto_u, re.M)
            res["_evidencia_log"] = _leer_log_http("127.0.0.1", puerto_local, usuario, password)
            res["eventos_log"], _altas = _analizar_log_http(res["_evidencia_log"], nombres)
            _completar_auditoria_web(res, "127.0.0.1", puerto_local, usuario, password, serial,
                                     capturar)
            res["salidas_datos"], _ = _resumir_salidas(
                _config_http("127.0.0.1", puerto_local, usuario, password, "Email"),
                _config_http("127.0.0.1", puerto_local, usuario, password, "NAS"),
                _config_http("127.0.0.1", puerto_local, usuario, password, "Network"),
                res.get("upnp_estado"))
            res["destino"] = f"P2P [{serial}]"
            res["ip_lan"] = "Remota P2P"
            res["ip_wan"] = serial
            nube = "Dolink/DMSS" if perfil == "dmss" else "easy4ip/SmartPSS"
            res["metodo"] = (f"HTTP/CGI por túnel P2P (nube {nube}); el NetSDK no respondió por "
                             f"el túnel, así que los datos se leyeron por la web del equipo")
            if (serial, perfil) in _CANAL_SIN_AUTH:
                res["p2p_sin_auth"] = ("SÍ: el equipo acepta el túnel P2P sin contraseña (con "
                                       "solo el número de serie se llega a sus puertos)")
        return res
    finally:
        _matar(proc)
        try:
            log_f.close()
        except Exception:
            pass


_ESPERA_DATOS_TUNEL = 20.0   # segundos mínimos para que conteste algo por el túnel


def _pide_clave_dhfwd(low):
    """¿La salida de dh-fwd (en minúsculas) dice que el equipo pide contraseña?
    «403» solo como código («403 forbidden», «code=403»): suelto podría ser
    parte de un puerto o de un número de serie."""
    return (any(p in low for p in ("requires authentication", "devpwd", "invalidsalt",
                                   "invaliddigest", "unauthorized", "403 forbidden"))
            or "code=403" in low)


def _contesta_por_tunel(puerto_local, protocolo, espera=8.0):
    """¿Llega algo del equipo por el túnel? Se le pide la página de inicio de
    su web (GET /) o las opciones de su RTSP (OPTIONS), que contestan sin
    contraseña y no cambian nada. True si contesta como HTTP/RTSP, False si no."""
    if protocolo == "rtsp":
        pedido = (f"OPTIONS rtsp://127.0.0.1:{puerto_local}/ RTSP/1.0\r\n"
                  "CSeq: 1\r\n\r\n").encode()
        esperado = b"RTSP/"
    else:
        pedido = b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"
        esperado = b"HTTP/"
    try:
        with socket.create_connection(("127.0.0.1", puerto_local), timeout=espera) as s:
            s.settimeout(espera)
            s.sendall(pedido)
            datos = s.recv(64)
    except OSError:
        return False
    return datos.startswith(esperado)


_PAUSA_REINTENTO_P2P = 5.0   # tras cerrar un túnel el equipo queda ocupado unos segundos


def _p2p_acepta_sin_clave(exe, serial, perfil, puerto_remoto=37777, espera=30.0,
                          puertos=None, intentos=2, extra=None):
    """Como _p2p_acepta_sin_clave_una_vez, pero si queda sin veredicto (None) se
    repite sola hasta 'intentos' veces en total (pedido 11/12/2026: visto real
    ese día, dh-fwd se quedó parado al arrancar y la misma cámara dio VULNERABLE
    al repetir). Un «SÍ» o un «No» no se repiten."""
    if puertos is None:
        puertos = _puertos_web_nube(serial)
    for n in range(max(1, intentos)):
        if n:
            log.info("Prueba de túnel sin clave de %s sin veredicto: se repite (%d de %d)",
                     serial, n + 1, intentos)
            time.sleep(_PAUSA_REINTENTO_P2P)
        if extra is not None:
            extra.clear()
        r = _p2p_acepta_sin_clave_una_vez(exe, serial, perfil, puerto_remoto, espera, puertos,
                                          extra=extra)
        if r is not None:
            return r
    return None


def _p2p_acepta_sin_clave_una_vez(exe, serial, perfil, puerto_remoto=37777, espera=30.0,
                                  puertos=None, extra=None):
    """¿El equipo deja abrir el túnel P2P sin su contraseña? En firmwares
    viejos, con solo el número de serie cualquiera llega a sus puertos por la
    nube de Dahua (lo que aprovecha p2pwn); los nuevos contestan "p2p-channel
    requires authentication" (visto real 31/10/2026). Solo se abre el túnel y
    se cierra: no se entra al equipo.

    «Listening on» solo dice que dh-fwd abrió el puerto en este PC: si el
    equipo no contesta al p2p-channel, dh-fwd sigue igual por relay (visto
    real 11/12/2026). Por eso, para dar VULNERABLE, por el mismo túnel se pide
    la página de inicio de su web y las opciones de su RTSP (sin contraseña,
    sin cambiar nada): si alguno contesta, pasan datos sin contraseña. Si no
    contesta ninguno, None (sin veredicto). 'puertos': los de la nube
    (_puertos_web_nube); si falta, se consultan.

    extra: un dict para hacer, por ESTE MISMO túnel y solo si da VULNERABLE, el
    resto de pruebas sin contraseña (video, Telnet, lo que da su web) y sacar su
    IP pública ({"rtsp", "telnet", "web", "ip_publica"}). Pedido 11/12/2026: antes
    eran 4-6 túneles por equipo y, con pruebas seguidas, los equipos vulnerables
    acababan contestando 403 (los cuatro en el mismo segundo, visto real)."""
    import shutil
    import tempfile
    if puertos is None:
        puertos = _puertos_web_nube(serial)
    pruebas = [("http", int(puertos.get("httpport") or 80)),
               ("rtsp", int(puertos.get("rtspport") or 554))]
    remotos = [int(puerto_remoto)] + [p for _n, p in pruebas if p != int(puerto_remoto)]
    if extra is not None and 23 not in remotos:
        remotos.append(23)
    locales = [_puerto_libre_local() for _ in remotos]
    local_de = dict(zip(remotos, locales))
    log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_sinclave_{locales[0]}.log")
    cmd = [exe, serial, "--app", perfil, "--type", "0",
           "--port", f"{','.join(map(str, locales))}:{','.join(map(str, remotos))}", "-y"]
    trabajo = _carpeta_trabajo_dhfwd()
    propia = None
    if extra is not None:
        # dh-fwd -d escribe la IP del equipo en el dh-fwd.log de su carpeta de trabajo:
        # una propia por túnel, para no mezclar equipos revisados a la vez.
        cmd.append("-d")
        try:
            propia = tempfile.mkdtemp(prefix="dh_ip_", dir=trabajo or None)
            trabajo = propia
        except OSError:
            propia = None
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    entorno = {k: v for k, v in os.environ.items() if k != "DH_FWD_PW"}
    log_f = open(log_path, "w", encoding="utf-8", errors="ignore")
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log_f,
                            stderr=subprocess.STDOUT, env=entorno,
                            creationflags=flags, cwd=trabajo)
    try:
        limite = time.monotonic() + espera
        escucha = False
        while time.monotonic() < limite:
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    low = f.read().lower()
            except OSError:
                low = ""
            if _pide_clave_dhfwd(low):
                return "No: el equipo exige su contraseña para abrir el túnel P2P"
            if "listening on" in low:
                escucha = True
                break
            if proc.poll() is not None:
                break
            time.sleep(0.5)
        if escucha:
            # Hasta el final del plazo (y al menos _ESPERA_DATOS_TUNEL): por
            # relay el primer pedido puede tardar o perderse.
            limite = max(limite, time.monotonic() + _ESPERA_DATOS_TUNEL)
            while time.monotonic() < limite and proc.poll() is None:
                try:
                    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                        if _pide_clave_dhfwd(f.read().lower()):
                            return "No: el equipo exige su contraseña para abrir el túnel P2P"
                except OSError:
                    pass
                for protocolo, puerto in pruebas:
                    if _contesta_por_tunel(local_de[puerto], protocolo):
                        if extra is not None:
                            _pruebas_en_el_tunel(serial, local_de, puertos, extra)
                        if protocolo == "http":
                            return ("SÍ: el equipo acepta el túnel P2P sin contraseña (con solo "
                                    "el número de serie se llega a sus puertos; contestó su web "
                                    "por el túnel)")
                        return ("SÍ: el equipo acepta el túnel P2P sin contraseña (con solo "
                                "el número de serie se llega a sus puertos; contestó su RTSP "
                                "por el túnel)")
                time.sleep(1.0)
            log.info("Túnel sin clave de %s abierto pero sin respuesta de su web ni de su RTSP: "
                     "sin veredicto; log en %s", serial, log_path)
            return None
        log.info("Prueba de túnel sin clave de %s sin veredicto; log en %s", serial, log_path)
        return None
    finally:
        _matar(proc)
        try:
            log_f.close()
        except Exception:
            pass
        if propia:
            try:
                with open(os.path.join(propia, "dh-fwd.log"), "r", encoding="utf-8",
                          errors="ignore") as f:
                    ip, _confirmada = _ip_de_log_dhfwd(f.read())
                if ip:
                    extra["ip_publica"] = ip
            except OSError:
                pass
            shutil.rmtree(propia, ignore_errors=True)


_PAUSA_REPETIR_EN_TUNEL = 2.0


def _pruebas_en_el_tunel(serial, local_de, puertos, extra):
    """Con el túnel sin contraseña ya abierto y con datos: video (DESCRIBE anónimo),
    Telnet (solo leer) y lo que da su web, cada uno repetido una vez si no contesta.
    Nada de esto prueba contraseñas ni cambia nada."""
    rtsp = local_de.get(int(puertos.get("rtspport") or 554))
    http = local_de.get(int(puertos.get("httpport") or 80))
    telnet = local_de.get(23)
    for n in range(2 if rtsp else 0):
        if n:
            time.sleep(_PAUSA_REPETIR_EN_TUNEL)
        extra["rtsp"] = _verificar_rtsp_sin_auth("127.0.0.1", rtsp, timeout=10.0)
        if _rtsp_con_veredicto(extra["rtsp"]):
            break
    for n in range(2 if telnet else 0):
        if n:
            time.sleep(_PAUSA_REPETIR_EN_TUNEL)
        extra["telnet"] = _telnet_responde(telnet)
        if extra["telnet"] in ("ABIERTO", "cerrado"):
            break
    if http:
        try:
            extra["web"] = _datos_web_sin_clave(http)
        except Exception as ex:
            log.info("Datos web sin clave de %s: %s", serial, ex)
            extra["web"] = {}


def _p2pwn_auditoria_ip(res, silencioso=False):
    """En una auditoría por IP: si el equipo tiene el P2P (clásico o Dolink)
    habilitado y está en la nube, ¿abre el túnel sin contraseña? Rellena
    res['p2p_sin_auth'] igual que la auditoría por serial."""
    serial = str(res.get("serial") or "").strip()
    if res.get("p2p_sin_auth") or not _RE_SERIAL.fullmatch(serial.upper()):
        return
    clasico = "Habilitado" in str(res.get("p2p_clasico_estado") or "")
    paas = "Habilitado" in str(res.get("paas_estado") or "")
    if not (clasico or paas):
        return
    exe = _ruta_dhfwd()
    if not exe:
        return
    nube = estado_nube_p2p(serial)
    if nube.get("estado") == "en_linea":
        perfil = "smartpss"
    elif paas:
        perfil = "dmss"
    else:
        return  # P2P clásico activo pero la nube no lo ve: no hay túnel que probar
    if not silencioso:
        print("[i] El equipo tiene P2P activo: compruebo si acepta el túnel sin contraseña "
              "(p2pwn)...")
    # Puerto interno del equipo (el de la nube); el de la IP puede ser un NAT.
    puerto = (nube.get("puertos") or {}).get("privport") or 37777
    res["p2p_sin_auth"] = _p2p_acepta_sin_clave(exe, serial, perfil, int(puerto),
                                                puertos=nube.get("puertos") or None)
    if res["p2p_sin_auth"] and not silencioso:
        print(f"    {res['p2p_sin_auth']}")


def _por_tunel_sin_clave(exe, serial, perfil, puerto_remoto, accion, espera=30.0,
                        ip_publica=None):
    """Abre un túnel P2P sin contraseña a 'puerto_remoto' y, en cuanto escucha,
    llama a accion(puerto_local); devuelve lo que devuelva (None si el túnel no
    abre). Solo para equipos que ya dieron VULNERABLE a p2pwn.
    ip_publica: un dict en el que dejar {"ip", "confirmada"} con la IP pública del
    equipo (pedido 11/12/2026). dh-fwd -d la escribe en el dh-fwd.log de su carpeta
    de trabajo; aquí una propia por túnel, para no mezclar equipos revisados a la vez."""
    import shutil
    import tempfile
    puerto_local = _puerto_libre_local()
    log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_extra_{puerto_local}.log")
    cmd = [exe, serial, "--app", perfil, "--type", "0",
           "--port", f"{puerto_local}:{puerto_remoto}", "-y"]
    trabajo = _carpeta_trabajo_dhfwd()
    propia = None
    if ip_publica is not None:
        cmd.append("-d")
        try:
            propia = tempfile.mkdtemp(prefix="dh_ip_", dir=trabajo or None)
            trabajo = propia
        except OSError:
            propia = None
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    entorno = {k: v for k, v in os.environ.items() if k != "DH_FWD_PW"}
    log_f = open(log_path, "w", encoding="utf-8", errors="ignore")
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log_f,
                            stderr=subprocess.STDOUT, env=entorno,
                            creationflags=flags, cwd=trabajo)
    try:
        limite = time.monotonic() + espera
        while time.monotonic() < limite and proc.poll() is None:
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    if "listening on" in f.read().lower():
                        return accion(puerto_local)
            except OSError:
                pass
            time.sleep(0.5)
        log.info("Túnel sin clave de %s al puerto %s no abrió; log en %s",
                 serial, puerto_remoto, log_path)
        return None
    finally:
        _matar(proc)
        try:
            log_f.close()
        except Exception:
            pass
        if propia:
            try:
                with open(os.path.join(propia, "dh-fwd.log"), "r", encoding="utf-8",
                          errors="ignore") as f:
                    ip, confirmada = _ip_de_log_dhfwd(f.read())
                if ip:
                    ip_publica.update(ip=ip, confirmada=confirmada)
            except OSError:
                pass
            shutil.rmtree(propia, ignore_errors=True)


def _telnet_responde(puerto_local, espera=10.0):
    """¿Contesta un servicio en el puerto 23 del equipo (por el túnel)? Telnet
    habla primero (negociación IAC 0xFF o 'login:'); solo se lee, no se escribe."""
    try:
        with socket.create_connection(("127.0.0.1", puerto_local), timeout=espera) as s:
            s.settimeout(espera)
            datos = s.recv(256)
    except socket.timeout:
        return None
    except OSError:
        return "cerrado"
    if not datos:
        return "cerrado"
    return "ABIERTO"


def _rtsp_con_veredicto(texto):
    """¿Dice algo la prueba RTSP? «SIN PEDIR CREDENCIALES» (video sin clave) o un 401
    (pide contraseña). Lo mismo que lee comprobar_seriales_nube."""
    texto = str(texto or "")
    return "SIN PEDIR CREDENCIALES" in texto or "401" in texto


def _servicios_sin_clave(exe, serial, perfil, puerto_rtsp=None):
    """Para un equipo VULNERABLE a p2pwn: ¿da el video RTSP sin contraseña y
    tiene Telnet abierto? Un DESCRIBE anónimo y una lectura del puerto 23; no
    se prueba ninguna contraseña. Devuelve {'rtsp': texto|None, 'telnet': ...}."""
    puerto_rtsp = int(puerto_rtsp or 554)
    rtsp = None
    for n in range(2):
        # Sin veredicto (ni video ni 401) se repite una vez: visto real 11/12/2026, el
        # túnel abrió en directo pero el RTSP no contestó en 10 s; por la mañana, 401.
        if n:
            log.info("Video sin clave de %s sin veredicto: se repite", serial)
            time.sleep(_PAUSA_REINTENTO_P2P)
        rtsp = _por_tunel_sin_clave(
            exe, serial, perfil, puerto_rtsp,
            lambda pl: _verificar_rtsp_sin_auth("127.0.0.1", pl, timeout=10.0))
        if _rtsp_con_veredicto(rtsp):
            break
    telnet = None
    for n in range(2):
        # Igual con Telnet (visto real 11/12/2026: un equipo quedó «sin veredicto» en
        # Telnet con el túnel abierto en directo).
        if n:
            log.info("Telnet de %s sin veredicto: se repite", serial)
            time.sleep(_PAUSA_REINTENTO_P2P)
        telnet = _por_tunel_sin_clave(exe, serial, perfil, 23, _telnet_responde)
        if telnet in ("ABIERTO", "cerrado"):
            break
    return {"rtsp": rtsp, "telnet": telnet}


# Lo que la web de muchos equipos Dahua entrega SIN contraseña (visto real 11/12/2026
# en una cámara de 2016 por el túnel P2P sin clave: modelo, firmware con su fecha,
# serie, IP interna y MAC; la hora, por ONVIF). Solo lecturas (GET y el primer paso
# del login, que es un reto y no prueba contraseña). Los equipos nuevos piden
# contraseña para todo esto y no dan nada.
_MAGICBOX_SIN_CLAVE = (("modelo", "getDeviceType", "type"),
                       ("firmware", "getSoftwareVersion", "version"),
                       ("serie_web", "getSerialNo", "sn"),
                       ("fabricante", "getVendor", "vendor"))
_ONVIF_HORA = ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope '
               'xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
               'xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><s:Body>'
               '<tds:GetSystemDateAndTime/></s:Body></s:Envelope>')


def _http_por_tunel(puerto_local, ruta, datos=None, cabeceras=None, timeout=10.0, intentos=2):
    """(código, cuerpo) de una petición a la web del equipo por el túnel; (None, b"")
    si no contesta. Un error HTTP (401...) devuelve su código."""
    import urllib.error
    import urllib.request
    for n in range(intentos):
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{puerto_local}{ruta}", data=datos,
                                         headers=cabeceras or {})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read(65536)
        except urllib.error.HTTPError as e:
            return e.code, b""
        except Exception:
            if n + 1 < intentos:
                time.sleep(1.0)
    return None, b""


def _firmware_de_version(texto):
    """'version=2.460.0000.2.R,build:2016-12-16' -> '2.460.0000.2.R (build 2016-12-16)',
    con la fecha en la forma que entiende _fecha_build (para fechar las CVE)."""
    texto = str(texto or "").strip()
    m = re.match(r"([^,\s]+)\s*,?\s*(?:build|build date)\s*[:=]?\s*(\d{4})-(\d{1,2})-(\d{1,2})",
                 texto, re.I)
    if m:
        return f"{m.group(1)} (build {m.group(2)}-{int(m.group(3)):02d}-{int(m.group(4)):02d})"
    return texto


def _desfase_onvif(cuerpo, ahora=None):
    """Segundos que el reloj del equipo va por delante (+) o por detrás (-) según su
    UTCDateTime de ONVIF; None si no se entiende."""
    texto = cuerpo.decode("utf-8", "ignore") if isinstance(cuerpo, bytes) else str(cuerpo)
    m = re.search(r"UTCDateTime>(.*?)</[\w:]*UTCDateTime", texto, re.S)
    if not m:
        return None

    def _num(nombre):
        v = re.search(rf"<[\w:]*{nombre}>\s*(\d+)\s*<", m.group(1))
        return int(v.group(1)) if v else None
    partes = [_num(n) for n in ("Year", "Month", "Day", "Hour", "Minute", "Second")]
    if None in partes:
        return None
    try:
        equipo = datetime(*partes, tzinfo=timezone.utc)
    except ValueError:
        return None
    ahora = ahora or datetime.now(timezone.utc)
    return int(round((equipo - ahora).total_seconds()))


_DESFASE_HORA_AVISO = 120   # s; menos que eso no cambia nada en una prueba


def _texto_desfase(segundos):
    """'Reloj del equipo 5 min adelantado ...' para el aviso y el informe."""
    minutos = abs(segundos) / 60
    cuanto = f"{minutos:.0f} min" if minutos < 120 else f"{minutos / 60:.1f} h"
    return (f"Reloj del equipo {cuanto} {'adelantado' if segundos > 0 else 'atrasado'}: "
            f"la hora de sus grabaciones no es la real")


def _lista_datos_web(web):
    """'modelo, firmware, número de serie, IP interna y MAC' según lo que dio."""
    nombres = [n for c, n in (("modelo", "modelo"), ("firmware", "firmware"),
                              ("serie_web", "número de serie"), ("ip_interna", "IP interna"),
                              ("mac", "MAC")) if web.get(c)]
    if not nombres:
        return "su identidad"
    return nombres[0] if len(nombres) == 1 else ", ".join(nombres[:-1]) + " y " + nombres[-1]


def _datos_web_sin_clave(puerto_local, timeout=10.0):
    """Lo que la web del equipo (por el túnel) entrega sin contraseña. Devuelve un
    dict con lo que haya: modelo, firmware, serie_web, fabricante, clase, ip_interna,
    mac, puerto_web_externo, desfase_hora (s) e info_sin_clave (True si contestó
    alguna consulta de identidad sin pedir contraseña)."""
    datos = {}
    for clave, accion, campo in _MAGICBOX_SIN_CLAVE:
        codigo, cuerpo = _http_por_tunel(puerto_local, f"/cgi-bin/magicBox.cgi?action={accion}",
                                         timeout=timeout)
        if codigo != 200:
            continue
        m = re.search(rf"^\s*{campo}\s*=\s*(.+?)\s*$", cuerpo.decode("utf-8", "ignore"), re.M)
        if m and m.group(1):
            datos[clave] = m.group(1)
    if datos:
        datos["info_sin_clave"] = True
    if datos.get("firmware"):
        datos["firmware"] = _firmware_de_version(datos["firmware"])
    codigo, cuerpo = _http_por_tunel(puerto_local, "/web_caps/webCapsConfig", timeout=timeout)
    if codigo == 200:
        try:
            caps = json.loads(cuerpo.decode("utf-8", "ignore"))
        except ValueError:
            caps = {}
        if isinstance(caps, dict):
            datos.setdefault("modelo", str(caps.get("deviceType") or "").strip() or None)
            if caps.get("deviceClass"):
                datos["clase"] = str(caps["deviceClass"])
            ip = str((caps.get("eth0") or {}).get("IPAddress") or "").strip()
            if ip:
                datos["ip_interna"] = ip
            web = caps.get("HttpPort") or {}
            if web.get("OuterPort") and web.get("OuterPort") != web.get("InnerPort"):
                datos["puerto_web_externo"] = web["OuterPort"]
            if caps.get("deviceType") or ip:
                datos["info_sin_clave"] = True
        if not datos.get("modelo"):
            datos.pop("modelo", None)
    reto = json.dumps({"method": "global.login", "params": {
        "userName": "admin", "password": "", "clientType": "Web3.0", "loginType": "Direct"},
        "id": 1}).encode()
    codigo, cuerpo = _http_por_tunel(puerto_local, "/RPC2_Login", reto,
                                     {"Content-Type": "application/json"}, timeout=timeout)
    if codigo == 200:
        try:
            params = json.loads(cuerpo.decode("utf-8", "ignore")).get("params") or {}
        except (ValueError, AttributeError):
            params = {}
        mac = str(params.get("mac") or "").strip().upper()
        if re.fullmatch(r"[0-9A-F]{12}", mac):
            datos["mac"] = ":".join(mac[i:i + 2] for i in range(0, 12, 2))
    codigo, cuerpo = _http_por_tunel(puerto_local, "/onvif/device_service", _ONVIF_HORA.encode(),
                                     {"Content-Type": "application/soap+xml"}, timeout=timeout)
    if codigo == 200:
        desfase = _desfase_onvif(cuerpo)
        if desfase is not None:
            datos["desfase_hora"] = desfase
    return {k: v for k, v in datos.items() if v not in (None, "")}


def _capturas_por_tunel_web(exe, serial, usuario, password, perfil, res, espera=35.0):
    """Imágenes por la web del equipo (snapshot.cgi) a través de un túnel corto
    de dh-fwd al puerto HTTP, para cuando por NetSDK no salió ninguna."""
    import tempfile
    puerto_http = _puertos_web_nube(serial).get("httpport") or 80
    puerto_local = _puerto_libre_local()
    log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_web_{puerto_local}.log")
    print(f"[i] Sin imágenes por NetSDK; pruebo por la web del equipo (túnel al puerto "
          f"{puerto_http})...")
    proc, log_f = _lanzar_dhfwd(exe, serial, usuario, password, puerto_local, perfil, log_path,
                                puerto_http)
    try:
        limite = time.monotonic() + espera
        listo = False
        while time.monotonic() < limite and proc.poll() is None:
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    listo = "listening on" in f.read().lower()
            except OSError:
                listo = False
            if listo:
                break
            time.sleep(0.5)
        if not listo:
            print("[i] El túnel a la web no abrió; el informe queda sin imágenes.")
            return {}
        time.sleep(1.0)
        capturas = _capturar_imagenes_http("127.0.0.1", (puerto_local,), usuario, password,
                                           res.get("num_canales"), res.get("estado_camaras"),
                                           res.get("serial") or serial, timeout=20.0)
        if not capturas:
            print("[i] La web del equipo tampoco entregó imágenes.")
        return capturas
    finally:
        _matar(proc)
        try:
            log_f.close()
        except Exception:
            pass


def _ip_de_log_dhfwd(texto):
    """(ip, confirmada) del log de dh-fwd: 'locked deviceRemote endpoint to IP:p' es
    la IP desde la que el equipo contestó de verdad (confirmada); '(PubAddr' es la
    que el equipo declaró a su nube. (None, False) si no hay ninguna."""
    m = re.search(r"locked deviceRemote endpoint to (\d+\.\d+\.\d+\.\d+)", texto)
    if m and _ip_es_publica(m.group(1)):
        return m.group(1), True
    for ip in re.findall(r"(\d+\.\d+\.\d+\.\d+):\d+\s*\(PubAddr", texto):
        if _ip_es_publica(ip):
            return ip, False
    return None, False


def _marca_log_dhfwd():
    """(ruta, tamaño) del dh-fwd.log compartido antes de lanzar un túnel, para
    leer luego solo lo que escribió ese túnel."""
    carpeta = _carpeta_trabajo_dhfwd()
    if not carpeta:
        return None
    ruta = os.path.join(carpeta, "dh-fwd.log")
    try:
        return ruta, os.path.getsize(ruta)
    except OSError:
        return ruta, 0


def _texto_log_dhfwd_desde(marca):
    """Lo que dh-fwd añadió a su dh-fwd.log desde 'marca' (si se rotó, el nuevo
    entero). La versión actual de dh-fwd escribe ahí, y no en la salida del
    túnel, las líneas '(PubAddr)' y 'locked deviceRemote endpoint' (visto real
    13/11/2026, 4D0000DPAZ00004: el túnel conectó en directo desde 203.0.113.10 y
    el reporte puso N/D porque solo miraba la salida)."""
    if not marca:
        return ""
    ruta, desde = marca
    try:
        if os.path.getsize(ruta) < desde:
            desde = 0
        with open(ruta, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(desde)
            return f.read(2 * 1024 * 1024)
    except OSError:
        return ""


def _ip_de_log_compartido(marca):
    """(ip, confirmada) del tramo nuevo del dh-fwd.log. Ese log no dice de qué
    equipo es cada línea: si en el tramo aparece más de una IP pública (otro
    túnel a la vez, p. ej. el lote en paralelo) no se usa ninguna."""
    texto = _texto_log_dhfwd_desde(marca)
    if not texto:
        return None, False
    ips = {ip for ip in re.findall(r"locked deviceRemote endpoint to (\d+\.\d+\.\d+\.\d+)",
                                   texto) + re.findall(r"(\d+\.\d+\.\d+\.\d+):\d+\s*\(PubAddr",
                                                       texto)
           if _ip_es_publica(ip)}
    if len(ips) != 1:
        return None, False
    return _ip_de_log_dhfwd(texto)


def _ip_publica_dhfwd(exe, serial, usuario, password, espera=25.0):
    """IP pública del equipo con un túnel corto de dh-fwd por SU nube (DMSS o
    easy4ip), sin captura ni administrador: la saca del propio log de dh-fwd.
    Antes se usaba solo la sonda easy4ip, que en un equipo de DMSS puede contestar
    con OTRO registro del mismo número de serie (visto real 11/11/2026,
    9J0000JPAG00009: dio 198.51.100.30, de Vietnam, y la real era
    203.0.113.20). Devuelve (ip, confirmada, perfil) o (None, False, None)."""
    import tempfile
    if not exe:
        return None, False, None
    intentos = [(perfil, (serial, perfil) in _CANAL_SIN_AUTH)
                for perfil in _nube_del_serial(serial)]
    while intentos:
        perfil, sin_auth = intentos.pop(0)
        puerto_local = _puerto_libre_local()
        log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_ippub_{puerto_local}.log")
        proc = log_f = None
        ip, confirmada = None, False
        low = ""
        marca = _marca_log_dhfwd()
        try:
            proc, log_f = _lanzar_dhfwd(exe, serial, usuario, password, puerto_local, perfil,
                                        log_path, sin_auth=sin_auth)
            limite = time.monotonic() + espera
            while time.monotonic() < limite and proc.poll() is None:
                try:
                    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                        texto = f.read()
                except OSError:
                    texto = ""
                ip, confirmada = _ip_de_log_dhfwd(texto)
                if not confirmada:
                    ip2, conf2 = _ip_de_log_compartido(marca)
                    if ip2 and (conf2 or not ip):
                        ip, confirmada = ip2, conf2
                low = texto.lower() + _texto_log_dhfwd_desde(marca).lower()
                if confirmada or (ip and ("direct path" in low or "relay path" in low)):
                    break
                time.sleep(0.5)
        except Exception:
            log.debug("IP pública por dh-fwd", exc_info=True)
        finally:
            if proc is not None:
                _matar(proc)
            if log_f is not None:
                try:
                    log_f.close()
                except Exception:
                    pass
            try:
                os.remove(log_path)
            except OSError:
                pass
        if ip:
            log.info("IP pública de %s por dh-fwd (%s%s): %s (%s)", serial, perfil,
                     ", canal sin credenciales" if sin_auth else "", ip,
                     "confirmada" if confirmada else "declarada a la nube")
            return ip, confirmada, perfil
        # Firmware que no contesta el canal P2P con credenciales ("read device
        # response: i/o timeout") pero sí sin ellas, igual que en la auditoría
        # (visto real 13/11/2026, 4D0000DPAZ00004: la auditoría sacaba la IP y la
        # opción 13 no, porque aquí no se probaba sin credenciales).
        if not sin_auth and "read device response" in low:
            intentos.insert(0, (perfil, True))
        time.sleep(2)  # que el equipo libere el canal antes de la otra nube
    return None, False, None


def _ip_publica_por_captura(exe, serial, usuario, password, perfil, espera=35.0):
    """Último recurso para la IP pública (equipos solo-DMSS sin DDNS ni UPnP):
    con el túnel por la vía directa el equipo nos manda los paquetes desde su
    IP pública, así que se abre un túnel corto con la captura de paquetes de
    Windows (pktmon, solo UDP, solo cabeceras) y se mira de qué IP de internet
    llega el tráfico a los puertos de dh-fwd. Necesita permisos de
    administrador. Devuelve (ip o None, motivo si no se pudo)."""
    import shutil
    import tempfile
    try:
        es_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        es_admin = False
    if not es_admin:
        return None, "hace falta ejecutar el auditor como administrador para la captura"
    pktmon = shutil.which("pktmon")
    if not pktmon:
        return None, "esta versión de Windows no tiene pktmon"
    try:
        import psutil
    except ImportError:
        return None, "falta el paquete psutil"

    carpeta = tempfile.mkdtemp(prefix="dh_captura_")
    etl, txt = os.path.join(carpeta, "cap.etl"), os.path.join(carpeta, "cap.txt")
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0

    def pk(*args):
        return subprocess.run([pktmon, *args], capture_output=True, timeout=60, creationflags=flags)
    proc = log_f = None
    puertos, por_relay, conecto = set(), False, False
    try:
        pk("filter", "remove")
        pk("filter", "add", "dh_auditor_udp", "-t", "UDP")
        if pk("start", "--capture", "--comp", "nics", "--pkt-size", "64",
              "--file-name", etl).returncode != 0:
            return None, "pktmon no pudo iniciar la captura"
        puerto_local = _puerto_libre_local()
        log_path = os.path.join(carpeta, "dhfwd.log")
        proc, log_f = _lanzar_dhfwd(exe, serial, usuario, password, puerto_local, perfil, log_path)
        limite = time.monotonic() + espera
        while time.monotonic() < limite and proc.poll() is None:
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    low = f.read().lower()
            except OSError:
                low = ""
            try:
                puertos.update(c.laddr.port for c in _conexiones_udp(psutil.Process(proc.pid)))
            except Exception:
                pass
            if "direct path" in low or "relay path" in low:
                # dh-fwd 0.2 escribe "[phase 6] direct path" / "relay path" (antes
                # "direct path!" / "using relay path"): con el texto viejo no se
                # detectaba y se capturaban 35 s de tráfico con los servidores de la
                # nube (visto real 11/11/2026: dio 47.245.131.44 y 165.154.165.42)
                conecto = True
                por_relay = "relay path" in low and "direct path" not in low
                time.sleep(3)  # unos latidos del túnel ya armado
                try:
                    puertos.update(c.laddr.port for c in _conexiones_udp(psutil.Process(proc.pid)))
                except Exception:
                    pass
                break
            time.sleep(0.5)
    finally:
        if proc is not None:
            _matar(proc)
        if log_f is not None:
            try:
                log_f.close()
            except Exception:
                pass
        # Nunca dejar la captura de Windows andando.
        pk("stop")
        pk("filter", "remove")
    try:
        if por_relay:
            return None, "el túnel salió por relay (el equipo no habla directo con esta PC)"
        if not conecto:
            return None, "el túnel no llegó a conectar directo con el equipo"
        if not puertos:
            return None, "el túnel no llegó a abrirse"
        pk("etl2txt", etl, "-o", txt)
        with open(txt, "rb") as f:
            crudo = f.read()
        # pktmon escribe el texto en UTF-16 (con BOM) en Windows en castellano.
        codif = "utf-16" if crudo[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
        texto = crudo.decode(codif, errors="ignore").replace("\r", "").replace("\n", "")
        # Por Wi-Fi solo se decodifican los paquetes que salen (los que entran
        # quedan cifrados en la captura): alcanza, porque dh-fwd le manda al
        # equipo a su IP pública.
        conteo = {}
        for a, pa, b, pb in re.findall(r"(\d+\.\d+\.\d+\.\d+)\.(\d+) > (\d+\.\d+\.\d+\.\d+)\.(\d+):", texto):
            remoto = b if int(pa) in puertos else a if int(pb) in puertos else None
            if remoto and _ip_es_publica(remoto):
                conteo[remoto] = conteo.get(remoto, 0) + 1
        log.info("Captura del túnel de %s: puertos %s, IPs %s", serial, sorted(puertos), conteo)
        if not conteo:
            return None, "no se vio tráfico del equipo en la captura"
        # Por la vía directa el grueso del tráfico es con el propio equipo; los
        # servidores de la nube solo aparecen en el arranque.
        return max(conteo, key=conteo.get), None
    except Exception as e:
        log.debug("Análisis de la captura falló", exc_info=True)
        return None, f"no se pudo leer la captura ({e})"
    finally:
        shutil.rmtree(carpeta, ignore_errors=True)


def _lanzar_dhfwd(exe, serial, usuario, password, puerto_local, perfil, log_path,
                  puerto_remoto=37777, extra=(), sin_auth=False):
    """Lanza dh-fwd para abrir el túnel P2P (perfil 'dmss' = nube Dolink, o
    'smartpss' = easy4ip) y reenviar el NetSDK (puerto_remoto, normalmente 37777
    pero algunos equipos lo tienen cambiado) del equipo a
    127.0.0.1:puerto_local. La salida va a un archivo de log: entubar su barra
    de progreso interfiere con el proceso. La contraseña va por la variable de
    entorno DH_FWD_PW (no en los argumentos), para que NO aparezca en la línea
    de comandos del proceso — legible por otros procesos del mismo usuario/admin,
    por la auditoría de creación de procesos (Event 4688 / Sysmon) y por la
    telemetría de EDR. Requiere un dh-fwd que lea DH_FWD_PW (el binario de bin/,
    compilado con ese parche). El usuario no es secreto y va en --username.
    Devuelve (proc, archivo_log)."""
    if sin_auth:
        # Canal P2P sin credenciales (equipos viejos que no esperan autenticación
        # en el canal); el login NetSDK por el túnel sí usa la contraseña.
        cmd = [exe, serial, "--app", perfil, "--type", "0",
               "--port", f"{puerto_local}:{puerto_remoto}", "-y", *extra]
        entorno = {k: v for k, v in os.environ.items() if k != "DH_FWD_PW"}
    else:
        cmd = [exe, serial, "--app", perfil, "--username", usuario, "--type", "1",
               "--port", f"{puerto_local}:{puerto_remoto}", "-y", *extra]
        entorno = dict(os.environ)
        entorno["DH_FWD_PW"] = password
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    log = open(log_path, "w", encoding="utf-8", errors="ignore")
    # stdin cerrado: dh-fwd 0.2 pregunta "new release! ... do you want to update? (y/n)"
    # (no lo quita -y) y se quedaba esperando la respuesta: el túnel no abría nunca
    # (visto real 05/12/2026 con 1K0000KPAZ00010, al salir la v0.2.1). Sin entrada, sigue
    # sin actualizarse (el binario de bin/ es el de confianza: no debe cambiar solo).
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                            env=entorno, creationflags=flags, cwd=_carpeta_trabajo_dhfwd())
    return proc, log


# (serial, perfil) de equipos que solo abren el canal P2P sin credenciales.
_CANAL_SIN_AUTH = set()


# Motivo que devuelve conectar_p2p_por_tunel cuando el equipo rechaza el usuario o la
# contraseña: quien llama lo distingue de «No conectó» (ver es_motivo_credenciales) y
# puede volver a pedir la contraseña en vez de terminar sin más.
MOTIVO_CREDENCIALES = "Contraseña rechazada"


def es_motivo_credenciales(motivo):
    """¿El motivo de un fallo de conexión es usuario/contraseña rechazados?"""
    return str(motivo or "").strip().lower().startswith(MOTIVO_CREDENCIALES.lower())


def es_error_credenciales_dhfwd(mensaje):
    """¿El texto de dh-fwd es el rechazo de credenciales del equipo?

    Visto real 07/12/2026 (contraseña mal escrita, nube easy4ip): «Tunnel failed: device
    authentication failed: check credentials or salt (code=403 Forbidden)». Antes no se
    reconocía y se seguía con Dolink, el túnel heredado directo/relay y el login antiguo:
    casi un minuto para acabar en «No conectó».

    Solo da True con la mención de autenticación/credenciales Y el 403/Forbidden. Los
    fallos de red (timeouts, «Info field absent», randsalt, 404/not found, connection
    refused, offline...) y un 403 a secas no cuentan: ahí sí vale probar la otra nube."""
    low = str(mensaje or "").lower()
    if not low:
        return False
    menciona_auth = ("device authentication failed" in low
                     or "check credentials" in low)
    es_403 = re.search(r"\b403\b", low) is not None or "forbidden" in low
    return menciona_auth and es_403


def _intentar_dhfwd_una_vez(sdk_manager, exe, serial, usuario, password, perfil, espera_max,
                            puerto_remoto=37777, reintentar_si_relay=True, tcp_relay=False,
                            sin_auth=False):
    """Un intento con dh-fwd en un perfil. Devuelve:
      ("ok", dict)      auditoría conseguida
      ("cred", None)    el equipo rechazó usuario/contraseña (no reintentar)
      ("fail", motivo)  no abrió (p.ej. 404: el equipo no está en esa nube)."""
    import tempfile
    # Ya se vio en esta ejecución que el equipo solo abre el canal sin credenciales.
    if (serial, perfil) in _CANAL_SIN_AUTH:
        sin_auth = True
    puerto_local = _puerto_libre_local()
    log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_{perfil}_{puerto_local}.log")
    try:
        os.remove(log_path)
    except OSError:
        pass

    marca_log = _marca_log_dhfwd()
    proc, log = _lanzar_dhfwd(exe, serial, usuario, password, puerto_local, perfil,
                              log_path, puerto_remoto,
                              ("--tcp-relay",) if tcp_relay else (), sin_auth=sin_auth)

    # Patrones de rechazo de credenciales del EQUIPO (no reintentar: gasta
    # intentos y puede bloquear la cuenta). El 401/404 del cliente NO entra acá:
    # eso solo significa "equipo no está en esta nube" -> se prueba la otra.
    patrones_cred = ("devpwd", "invaliddigest", "invalidsalt",
                     "wrong password", "password error", "access denied")
    listo = False
    es_cred = False
    t0 = time.time()
    while time.time() - t0 < espera_max:
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                low = f.read().lower()
        except OSError:
            low = ""
        if "listening on" in low:
            listo = True
            break
        if any(p in low for p in patrones_cred) or es_error_credenciales_dhfwd(low):
            es_cred = True
            break
        if proc.poll() is not None:
            break
        time.sleep(0.5)

    if not listo and not es_cred:
        # dh-fwd pudo escribir el 403 y salir justo entre la lectura y el poll().
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                es_cred = es_error_credenciales_dhfwd(f.read())
        except OSError:
            pass

    if not listo:
        _matar(proc)
        try:
            log.close()
        except Exception:
            pass
        if es_cred:
            return "cred", None
        utiles = []
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                utiles = [l.strip() for l in f if l.strip()]
            det = utiles[-1] if utiles else "no abrió"
        except OSError:
            det = "no abrió"
        # Visto real 01/11/2026 (3C0000CPAZ00003): el equipo contesta pero "STUN
        # punch failed and no relay agent available — no data path". El relay por
        # TCP de la nube (el que usa la opción 9) puede abrir igual.
        todo_log = " ".join(utiles).lower()
        # El equipo no contesta el pedido de canal con credenciales ("waiting for
        # device ack" -> "read device response: i/o timeout"), pero sin ellas sí
        # (visto real 01/11/2026, 3C0000CPAZ00003: firmware que no espera
        # autenticación en el canal). Se abre sin credenciales en el canal; el
        # login NetSDK de después sigue pidiendo la contraseña.
        if not sin_auth and "read device response" in todo_log:
            print("[i] El equipo no contesta el canal P2P con credenciales; pruebo sin ellas "
                  "(el login al equipo sigue usando la contraseña)...")
            estado, res = _intentar_dhfwd_una_vez(sdk_manager, exe, serial, usuario, password,
                                                  perfil, espera_max, puerto_remoto,
                                                  reintentar_si_relay, tcp_relay, sin_auth=True)
            # El canal sin credenciales abrió (aunque después falle el login): los
            # túneles siguientes a este equipo van directo sin credenciales.
            if estado == "ok" or "túnel abierto" in str(res or ""):
                _CANAL_SIN_AUTH.add((serial, perfil))
            if estado == "ok" and isinstance(res, dict):
                res["p2p_sin_auth"] = ("SÍ: el equipo acepta el túnel P2P sin contraseña (con "
                                       "solo el número de serie se llega a sus puertos)")
            return estado, res
        if not tcp_relay and any(p in todo_log for p in ("no data path", "punch failed")):
            print("[i] No hubo camino directo ni relay UDP; pruebo el relay TCP de la nube...")
            return _intentar_dhfwd_una_vez(sdk_manager, exe, serial, usuario, password, perfil,
                                           espera_max, puerto_remoto, reintentar_si_relay=False,
                                           tcp_relay=True, sin_auth=sin_auth)
        return "fail", det

    # dh-fwd avisa justo después de 'Listening on' si cayó al relay (visto
    # real: con relay el enlace se corta a mitad de la auditoría). Se reintenta
    # una vez por si la segunda vez consigue la vía directa.
    # Ojo: "relay path" también aparece como paso de la barra de progreso aunque
    # termine por la vía directa (visto real 20/10/2026: se descartaban túneles
    # directos creyéndolos relay). El veredicto es la línea final de dh-fwd:
    # "Connected via direct path!" o "Using relay path".
    por_relay = False
    for _ in range(10):
        time.sleep(0.5)
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                low = f.read().lower()
        except OSError:
            continue
        if "direct path!" in low:
            break
        if "using relay path" in low:
            por_relay = True
            break
    if por_relay and reintentar_si_relay:
        _matar(proc)
        try:
            log.close()
        except Exception:
            pass
        print("[i] El túnel salió por relay (suele cortarse); reintento una vez buscando "
              "conexión directa...")
        return _intentar_dhfwd_una_vez(sdk_manager, exe, serial, usuario, password, perfil,
                                       espera_max, puerto_remoto, reintentar_si_relay=False,
                                       tcp_relay=tcp_relay, sin_auth=sin_auth)
    if por_relay:
        print("[!] El túnel volvió a salir por relay: la auditoría puede quedar incompleta.")

    print(f"[✔] Túnel dh-fwd ({perfil}{', relay' if por_relay else ''}) listo "
          f"(127.0.0.1:{puerto_local}). Auditando el equipo...")
    try:
        res = sdk_manager.conectar_y_extraer_configuracion(
            "127.0.0.1", puerto_local, usuario, password)
        if not res:
            return "fail", "túnel abierto pero el login/extracción falló"
        res["destino"] = f"P2P [{serial}]"
        res["ip_lan"] = "Remota P2P"
        res["ip_wan"] = serial
        # La IP del equipo que vio este mismo túnel (dh-fwd.log): la más fiable si
        # conectó en directo ('locked deviceRemote endpoint').
        ip_tunel, confirmada_tunel = _ip_de_log_compartido(marca_log)
        if ip_tunel:
            res["ip_publica"] = res["ip_wan"] = ip_tunel
            print(f"[i] IP pública del equipo: {ip_tunel} ("
                  + ("el equipo contestó desde ella por el túnel" if confirmada_tunel
                     else "la que el equipo declaró a su nube") + ").")
        # Si no, la IP pública se agrega luego con una sonda P2P aparte (en
        # conectar_p2p_por_tunel), que funciona tanto por directo como por relay.
        # El puerto que se muestra es el NetSDK real del equipo, no el local.
        try:
            pe = _puertos_web_nube(serial)
            if puerto_remoto and puerto_remoto not in ("", "0", 0):
                res["puerto"] = puerto_remoto
            elif pe.get("privport"):
                res["puerto"] = pe["privport"]
            partes = []
            for clave, etiqueta in (("httpport", "HTTP"), ("httpsport", "HTTPS"),
                                    ("privport", "NetSDK"), ("rtspport", "RTSP"),
                                    ("tlsprivport", "TLS")):
                val = pe.get(clave)
                if val not in (None, "", "0", 0):
                    partes.append(f"{etiqueta} {val}")
            if partes:
                res["puertos_equipo"] = ", ".join(partes)
        except Exception:
            pass
        nube = "Dolink/DMSS" if perfil == "dmss" else "easy4ip/SmartPSS"
        res["metodo"] = (f"NetSDK oficial (login TCP vía dh-fwd, nube {nube}"
                         + (", relay)" if por_relay else ")"))
        return "ok", res
    finally:
        _matar(proc)
        try:
            log.close()
        except Exception:
            pass


def _nube_del_serial(serial):
    """Sondeo rápido (UDP, sin credenciales del equipo) para decidir con qué
    nube arrancar dh-fwd y no perder segundos probando la equivocada. Usa el
    camino easy4ip heredado (_consulta_nube_p2p):
      - equipo EN LÍNEA en easy4ip -> ('smartpss', 'dmss')
      - easy4ip no lo ve (404)     -> ('dmss', 'smartpss')  (probablemente Dolink)
      - sin respuesta / sin internet / error -> ('dmss', 'smartpss') por defecto.
    Solo reordena; siempre se prueban las dos nubes si la primera no abre."""
    try:
        codigo, _estado, cuerpo = _consulta_nube_p2p(
            _NUBE_P2P_SERVIDOR, f"/online/p2psrv/{serial}", 1, timeout=3.0)
        if codigo is None:
            return ("dmss", "smartpss")
        servidor = _xml_campo(cuerpo, "US")
        if not servidor:
            return ("dmss", "smartpss")
        host, puerto = servidor.rsplit(":", 1)
        codigo2, _e2, _c2 = _consulta_nube_p2p(
            (host, int(puerto)), f"/probe/device/{serial}", 2, timeout=3.0)
        if codigo2 is not None and codigo2 < 400:
            return ("smartpss", "dmss")   # visible en easy4ip
        return ("dmss", "smartpss")       # no visible en easy4ip -> Dolink probable
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        return ("dmss", "smartpss")


def _puerto_netsdk_nube(serial, defecto=37777):
    """Pregunta a la nube el puerto NetSDK real del equipo (campo 'privport').
    Algunos equipos lo tienen cambiado del 37777 de fábrica (ej. 18600); si el
    túnel reenvía al 37777 fijo, el login nunca completa. Devuelve el puerto
    informado por la nube, o 'defecto' si no se pudo averiguar (equipo en otra
    nube, sin 'cryptography', etc.)."""
    try:
        codigo, _e, cuerpo = _consulta_nube_p2p(
            _NUBE_P2P_SERVIDOR, f"/online/p2psrv/{serial}", 1, timeout=3.0)
        if codigo is None:
            return defecto
        servidor = _xml_campo(cuerpo, "US")
        if not servidor:
            return defecto
        host, puerto = servidor.rsplit(":", 1)
        destino = (host, int(puerto))
        _consulta_nube_p2p(destino, f"/probe/device/{serial}", 2, timeout=3.0)
        _c, _e2, cuerpo = _consulta_nube_p2p(destino, f"/info/device/{serial}", 3, timeout=3.0)
        info = _descifrar_info_p2p(_xml_campo(cuerpo, "Info")) or {}
        p = info.get("privport")
        return int(p) if p else defecto
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        return defecto


def _puertos_web_nube(serial):
    """Pregunta a la nube los puertos reales del equipo para abrir su web por el
    túnel: HTTP, HTTPS (si tiene), NetSDK y RTSP. Muchos equipos NO exponen web
    por HTTPS (solo HTTP 80); abrir https contra el 443 da entonces un
    'PR_END_OF_FILE_ERROR' en el navegador. Devuelve un dict con esos puertos, o
    los de fábrica si no se pudo consultar (equipo en otra nube, sin
    'cryptography', etc.). 'httpsport' es None cuando el equipo no tiene HTTPS."""
    defecto = {"httpport": 80, "httpsport": None, "privport": 37777,
               "rtspport": 554, "tlsprivport": None}
    try:
        codigo, _e, cuerpo = _consulta_nube_p2p(
            _NUBE_P2P_SERVIDOR, f"/online/p2psrv/{serial}", 1, timeout=3.0)
        if codigo is None:
            return defecto
        servidor = _xml_campo(cuerpo, "US")
        if not servidor:
            return defecto
        host, puerto = servidor.rsplit(":", 1)
        destino = (host, int(puerto))
        _consulta_nube_p2p(destino, f"/probe/device/{serial}", 2, timeout=3.0)
        _c, _e2, cuerpo = _consulta_nube_p2p(destino, f"/info/device/{serial}", 3, timeout=3.0)
        info = _descifrar_info_p2p(_xml_campo(cuerpo, "Info")) or {}

        def _num(valor, pordefecto):
            try:
                return int(valor) if valor not in (None, "", "0", 0) else pordefecto
            except (TypeError, ValueError):
                return pordefecto

        hp = info.get("httpsport")
        tp = info.get("tlsprivport")
        return {
            "httpport": _num(info.get("httpport"), 80),
            "httpsport": _num(hp, None) if hp not in (None, "", "0", 0) else None,
            "privport": _num(info.get("privport"), 37777),
            "rtspport": _num(info.get("rtspport"), 554),
            "tlsprivport": _num(tp, None) if tp not in (None, "", "0", 0) else None,
        }
    except Exception:
        return defecto


def _ip_publica_sonda(serial, usuario, password, perfil, esperas=(6.0, 10.0)):
    """IP pública del equipo mediante una sonda P2P aparte
    (tunel_37777.obtener_ip_publica), que lee la PubAddr de la respuesta del
    equipo y funciona por directo o relay. Best-effort: devuelve None ante
    cualquier problema. Solo nube easy4ip (perfil 'smartpss'); DMSS no aplica.
    'esperas': pausa antes de cada intento (tras cerrar un túnel el equipo
    queda ocupado unos segundos; sin túnel previo puede arrancar en 0)."""
    if perfil == "dmss":
        return None
    try:
        _preparar_import_tunel()
        import tunel_37777
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        return None
    import io
    import contextlib
    import tempfile
    # El equipo, recién cerrado el túnel, suele quedar ocupado unos segundos
    # (responde "100 Trying" sin completar el canal). Se espera a que libere y
    # se reintenta con esperas crecientes.
    f = io.StringIO()
    ip = None
    for espera in esperas:
        time.sleep(espera)
        try:
            with contextlib.redirect_stdout(f):
                ip = tunel_37777.obtener_ip_publica(
                    serial, usuario, password, "easy4ip", timeout=12.0)
        except Exception:
            log.debug("Error ignorado", exc_info=True)
            ip = None
        if ip:
            break
    if not ip:
        # Guardar la traza de la sonda para diagnóstico (best-effort, no molesta
        # al usuario; sirve para ver por qué no salió la IP).
        try:
            ruta = os.path.join(tempfile.gettempdir(), "dh_ippub.log")
            with open(ruta, "w", encoding="utf-8", errors="ignore") as g:
                g.write(f.getvalue())
        except Exception:
            log.debug("Error ignorado", exc_info=True)
            pass
    return ip


@contextlib.contextmanager
def _tunel_serial(exe, serial, usuario, password, puerto_destino, abrir, cerrar=None, espera=40.0):
    """Túnel P2P a un puerto del equipo (prueba las dos nubes, con y sin
    credenciales en el canal). 'abrir(puerto_local)' comprueba que del otro
    lado responde el equipo y devuelve lo que se necesite (o None); se cierra
    con 'cerrar(valor)' antes de cortar el túnel. Da ese valor, o None."""
    import tempfile
    for perfil in _nube_del_serial(serial):
        modos = [True] if (serial, perfil) in _CANAL_SIN_AUTH else [False, True]
        for sin_auth in modos:
            puerto_local = _puerto_libre_local()
            log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_limp_{puerto_local}.log")
            proc, log_f = _lanzar_dhfwd(exe, serial, usuario, password, puerto_local, perfil,
                                        log_path, puerto_destino, sin_auth=sin_auth)
            valor = None
            try:
                limite = time.monotonic() + espera
                while time.monotonic() < limite and proc.poll() is None:
                    try:
                        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                            if "listening on" in f.read().lower():
                                break
                    except OSError:
                        pass
                    time.sleep(0.5)
                time.sleep(1.0)
                if proc.poll() is None:
                    valor = abrir(puerto_local)
                if valor:
                    yield valor
                    return
            finally:
                if valor and cerrar:
                    try:
                        cerrar(valor)
                    except Exception:
                        log.debug("Cierre del túnel de limpieza", exc_info=True)
                _matar(proc)
                try:
                    log_f.close()
                except OSError:
                    pass
    yield None


def _tunel_web_serial(exe, serial, usuario, password, espera=40.0):
    """Túnel P2P al puerto web del equipo. Da el puerto local, o None."""
    puerto_http = _puertos_web_nube(serial).get("httpport") or 80
    return _tunel_serial(
        exe, serial, usuario, password, puerto_http,
        lambda p: p if _leer_usuarios_http("127.0.0.1", p, usuario, password) else None,
        espera=espera)


class _OperadorWeb:
    """Acciones de la limpieza guiada por la web del equipo (CGI)."""
    via = "la web"

    def __init__(self, ip, puerto, usuario, password):
        self.ip, self.puerto, self.usuario, self.password = ip, puerto, usuario, password


    def usuarios(self):
        """Texto con una línea 'nombre (grupo)' por cuenta, o None."""
        return _leer_usuarios_http(self.ip, self.puerto, self.usuario, self.password)

    def sesiones(self):
        return _leer_sesiones_activas_http(self.ip, self.puerto, self.usuario, self.password)

    def camaras_ip(self):
        try:
            return _AuditorWeb(self.ip, self.puerto, self.usuario, self.password)._leer_camaras_ip(0)[0]
        except Exception:
            log.debug("Cámaras IP por la web (limpieza)", exc_info=True)
            return None

    def borrar(self, nombre):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)

    def cambiar_clave(self, nombre, nueva, actual):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)


    def apagar_p2p(self):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)

    # Visto real 27/11/2026 (opción 27 por túnel a 5E0000EPAJ00005): los primeros
    # envíos tras abrir el túnel fallan ('Connection aborted' 10054 y luego
    # 10061) mientras dh-fwd cambia de vía; a los pocos segundos van bien. Las
    # lecturas y los setConfig (que se pueden repetir) se reintentan.
    _INTENTOS = 4
    _ESPERA_REINTENTO = 3.0
    _ERRORES_CONEXION = ("connection aborted", "connectionreseterror", "10054", "10061",
                         "max retries exceeded", "failed to establish", "read timed out",
                         "connection refused", "remotedisconnected")

    def _reintentar(self, hacer, fallo):
        """Llama a hacer() hasta que fallo(resultado) sea False o se acaben
        los intentos, esperando entre uno y otro."""
        for intento in range(self._INTENTOS):
            resultado = hacer()
            if not fallo(resultado) or intento == self._INTENTOS - 1:
                return resultado
            log.info("Web %s:%s: error de conexión, reintento %d de %d", self.ip, self.puerto,
                     intento + 1, self._INTENTOS - 1)
            time.sleep(self._ESPERA_REINTENTO)
        return resultado


    def config(self, nombre):
        """getConfig en formato plano ({'[0].MainFormat[0].AudioEnable': 'true'...})."""
        fallos = []

        def leer():
            fallos.clear()
            return _config_http(self.ip, self.puerto, self.usuario, self.password, nombre, fallos)
        # Solo se reintenta si no hubo conexión (no si el equipo no tiene la config).
        datos = self._reintentar(leer, lambda d: d is None and bool(fallos))
        # Las configs por canal vienen 'table.Encode[0]...' (sin punto tras el
        # nombre) y _config_http solo quita 'table.Encode.' (visto real
        # 27/11/2026, 8H0000HPAJ00008 y 4D0000DPAZ00004).
        prefijo = f"table.{nombre}["
        return {(k[len(prefijo) - 1:] if k.startswith(prefijo) else k): v
                for k, v in datos.items()} if datos else datos

    def poner_config(self, nombre, valores):
        """setConfig de varias claves planas de la config `nombre`."""
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)

    def reiniciar(self):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)


class _OperadorSDK:
    """Las mismas acciones por la conexión NetSDK (JSON-RPC por
    TransmitInfoForWeb), para equipos cuya web no llega por el túnel."""
    via = "el SDK"

    def __init__(self, sdk_manager, login_id, usuario):
        self.sdk, self.login_id, self.usuario = sdk_manager, login_id, usuario


    def usuarios(self):
        self.sdk._credencial_actual = (self.usuario, None)
        texto = self.sdk._leer_usuarios(self.login_id)
        lista = getattr(self.sdk, "_usuarios_lista", None) or []
        if not lista:
            return None if str(texto).startswith("No disponible") else texto
        return f"{len(lista)} usuario(s):\n" + "\n".join(f"{u['nombre']} ({u['grupo']})"
                                                         for u in lista)

    def sesiones(self):
        return None

    def camaras_ip(self):
        try:
            return self.sdk._leer_camaras_ip(self.login_id)[0]
        except Exception:
            log.debug("Cámaras IP por el SDK (limpieza)", exc_info=True)
            return None

    def borrar(self, nombre):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)

    def cambiar_clave(self, nombre, nueva, actual):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)


    def apagar_p2p(self):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)

    def reiniciar(self):
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)


def _apagar_p2p_camaras(op, usuario, password, si, pedir_clave, preguntar):
    """Ofrece apagar el P2P de cada cámara IP del grabador que lo tenga en
    línea, entrando a la web de la cámara por su propio túnel P2P con las
    credenciales de la cámara. Devuelve las líneas para el registro."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _limpieza_guiada_http(ip, puerto, usuario, password, nombre, preguntar=_entrada,
                          pedir_clave=None):
    """Limpieza guiada por la web del equipo (ver _limpieza_guiada)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _limpieza_guiada(op, usuario, password, nombre, preguntar=_entrada, pedir_clave=None):
    """Limpia un equipo comprometido, preguntando cada paso: borrar las
    cuentas sospechosas, cambiar contraseñas, desactivar el P2P y reiniciar
    (cierra las sesiones abiertas). Nunca toca la cuenta con la que se entró.
    'op' hace cada acción por la web o por el SDK. Deja un registro de lo
    hecho junto a los informes. Devuelve las acciones."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


# ---------------------------------------------------------------------------
# Opción 20: actualizaciones de firmware (solo consulta: no actualiza nada)
# ---------------------------------------------------------------------------
# La consulta a la nube de Dahua que hace DoLynk va firmada con claves internas
# de Dahua: no se usan. Aquí se le pide al PROPIO equipo, con su usuario y
# contraseña, que haga su comprobación en línea (lo mismo que el botón de su
# menú). Los nombres del método no están confirmados en todos los firmwares
# (la API de Dahua lo documenta como "Checking Cloud Update Version" desde
# 2021): se prueban los conocidos y, si ninguno responde, se dice.
_FW_RPC_NUBE = ("CloudUpgrader.check", "cloudUpgrader.check", "upgrader.checkCloudUpdate")
_FW_GRABADORES = ("NVR", "XVR", "HCVR", "DVR", "IVSS", "MCVR", "EVS")
_FW_LINEAS = ("NVR", "XVR", "HCVR", "DVR", "IPC", "SD", "PTZ", "VTO", "VTH", "ASI", "ITC",
              "EVS", "IVSS", "NVD", "MCVR", "TPC", "HAC")


def _fw_buscar(d, *nombres):
    """Primer valor de cualquiera de esas claves (sin distinguir mayúsculas)
    en un dict anidado."""
    buscados = {n.lower() for n in nombres}
    pila = [d]
    while pila:
        x = pila.pop(0)
        if isinstance(x, dict):
            for k, v in x.items():
                if str(k).lower() in buscados and v not in (None, "", [], {}):
                    return v
                pila.append(v)
        elif isinstance(x, list):
            pila.extend(x)
    return None


def _fw_ficha(sistema, modelo=None, firmware=None):
    """Datos de firmware a partir de getSystemInfo (dict) y lo que se sepa aparte."""
    sistema = sistema or {}
    return {
        "modelo": modelo or next((str(v) for v in (
            _fw_buscar(sistema, "deviceType"), _fw_buscar(sistema, "version.Hardware"))
            if _modelo_valido(v)), None),
        "firmware": firmware,
        "serie": _fw_buscar(sistema, "serialNumber", "sn"),
        "update_serial": _fw_buscar(sistema, "updateSerial"),
        "update_serial_nube": _fw_buscar(sistema, "updateSerialCloudUpgrade"),
        "hardware": _fw_buscar(sistema, "hardwareVersion"),
        "procesador": _fw_buscar(sistema, "processor"),
    }


class _FirmwareWeb:
    via = "la web"

    def __init__(self, ip, puerto, usuario, password, directo=True):
        self.ip, self.puerto, self.usuario, self.password = ip, puerto, usuario, password
        # por el túnel P2P (127.0.0.1) no se actualiza: si se corta a mitad, el equipo
        # se queda a medias
        self.puede_actualizar = directo

    def _get(self, ruta, params=None):
        try:
            r = requests.get(f"http://{self.ip}:{self.puerto}/cgi-bin/{ruta}", params=params,
                             auth=HTTPDigestAuth(self.usuario, self.password), timeout=20.0,
                             verify=False, headers={"Connection": "close"})
            if r.status_code == 200 and "<html" not in r.text.lower()[:200]:
                return r.text
        except requests.RequestException:
            log.debug("Firmware web %s", ruta, exc_info=True)
        return None

    def ficha(self):
        texto = self._get("magicBox.cgi", {"action": "getSystemInfo"}) or ""
        sistema = {}
        for linea in texto.splitlines():
            if "=" in linea:
                k, v = linea.split("=", 1)
                sistema[k.strip()] = v.strip()
        modelo = (_leer_tipo_dispositivo_http(self.ip, self.puerto, self.usuario, self.password)
                  if not _modelo_valido(sistema.get("deviceType")) else None)
        firmware = _leer_firmware_http(self.ip, self.puerto, self.usuario, self.password)
        return _fw_ficha(sistema, modelo, firmware)

    def nube(self):
        """(datos, None) o (None, motivo)."""
        try:
            r = requests.post(f"http://{self.ip}:{self.puerto}/cgi-bin/api/CloudUpgrader/check",
                              json={}, auth=HTTPDigestAuth(self.usuario, self.password),
                              timeout=60.0, verify=False, headers={"Connection": "close"})
            if r.status_code == 200:
                try:
                    return r.json(), None
                except ValueError:
                    log.debug("CloudUpgrader/check no JSON: %s", r.text[:300])
        except requests.RequestException:
            log.debug("CloudUpgrader/check", exc_info=True)
        texto = self._get("cloudUpgrader.cgi", {"action": "check"})
        if texto:
            datos = {}
            for linea in texto.splitlines():
                if "=" in linea:
                    k, v = linea.split("=", 1)
                    datos[k.strip().split(".")[-1]] = v.strip()
            if datos:
                return datos, None
        return None, "su web no admite la comprobación en línea desde fuera"


    def subir_firmware(self, ruta):
        """Subiría un firmware al equipo: sin código en el verificador."""
        # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
        raise PermissionError(MENSAJE_VERIFICADOR)


_FW_ESPERA_REINICIO_S = 900   # lo que puede tardar en grabar y volver (NVR grandes ~10 min)


def _actualizar_firmware(op, ficha, paquete, ruta, destino, preguntar=_entrada,
                         dormir=time.sleep):
    """Carga el firmware ya comprobado (COINCIDE). Antes: no más antiguo ni igual,
    copia de la configuración y confirmación escribiendo el número de serie."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def opcion_firmware(texto, usuario, password, sdk_manager=None, preguntar=_entrada):
    """Opción 20: firmware de un equipo (por serial o IP[:puerto]), si tiene
    actualización en línea y si un firmware descargado le corresponde. Primero
    por la web del equipo; si no llega, por el SDK. No actualiza nada."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


# ---------------------------------------------------------------------------
# Opción 22: copia completa del registro de eventos del equipo
# ---------------------------------------------------------------------------
# El informe guarda solo lo que usa (7 días por SDK, cuentas por la web). Esto
# lee todo lo que el equipo conserve, sin límite de días, y lo deja en
# reportes\registros\ como CSV comprimido con su huella SHA-256. Solo lee: no
# borra ni cambia nada en el equipo. Puede tardar minutos (el equipo lo da en
# tandas pequeñas); Ctrl+C corta y guarda lo leído hasta ahí.
_REGISTRO_LIMITE_S = 1800
_REGISTRO_DESDE = datetime(2000, 1, 1)


# ---------------------------------------------------------------------------
# Opción 23: gestionar las cuentas de un equipo (ver, crear, borrar, contraseña)
# ---------------------------------------------------------------------------
# Por la web del equipo (userManager.cgi), por IP o por número de serie (túnel).
# Probado real 12/11/2026 (IPC HDW1439V): addUser y deleteUser contestan OK.
# Las contraseñas nunca se escriben en el log ni en el registro de lo hecho.
_NOMBRE_CUENTA_VALIDO = r"[A-Za-z0-9_.-]{1,31}"


def _crear_cuenta_web(op, nombre, clave, grupo, nota=""):
    """addUser por la web. La consulta va armada a mano con %20 (con 'params'
    de requests los espacios llegan como '+' y el equipo los guarda así)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _gestionar_cuentas(op, usuario, nombre_equipo, preguntar=_entrada, pedir_clave=None):
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def opcion_cuentas(texto, usuario, password, preguntar=_entrada, pedir_clave=None):
    """Opción 23: ver, crear, borrar y cambiar la contraseña de las cuentas de un
    equipo, por su web (IP[:puerto web]) o por número de serie (túnel P2P)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


# ---------------------------------------------------------------------------
# Opción 26: quitar (o volver a poner) el audio de los canales
# ---------------------------------------------------------------------------
# Config 'Encode' (la misma que lee la auditoría en "Grabación de audio"): cada
# canal tiene AudioEnable en sus perfiles principales (general, movimiento,
# alarma: lo que se graba) y en los secundarios (lo que se ve en directo). Se
# cambian todos los del canal, para que no quede audio ni grabado ni en vivo.
_RE_AUDIO_ENCODE = re.compile(r"^\[(\d+)\]\.(MainFormat|ExtraFormat)\[\d+\]\.AudioEnable$")


def _gestionar_audio(op, nombre_equipo, preguntar=_entrada):
    """Muestra qué canales tienen audio y quita (o activa) el de los elegidos.
    Devuelve {'cambiados': [...], 'fallidos': [(canal, motivo)]} o None."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def opcion_audio(texto, usuario, password, preguntar=_entrada):
    """Opción 26: quitar o volver a poner el audio de los canales de un equipo,
    por su web (IP[:puerto web]) o por número de serie (túnel P2P)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _con_operador_web(texto, usuario, password, accion):
    """Abre la web del equipo (IP[:puerto web] o número de serie por el túnel
    P2P) y llama a accion(operador, nombre_equipo, serial_o_None)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


# ---------------------------------------------------------------------------
# Opción 27: marca de agua del video (activar con CLIENTE_UBICACION_SERIE o quitar)
# ---------------------------------------------------------------------------
# Confirmado real 27/11/2026 (XVR5116H-4KL-I3/T 5E0000EPAJ00005, por la web):
# config 'VideoWaterMark', texto en '[n].String' (vacío de fábrica). Otros
# firmwares pueden usar 'WaterMark' u otro campo: se prueban las dos configs y
# solo se cambia un campo de texto que ya venga en lo leído.
_CONFIGS_MARCA_AGUA = ("VideoWaterMark", "WaterMark")
_RE_CAMPO_CANAL = re.compile(r"^\[(\d+)\]\.(\w+)$")


def _gestionar_marca_agua(op, nombre_equipo, serial=None, preguntar=_entrada):
    """Muestra la marca de agua de cada canal y la activa (con el texto) o la
    quita en los elegidos. Devuelve {'cambiados', 'fallidos'} o None."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def opcion_marca_agua(texto, usuario, password, preguntar=_entrada):
    """Opción 27: activar (con texto CLIENTE_UBICACION_SERIE) o quitar la
    marca de agua del video, por IP[:puerto web] o número de serie."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


# ---------------------------------------------------------------------------
# Opción 28: hora del equipo (NTP, horario de verano y hora de este PC)
# ---------------------------------------------------------------------------
# Horario de verano de la UE (España): del último domingo de marzo a las 2:00
# al último domingo de octubre a las 3:00. En Locales, DSTStart/DSTEnd con
# Week = -1 (última semana) y Day = 0 (domingo): forma de la API web de Dahua,
# no confirmada con un equipo real; por eso se vuelve a leer y se muestra.
_DST_UE = {"DSTStart": {"Month": "3", "Week": "-1", "Day": "0", "Hour": "2", "Minute": "0"},
           "DSTEnd": {"Month": "10", "Week": "-1", "Day": "0", "Hour": "3", "Minute": "0"}}
_NTP_SUGERIDOS = "hora.roa.es (hora oficial de España), es.pool.ntp.org, time.windows.com"
_DIAS_SEMANA = ("domingo", "lunes", "martes", "miércoles", "jueves", "viernes", "sábado")


def _gestionar_hora(op, nombre_equipo, preguntar=_entrada, ahora=datetime.now):
    """NTP, horario de verano de la UE y hora de este PC, cada cosa con su
    confirmación. Devuelve la lista de lo hecho ('...: hecho' / 'falló')."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def opcion_hora(texto, usuario, password, preguntar=_entrada):
    """Opción 28: activar/corregir el NTP, el horario de verano y la hora del
    equipo, por IP[:puerto web] o número de serie."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


# ---------------------------------------------------------------------------
# Opción 21: restablecer la contraseña con el código de Dahua (vía oficial)
# ---------------------------------------------------------------------------
# El mismo procedimiento que ConfigTool y el "¿Olvidó la contraseña?" del monitor:
# el equipo (en esta red local) da su descripción de reset (lo que va en el QR),
# Dahua envía un código de seguridad al correo/teléfono que el equipo tiene
# guardado (escaneando el QR con DMSS) o lo da su soporte tras comprobar que el
# equipo es tuyo, y con ese código se pone la contraseña nueva. Sin el código de
# Dahua no se cambia nada. Funciones oficiales del NetSDK
# (CLIENT_GetDescriptionForResetPwd / CLIENT_CheckAuthCode / CLIENT_ResetPwd);
# los structs se toman del paquete NetSDK instalado, no se reconstruyen a mano.
_RESET_STRUCTS = ("NET_IN_DESCRIPTION_FOR_RESET_PWD", "NET_OUT_DESCRIPTION_FOR_RESET_PWD",
                  "NET_IN_CHECK_AUTHCODE", "NET_OUT_CHECK_AUTHCODE",
                  "NET_IN_RESET_PWD", "NET_OUT_RESET_PWD")


# El paquete Python NetSDK 2.0.0.1 no trae estos structs (visto real 12/11/2026):
# se definen aquí copiados de dhnetsdk.h (General_NetSDK V3.061, líneas
# 102248-102383), sin #pragma pack (alineamiento por defecto, como ctypes).
# Dahua versiona por dwSize: una DLL anterior lee solo la parte que conoce.
class _NET_IN_DESCRIPTION_FOR_RESET_PWD(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32), ("szMac", ctypes.c_char * 40),
                ("szUserName", ctypes.c_char * 128), ("byInitStatus", ctypes.c_ubyte),
                ("byReserved", ctypes.c_ubyte * 3)]


class _NET_OUT_DESCRIPTION_FOR_RESET_PWD(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32), ("szCellPhone", ctypes.c_char * 32),
                ("szMailAddr", ctypes.c_char * 64), ("pQrCode", ctypes.c_char_p),
                ("nQrCodeLen", ctypes.c_uint), ("nQrCodeLenRet", ctypes.c_uint)]


class _NET_IN_CHECK_AUTHCODE(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32), ("szMac", ctypes.c_char * 40),
                ("szSecurity", ctypes.c_char * 16), ("szContact", ctypes.c_char * 16)]


class _NET_OUT_DWSIZE(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32)]


class _NET_IN_RESET_PWD(ctypes.Structure):
    _fields_ = [("dwSize", ctypes.c_uint32), ("szMac", ctypes.c_char * 40),
                ("szUserName", ctypes.c_char * 128), ("szPwd", ctypes.c_char * 128),
                ("szSecurity", ctypes.c_char * 16), ("byInitStaus", ctypes.c_ubyte),
                ("byPwdResetWay", ctypes.c_ubyte), ("byReserved", ctypes.c_ubyte * 2),
                ("szContact", ctypes.c_char * 16), ("bSetContact", ctypes.c_int),
                ("bUpdateRemote", ctypes.c_int), ("bSyncConnectedDevicePwd", ctypes.c_int)]


_RESET_STRUCTS_PROPIOS = {
    "NET_IN_DESCRIPTION_FOR_RESET_PWD": _NET_IN_DESCRIPTION_FOR_RESET_PWD,
    "NET_OUT_DESCRIPTION_FOR_RESET_PWD": _NET_OUT_DESCRIPTION_FOR_RESET_PWD,
    "NET_IN_CHECK_AUTHCODE": _NET_IN_CHECK_AUTHCODE,
    "NET_OUT_CHECK_AUTHCODE": _NET_OUT_DWSIZE,
    "NET_IN_RESET_PWD": _NET_IN_RESET_PWD,
    "NET_OUT_RESET_PWD": _NET_OUT_DWSIZE,
}


def _leer(st, *campos):
    for campo in campos:
        if campo in dict(st._fields_):
            v = getattr(st, campo)
            if isinstance(v, bytes):
                return v.split(b"\x00")[0].decode("utf-8", errors="ignore").strip()
            return v
    return None


def _guardar_qr_reset(texto, base):
    """Guarda la descripción (texto) y, si hay segno, el QR en PNG. Devuelve las rutas."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def opcion_reset_clave(sdk_manager, preguntar=_entrada, pedir_clave=None):
    """Opción 21: restablecer la contraseña de un equipo de esta red local sin
    saber la anterior, con el código de seguridad de Dahua."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _aplicar_reset(reset, e, mac, usuario, codigo, init, via, pedir_clave):
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def opcion_limpieza_guiada(texto, usuario, password, sdk_manager=None, puerto_sdk=None):
    """Opción 14: limpieza guiada por número de serie (túnel P2P) o por
    IP[:puerto]. Primero por la web del equipo; si no llega, por el SDK.
    puerto_sdk: el NetSDK que dio el descubrimiento en la red local."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


# Datos que, si faltan tras una auditoría por túnel, justifican abrir otro
# túnel para completarlos (visto real 20/10/2026: por relay el enlace se corta a
# los pocos segundos y cada corrida trae una parte distinta).
_CAMPOS_A_COMPLETAR = ("modelo", "firmware", "usuarios_detalle", "titulos_canal",
                       "estado_camaras", "almacenamiento", "grabacion_estado", "red_estado",
                       "ntp_estado", "upnp_estado", "multicast_estado", "access_filter",
                       # El registro también: visto real 04/11/2026, "Protocol error" por
                       # el túnel y el informe de cumplimiento quedaba "No verificable".
                       "eventos_log", "retencion",
                       # Visto real 05/11/2026 (1A0000APAZ00001): se perdían en un corte.
                       "resolucion_canal", "usuarios_onvif")


def _dato_falta(valor):
    if valor in (None, "", {}, []):
        return True
    if isinstance(valor, str):
        return ("No disponible" in valor or valor.startswith("No se pudo leer")
                or valor == "Dahua Genérico")
    return False


def _datos_faltantes(res, con_imagenes=False):
    faltan = [c for c in _CAMPOS_A_COMPLETAR if _dato_falta(res.get(c))]
    # Visto real 05/11/2026: canales 2-3 "no revisados" por un corte del túnel
    # y no se volvían a pedir porque el campo no estaba vacío.
    if "grabacion_estado" not in faltan and 0 < _no_revisados(res.get("grabacion_estado")) < 999:
        faltan.append("grabacion_estado")
    if con_imagenes and not res.get("_imagenes_imposibles") \
            and not _ninguna_camara_conectada(res.get("estado_camaras")) \
            and (not res.get("capturas") or _canales_sin_imagen(res)):
        faltan.append("capturas")
    return faltan


def _combinar_auditorias(previo, nuevo):
    """Une dos auditorías del mismo equipo: cada dato que faltaba en la primera
    se toma de la segunda, y las imágenes se suman."""
    junto = dict(previo)
    for clave, valor in nuevo.items():
        if clave != "capturas" and _dato_falta(junto.get(clave)) and not _dato_falta(valor):
            junto[clave] = valor
    grab_nueva = nuevo.get("grabacion_estado")
    if not _dato_falta(grab_nueva) \
            and _no_revisados(grab_nueva) < _no_revisados(junto.get("grabacion_estado")):
        junto["grabacion_estado"] = grab_nueva
    capturas = {**(nuevo.get("capturas") or {}), **(previo.get("capturas") or {})}
    if capturas:
        junto["capturas"] = capturas
        junto["revision_imagenes"] = revisar_capturas(capturas)
    return junto


def _completar_por_web_tunel(res, exe, serial, usuario, password, capturar=False):
    """Si el túnel al NetSDK se corta una y otra vez (visto real 02/11/2026,
    1A0000APAZ00001: se caía al buscar grabaciones), lo que falta se pide
    por la web del equipo, por otro túnel al puerto HTTP. Solo llena datos
    que falten; lo leído por el SDK se respeta."""
    print("[i] Pruebo completar lo que falta por la web del equipo (túnel al puerto HTTP)...")
    time.sleep(2)  # que el equipo libere el canal del túnel anterior
    with _tunel_web_serial(exe, serial, usuario, password) as puerto_local:
        if not puerto_local:
            print("[i] La web del equipo no llegó por el túnel; el informe queda con lo obtenido.")
            return res
        base = comprobar_dahua_http("127.0.0.1", puerto_local, usuario, password, silencioso=True)
        for clave in ("modelo", "firmware", "usuarios_detalle", "sesiones_activas",
                      "hora_equipo", "_hora_pc"):
            falta = _dato_falta(res.get(clave)) or res.get(clave) in ("Dahua P2P", "Desconocido")
            if base and falta and not _dato_falta(base.get(clave)) \
                    and base.get(clave) != "Desconocido":
                res[clave] = base[clave]
        if _dato_falta(res.get("eventos_log")):
            nombres = re.findall(r"^\s*(\S+) \(", str(res.get("usuarios_detalle") or ""), re.M)
            res["_evidencia_log"] = _leer_log_http("127.0.0.1", puerto_local, usuario, password)
            res["eventos_log"], _altas = _analizar_log_http(res["_evidencia_log"], nombres)
        _completar_auditoria_web(res, "127.0.0.1", puerto_local, usuario, password, serial,
                                 capturar and not res.get("capturas"))
    quedan = _datos_faltantes(res, capturar)
    print(f"[i] Por la web se completó lo que faltaba"
          + (f"; siguen sin dato: {len(quedan)}." if quedan else "."))
    return res


def _completar_auditoria(sdk_manager, res, reintentar, max_intentos=2):
    """Si el túnel se cortó y faltan datos, abre otro túnel (reintentar()) y
    completa solo lo que faltó. Para cuando ya no falta nada o un intento no
    aporta nada nuevo. Las correcciones no se vuelven a ofrecer."""
    con_imagenes = getattr(sdk_manager, "capturar_imagenes", False)
    corregir = getattr(sdk_manager, "ofrecer_correcciones", False)
    try:
        for intento in range(1, max_intentos + 1):
            faltan = _datos_faltantes(res, con_imagenes)
            if not faltan or (len(faltan) < 2 and not sdk_manager._enlace_perdido()
                              and "capturas" not in faltan and "grabacion_estado" not in faltan):
                break
            print(f"[i] Faltaron {len(faltan)} dato(s) por cortes del túnel; abro un túnel "
                  f"nuevo para completarlos (intento {intento} de {max_intentos})...")
            sdk_manager.ofrecer_correcciones = False
            # La pasada nueva reutiliza lo ya leído y solo pide lo que falta.
            sdk_manager._previo_auditoria = res
            try:
                estado, nuevo = reintentar()
            finally:
                sdk_manager._previo_auditoria = None
            if estado != "ok":
                print(f"[i] El túnel nuevo no conectó; el informe queda con lo obtenido.")
                break
            res = _combinar_auditorias(res, nuevo)
            despues = _datos_faltantes(res, con_imagenes)
            if len(despues) >= len(faltan):
                break
        restantes = _datos_faltantes(res, con_imagenes)
        if restantes:
            etiquetas = {clave: etiqueta.lower() for _, campos in _SECCIONES_ANEXO
                         for etiqueta, clave in campos}
            etiquetas["capturas"] = "imágenes de las cámaras"
            print("[i] Quedaron sin leer: "
                  + ", ".join(etiquetas.get(c, c) for c in restantes) + ".")
    finally:
        sdk_manager.ofrecer_correcciones = corregir
    return res


_DIAS_SDK_MUDO = 30  # pasado ese tiempo se vuelve a probar el NetSDK (por si actualizaron)


def _sdk_mudo(serial):
    """Datos guardados si el NetSDK de este equipo no respondió por el túnel
    en una auditoría reciente ({fecha, perfil, sin_auth}), o None."""
    dato = (_leer_config_usuario().get("sdk_no_responde") or {}).get(serial)
    try:
        if dato and datetime.now() - datetime.strptime(dato["fecha"], "%Y-%m-%d") \
                < timedelta(days=_DIAS_SDK_MUDO):
            return dato
    except (KeyError, ValueError):
        pass
    return None


def _marcar_sdk_mudo(serial, perfil):
    """Recuerda (perfil) u olvida (None) que el NetSDK no responde por el
    túnel en este equipo, para ir directo a la web la próxima vez."""
    with _candado_fallos:  # el lote en paralelo escribe config.json desde varios hilos
        config = _leer_config_usuario()
        lista = dict(config.get("sdk_no_responde") or {})
        if perfil:
            lista[serial] = {"fecha": f"{date.today():%Y-%m-%d}", "perfil": perfil,
                             "sin_auth": (serial, perfil) in _CANAL_SIN_AUTH}
        else:
            lista.pop(serial, None)
        config["sdk_no_responde"] = lista
        _guardar_config_usuario(config)


def _completar_ip_publica(res, exe, serial, usuario, password, perfil):
    """Si la auditoría no trajo la IP pública: sonda de la nube, lo que sabe
    el propio equipo (DDNS/UPnP) y, como último recurso, captura del túnel."""
    if res.get("ip_publica"):
        return
    print("[i] Consultando la IP pública del equipo (túnel corto por su nube)...")
    time.sleep(3)  # que el equipo libere el canal del túnel de la auditoría
    ip_pub, _confirmada, _perfil = _ip_publica_dhfwd(exe, serial, usuario, password)
    if not ip_pub:
        ip_pub = _ip_publica_sonda(serial, usuario, password, perfil)
    if not ip_pub and res.get("_ip_publica_equipo"):
        # Equipos solo-DMSS: la nube no la da, pero el propio
        # equipo la conoce por su DDNS o por UPnP.
        ip_pub = res["_ip_publica_equipo"]
        print(f"[i] IP pública obtenida del propio equipo: "
              f"{res.get('_fuente_ip_equipo')}.")
    if not ip_pub:
        print("[i] Último recurso para la IP pública: túnel corto con captura "
              "de paquetes (unos segundos)...")
        time.sleep(3)  # que el equipo libere el canal del túnel anterior
        ip_cap, motivo_cap = _ip_publica_por_captura(exe, serial, usuario,
                                                     password, perfil)
        if ip_cap:
            # Visto real 02/11/2026 (2L0000LPBW00011): la captura dio
            # 165.154.165.48 y luego .19, servidores de la nube y no el
            # equipo. Sin confirmar no se usa como IP pública ni se le prueban
            # puertos (serían de un tercero).
            res["ip_publica_sin_confirmar"] = (
                f"{ip_cap} (vista en la captura del túnel; puede ser un servidor de la nube "
                f"de Dahua y no el equipo, por eso no se le probaron puertos)")
            print(f"[i] Posible IP pública (sin confirmar, puede ser un servidor de la nube): "
                  f"{ip_cap}; no se le prueban puertos.")
        else:
            print(f"[i] La captura no dio la IP: {motivo_cap}.")
        return
    if ip_pub:
        res["ip_publica"] = ip_pub
        res["ip_wan"] = ip_pub
        print(f"[i] IP pública del equipo: {ip_pub}")
    else:
        print("[i] No se pudo obtener la IP pública (el equipo no la "
              "expuso por esta vía); el resto del reporte queda igual.")


def conectar_p2p_por_tunel(sdk_manager, serial, usuario, password, espera_max=45):
    """Audita un equipo por número de serie abriendo un túnel P2P y haciendo el
    login NetSDK contra 127.0.0.1 (como la opción 4).

    Preferentemente usa dh-fwd, que soporta las dos nubes de Dahua: perfil
    'dmss' (Dolink; equipos registrados vía DMSS o posteriores a 2024.07) y
    'smartpss' (easy4ip; equipos clásicos). Prueba dmss y luego smartpss de
    forma automática — el equipo solo responde en la nube donde se registró, el
    otro da 404. Si dh-fwd no está disponible (falta bin/dh-fwd.exe), cae al
    túnel Python heredado (solo easy4ip)."""
    aviso = _aviso_fallos_login(serial)
    if aviso:
        print(f"[!] {aviso}.")
    aviso = aviso_programas_p2p()
    if aviso:
        print(f"[!] {aviso}.")
        log.info("P2P %s: %s", serial, aviso)
    exe = _ruta_dhfwd()
    if exe:
        orden = _nube_del_serial(serial)
        primera = "Dolink/DMSS" if orden[0] == "dmss" else "easy4ip/SmartPSS"
        print(f"[i] Sondeo de nube para {serial}: se prueba primero {primera}.")
        # Puerto NetSDK real del equipo (algunos lo tienen cambiado del 37777).
        puerto_netsdk = _puerto_netsdk_nube(serial)
        if puerto_netsdk != 37777:
            print(f"[i] La nube informa que este equipo tiene el NetSDK en el puerto "
                  f"{puerto_netsdk} (no el 37777 de fábrica); se reenvía a ese.")
        mudo = _sdk_mudo(serial)
        if mudo:
            print(f"[i] En auditorías anteriores el NetSDK de {serial} no respondió por el "
                  f"túnel (desde {mudo['fecha']}); voy directo a la web del equipo.")
            if mudo.get("sin_auth"):
                _CANAL_SIN_AUTH.add((serial, mudo["perfil"]))
            res_web = _auditar_por_tunel_web(
                exe, serial, usuario, password, mudo["perfil"],
                capturar=getattr(sdk_manager, "capturar_imagenes", False))
            if res_web:
                _completar_ip_publica(res_web, exe, serial, usuario, password, mudo["perfil"])
                _registrar_login(serial, ok=True)
                return res_web, None
            print("[i] La web tampoco respondió; pruebo de nuevo el camino completo.")
            _marcar_sdk_mudo(serial, None)
        fallos = {}
        for perfil in orden:
            nube = "Dolink/DMSS" if perfil == "dmss" else "easy4ip/SmartPSS"
            print(f"[i] Abriendo túnel P2P para {serial} vía dh-fwd (nube {nube}, "
                  f"puede tardar unos segundos)...")
            estado, res = _intentar_dhfwd_una_vez(
                sdk_manager, exe, serial, usuario, password, perfil, espera_max,
                puerto_netsdk)
            if estado == "ok":
                res = _completar_auditoria(
                    sdk_manager, res,
                    lambda p=perfil: _intentar_dhfwd_una_vez(
                        sdk_manager, exe, serial, usuario, password, p, espera_max,
                        puerto_netsdk))
                faltan = _datos_faltantes(res, getattr(sdk_manager, "capturar_imagenes", False))
                if len(faltan) >= 2 or "eventos_log" in faltan:
                    _completar_por_web_tunel(res, exe, serial, usuario, password,
                                             getattr(sdk_manager, "capturar_imagenes", False))
                if getattr(sdk_manager, "capturar_imagenes", False) and not res.get("capturas") \
                        and not _ninguna_camara_conectada(res.get("estado_camaras")):
                    # Ni la captura del SDK ni el video dieron imagen (visto real
                    # 01/11/2026, NVR5216): se prueba la web del equipo por un
                    # túnel corto al puerto HTTP (snapshot.cgi).
                    capturas = _capturas_por_tunel_web(exe, serial, usuario, password, perfil, res)
                    if capturas:
                        res["capturas"] = capturas
                        res["revision_imagenes"] = revisar_capturas(capturas)
                print("[i] Comprobando si el equipo acepta el túnel P2P sin contraseña...")
                time.sleep(2)  # que el equipo libere el canal del túnel anterior
                res["p2p_sin_auth"] = _p2p_acepta_sin_clave(exe, serial, perfil, puerto_netsdk)
                if res["p2p_sin_auth"]:
                    print(f"    {res['p2p_sin_auth']}")
                _completar_ip_publica(res, exe, serial, usuario, password, perfil)
                _registrar_login(serial, ok=True)
                return res, None
            if estado == "cred":
                # Ni la otra nube, ni el túnel heredado, ni el login por TCP: con la
                # contraseña mala todos fallan igual y solo gastan tiempo e intentos.
                print(f"[-] El equipo rechazó el usuario o la contraseña (403 de la nube "
                      f"{nube}). Revisa la contraseña y vuelve a intentarlo.")
                print(f"    No se prueban otras nubes ni el túnel heredado, para no bloquear "
                      f"la cuenta de {serial}.")
                _registrar_login(serial, ok=False)
                return None, MOTIVO_CREDENCIALES
            if "túnel abierto pero el login" in str(res or ""):
                res_web = _auditar_por_tunel_web(
                    exe, serial, usuario, password, perfil,
                    capturar=getattr(sdk_manager, "capturar_imagenes", False))
                if res_web:
                    _marcar_sdk_mudo(serial, perfil)
                    _completar_ip_publica(res_web, exe, serial, usuario, password, perfil)
                    _registrar_login(serial, ok=True)
                    return res_web, None
            print(f"[i] La nube {nube} no conectó ({res}).")
            fallos[perfil] = str(res or "").lower()
        # El túnel heredado solo usa easy4ip: si esa nube no ve el equipo, no
        # sirve de nada (y tarda). Visto real 31/10/2026 (3M0000MPAZ00012):
        # easy4ip 404 y DMSS "randsalt: Info field absent" = fuera de línea.
        if _en_linea_easy4ip(serial) is False:
            dmss = fallos.get("dmss", "")
            if any(p in dmss for p in ("info field absent", "doesn't exist", "turned off",
                                       "not online", "offline")):
                print(f"[-] {serial} no está en línea en ninguna nube de Dahua: está apagado, "
                      f"sin internet o con el P2P desactivado.")
                return None, "Fuera de línea en las dos nubes (apagado, sin internet o P2P desactivado)"
            print(f"[-] dh-fwd no conectó y la nube easy4ip no ve el equipo; no se prueba el "
                  f"túnel heredado (solo usa esa nube).")
            return None, f"No conectó por P2P (DMSS: {fallos.get('dmss') or 'sin detalle'})"
        print(f"[-] dh-fwd no conectó en ninguna nube para {serial}; pruebo el túnel heredado.")
    else:
        print("[i] dh-fwd no disponible (falta bin/dh-fwd.exe); uso el túnel P2P heredado.")

    return _conectar_p2p_tunel_python(sdk_manager, serial, usuario, password, espera_max)


def _conectar_p2p_tunel_python(sdk_manager, serial, usuario, password, espera_max=40):
    """Túnel P2P heredado en Python (tunel_37777.py, solo nube easy4ip). Es el
    fallback cuando dh-fwd no está presente. Prueba modo directo y luego relay
    (para NAT cerrado). Si el equipo rechaza la contraseña, corta sin
    reintentar. Si el túnel tampoco está, cae al login P2P clásico del SDK."""
    ok, motivo = _tunel_disponible()
    if not ok:
        print(f"[i] Túnel P2P no disponible ({motivo}). Se intenta el login P2P del SDK.")
        r = sdk_manager.conectar_p2p(serial, usuario, password)
        return r, (None if r else "Túnel no disponible; login P2P del SDK falló")

    # (modo, intentos). Directo primero (más común), relay después (NAT cerrado).
    plan = [("direct", 2), ("relay", 2)]
    for modo, intentos in plan:
        etiqueta = "relay" if modo == "relay" else "directo"
        for intento in range(1, intentos + 1):
            if modo == "direct" and intento == 1:
                print(f"[i] Abriendo túnel P2P para {serial} (modo directo, puede tardar unos segundos)...")
            elif modo == "relay" and intento == 1:
                print(f"[i] El modo directo no abrió; probando modo relay (para NAT cerrado)...")
            else:
                print(f"[i] Reintentando túnel en modo {etiqueta} ({intento}/{intentos})...")

            estado, res = _intentar_tunel_una_vez(
                sdk_manager, serial, usuario, password, modo, espera_max)

            if estado == "ok":
                _registrar_login(serial, ok=True)
                return res, None
            if estado == "cred":
                print(f"[-] El equipo {serial} rechazó el usuario/contraseña, así que no se "
                      f"reintenta (para no gastar intentos ni bloquear la cuenta).")
                print(f"    Verificá las credenciales de ese equipo.")
                _registrar_login(serial, ok=False)
                return None, MOTIVO_CREDENCIALES
            # "fail": pausa para que el equipo libere el canal y se reintenta.
            time.sleep(3)

    print(f"[-] No se pudo abrir el túnel P2P para {serial} (ni directo ni relay).")
    print(f"    (logs del túnel en {os.path.join(os.path.dirname(_ruta_log_tunel(0)), 'dh_tunel_*.log')})")
    return None, "No conectó por P2P (apagado / sin internet / NAT cerrado / no es serial P2P)"


def opcion_reporte_rapido(sdk_manager, modo_seguridad):
    """Opción 11 (y opción 4 del portable): reporte rápido por número de serie,
    IP:puerto, Excel o eligiendo de la red local, con usuario y contraseña."""
    # Usa el modo elegido al abrir la sesión; las imágenes de los
    # canales van siempre, aunque la sesión se abrió sin ellas.
    objetivos = []
    # Pedido 15/11/2026: como en la 18, elegir de los equipos de la
    # red local; cada uno va por su IP local y su puerto NetSDK.
    de_mi_red = _entrada(
        "¿Ver los equipos de tu red local para elegir (s/n, por defecto n)? "
    ).strip().lower() == "s"
    if de_mi_red:
        objetivos = _objetivos_de_mi_red(sdk_manager)
        for o in objetivos:  # claves de una vuelta anterior, no
            _DATOS_FILA_EXCEL.pop(o, None)
    for _ in range(0 if de_mi_red else 3):
        texto = _entrada("Número de serie, IP[:puerto] (37777 por defecto), o "
                         "'excel' para varios equipos: ").strip().strip('"')
        if not texto:
            break
        if texto.lower() in ("excel", "xlsx") or texto.lower().endswith(".xlsx"):
            ruta = texto if texto.lower().endswith(".xlsx") else elegir_archivo_excel()
            objetivos = _objetivos_desde_excel(ruta) if ruta else []
            objetivos = _elegir_de_la_lista(objetivos, _nombre_objetivo)
            break
        objetivo = _objetivo_reporte(texto)
        if objetivo:
            objetivos = [objetivo]
            break
        print("[-] Eso no parece un número de serie ni una IP[:puerto]. Probá de nuevo.")
    if not objetivos:
        print("[-] No se indicó ningún equipo.")
        return
    if all((_DATOS_FILA_EXCEL.get(o) or {}).get("password") for o in objetivos):
        usuario, password = None, None  # cada equipo trae los suyos
    elif de_mi_red and len(objetivos) > 1 and _entrada(
            "¿Mismo usuario y contraseña para todos (S/n)? ").strip().lower() in (
            "n", "no"):
        usuario, password = _credenciales_por_equipo(objetivos)
    else:
        if len(objetivos) > 1:
            print("[i] Usuario y contraseña para los equipos que no los traen en el Excel:")
        usuario, password = pedir_credenciales()
    _pedir_credenciales_camaras(usuario, password)
    cliente, tecnico, sitio, destinatario = _pedir_cliente_y_tecnico()
    tipicos = _entrada(
        "¿Probar también los ~100 puertos típicos de la IP pública del equipo? Detrás del "
        "router puede haber otros aparatos del cliente (S/n): ").strip().lower() not in (
        "n", "no")
    portada = {"cliente": cliente, "autor": tecnico, "sitio": sitio,
               "destinatario": destinatario, "puertos_tipicos": tipicos,
               # opción 11: hay alguien delante (ver _hay_operador_un_equipo)
               "_operador_presente": True}
    hubo = False
    try:
        if len(objetivos) > 1:
            hubo = _reporte_rapido_lote(sdk_manager, objetivos, usuario, password,
                                        modo_seguridad, portada=portada)
        else:
            hubo = _auditar_y_guardar_reporte(sdk_manager, objetivos[0], usuario,
                                              password, modo_seguridad,
                                              portada=portada)
    except KeyboardInterrupt:
        print("\n[i] Operación cancelada; se vuelve al menú.")
    except Exception as e:
        log.exception("Error no controlado en la opción 11")
        print(f"\n[-] Error inesperado: {e}")
    return hubo


_USO_REPORTE = """Uso: netsd.py --reporte SERIE|IP[:PUERTO]|LISTA.xlsx USUARIO [CONTRASEÑA] [opciones]

Audita un equipo por número de serie (P2P, como la opción 5) o por IP/dominio
y puerto NetSDK (37777 si no se indica, como la opción 4) y guarda el CSV y el
informe Word sin hacer ninguna pregunta. Con un Excel (un serial o IP por fila
en la primera columna, mismas credenciales para todos) hace un informe por
equipo y uno consolidado (lote_fecha). Si no se pasa la contraseña, se toma
de la variable DAHUA_PASSWORD o, si tampoco está, se pide una sola vez.

Opciones:
  --salida CARPETA   dónde guardar los archivos (por defecto: reportes\\ junto al programa)
  --inventario       Modo Información/Inventario (por defecto: Ciberseguridad)
  --sin-imagenes     no incluir la imagen de cada canal en el Word (por defecto sí)"""


def _objetivo_reporte(texto):
    """Interpreta lo que se escribió en el reporte rápido. Un número de serie
    (solo letras y números) va por P2P; una IP o dominio (lleva punto),
    opcionalmente con ':puerto', va por NetSDK TCP directo (37777 si no se
    indica). Devuelve ("serie", SERIE, None), ("ip", host, puerto) o None."""
    texto = (texto or "").strip()
    if re.fullmatch(r"[A-Za-z0-9]{8,20}", texto):
        return ("serie", texto.upper(), None)
    m = re.fullmatch(r"([A-Za-z0-9.\-]*\.[A-Za-z0-9.\-]+)(?::(\d{1,5}))?", texto)
    if m:
        puerto = int(m.group(2)) if m.group(2) else 37777
        if 0 < puerto < 65536:
            return ("ip", m.group(1), puerto)
    return None


# Usuario/contraseña/cliente propios de cada equipo del Excel del lote
# (columnas opcionales). Solo en memoria durante la sesión.
_DATOS_FILA_EXCEL = {}
# También en inglés: con el programa en inglés las plantillas salen con encabezados en inglés.
_COLUMNAS_EXCEL = {"usuario": ("usuario", "user", "username"),
                   "password": ("contraseña", "contrasena", "password", "clave", "pass"),
                   "cliente": ("cliente", "client", "nombre cliente", "nombre del cliente",
                               "customer", "client name", "customer name"),
                   "sitio": ("sitio", "ubicación", "ubicacion", "lugar", "dirección", "direccion",
                             "site", "location", "place", "address")}


def _datos_por_fila_excel(ruta):
    """{serial o IP de la 1ª columna: {usuario, password, cliente}} si el
    Excel trae una fila de encabezados con esas columnas; si no, {}."""
    if not OPENPYXL_DISPONIBLE:
        return {}
    try:
        wb = openpyxl.load_workbook(ruta, read_only=True, data_only=True)
        filas = [f for f in wb.active.iter_rows(values_only=True) if f and f[0] is not None]
        wb.close()
    except Exception:
        log.debug("Excel sin columnas extra", exc_info=True)
        return {}
    if not filas:
        return {}
    cabecera = [str(c or "").strip().lower() for c in filas[0]]
    columnas = {campo: next((i for i, c in enumerate(cabecera) if c in nombres), None)
                for campo, nombres in _COLUMNAS_EXCEL.items()}
    if all(i is None for i in columnas.values()):
        return {}
    datos = {}
    for fila in filas[1:]:
        valores = {campo: str(fila[i]).strip() for campo, i in columnas.items()
                   if i is not None and i < len(fila) and fila[i] not in (None, "")}
        for campo in ("cliente", "sitio"):  # la contraseña y el usuario, tal cual
            if campo in valores:
                valores[campo] = valores[campo].upper()
        if valores:
            datos[str(fila[0]).strip()] = valores
    return datos


def _elegir_de_la_lista(elementos, nombre=str, preguntar=None):
    """Con varios equipos cargados de un Excel, los lista numerados y deja
    auditar solo algunos (pedido 26/11/2026): '1,3,5', rangos '2-4', o Enter / T
    para todos (como antes). Devuelve los elegidos, en el orden de la lista."""
    if len(elementos) <= 1:
        return list(elementos)
    preguntar = preguntar or _entrada
    print()
    for i, e in enumerate(elementos, 1):
        print(f"  {i}. {nombre(e)}")
    while True:
        eleccion = preguntar("¿Cuáles auditar? Números separados por comas, rangos (2-4), "
                             "o Enter / T para todos: ").strip().lower()
        if eleccion in ("", "t", "todos"):
            return list(elementos)
        numeros, malos = set(), []
        for parte in re.split(r"[\s,;]+", eleccion):
            m = re.fullmatch(r"(\d+)(?:-(\d+))?", parte)
            if not m:
                if parte:
                    malos.append(parte)
                continue
            desde, hasta = int(m.group(1)), int(m.group(2) or m.group(1))
            if desde > hasta:
                desde, hasta = hasta, desde
            fuera = [n for n in range(desde, hasta + 1) if not 1 <= n <= len(elementos)]
            if fuera:
                malos.append(parte)
            numeros.update(n for n in range(desde, hasta + 1) if 1 <= n <= len(elementos))
        if malos or not numeros:
            print(f"[-] No entiendo {', '.join(malos) or eleccion}: usa números del 1 al "
                  f"{len(elementos)}, por ejemplo 1,3,5 o 2-4.")
            continue
        elegidos = [e for i, e in enumerate(elementos, 1) if i in numeros]
        print(f"[i] Se auditan {len(elegidos)} de {len(elementos)} equipo(s).")
        return elegidos


def _objetivos_desde_excel(ruta):
    """Lista de equipos (seriales y/o IP[:puerto], uno por fila en la primera
    columna) para el reporte rápido en lote. Avisa de las filas que no
    entiende y quita repetidos."""
    objetivos, malos = [], []
    por_fila = _datos_por_fila_excel(ruta)
    for texto in cargar_lista_desde_excel(ruta, "Serial o IP"):
        objetivo = _objetivo_reporte(str(texto))
        if not objetivo:
            malos.append(str(texto))
        elif objetivo not in objetivos:
            objetivos.append(objetivo)
            if por_fila.get(str(texto).strip()):
                _DATOS_FILA_EXCEL[objetivo] = por_fila[str(texto).strip()]
    con_clave = sum(1 for o in objetivos if (_DATOS_FILA_EXCEL.get(o) or {}).get("password"))
    if con_clave:
        print(f"[i] {con_clave} equipo(s) con usuario/contraseña propios en el Excel.")
    if malos:
        print(f"[!] Se ignoran {len(malos)} fila(s) que no son serie ni IP: "
              f"{', '.join(malos[:5])}{'...' if len(malos) > 5 else ''}")
    print(f"[i] {len(objetivos)} equipo(s) en la lista.")
    return objetivos


def _credenciales_por_equipo(objetivos, pedir=None):
    """Usuario y contraseña de cada equipo, uno por uno (opción 11 con equipos
    de la red local). Quedan en _DATOS_FILA_EXCEL como si vinieran de un Excel,
    así el lote usa los de cada uno. Devuelve (None, None): no hay generales."""
    pedir = pedir or pedir_credenciales
    for objetivo in objetivos:
        print(f"[i] Equipo {_nombre_objetivo(objetivo)}:")
        usuario, password = pedir()
        _DATOS_FILA_EXCEL[objetivo] = dict(_DATOS_FILA_EXCEL.get(objetivo) or {},
                                           usuario=usuario, password=password)
    return None, None


def _nombre_objetivo(objetivo):
    tipo, destino, puerto = objetivo
    return destino if tipo == "serie" else f"{destino}:{puerto}"


# Por qué falló el último _auditar_y_guardar_reporte (None si hubo informe): la ventana
# del verificador lo mira para volver a pedir la contraseña si el equipo la rechazó.
_ULTIMO_MOTIVO_REPORTE = {"motivo": None}


def ultimo_motivo_reporte():
    """Motivo del último reporte que no se generó (None si se generó)."""
    return _ULTIMO_MOTIVO_REPORTE["motivo"]


def _auditar_y_guardar_reporte(sdk_manager, objetivo, usuario, password, modo_seguridad,
                               salida=None, imagenes=True, portada=None):
    """Reporte rápido de un equipo: lo audita y guarda <equipo>_fecha.csv/.docx
    en 'salida'. Devuelve True si hubo informe."""
    _ULTIMO_MOTIVO_REPORTE["motivo"] = None
    fila_excel = _DATOS_FILA_EXCEL.get(objetivo) or {}
    usuario = fila_excel.get("usuario") or usuario or "admin"
    password = fila_excel.get("password") or password
    if fila_excel.get("cliente"):
        portada = dict(portada or {}, cliente=fila_excel["cliente"])
    if fila_excel.get("sitio"):
        portada = dict(portada or {}, sitio=fila_excel["sitio"])
    res, motivo = _auditar_objetivo_rapido(sdk_manager, objetivo, usuario, password,
                                           modo_seguridad, imagenes)
    _ULTIMO_MOTIVO_REPORTE["motivo"] = None if res else motivo
    if not res:
        return False
    resumen = None
    if objetivo[0] == "serie":
        detalle = "relay" if "relay" in res.get("metodo", "") else "directo"
        resumen = [{"n": 1, "serial": objetivo[1], "ok": True, "motivo": f"Conectado ({detalle})"}]
    _guardar_reporte_rapido([res], modo_seguridad, resumen, salida, _nombre_objetivo(objetivo),
                            portada=portada)
    return True


def _escribir_usuarios_txt(dev, ruta):
    """Todo lo leído de cada usuario del equipo en texto, para revisarlo a
    mano. Las contraseñas nunca: solo si el equipo las entrega, cuántos
    caracteres tienen y en qué forma."""
    lista = dev.get("_usuarios_lista") or []
    if not lista:
        return False
    filas = {f["usuario"]: f for f in (dev.get("usuarios_auditoria") or [])}
    usado = dev.get("usuarios")  # cuenta con la que se entró a auditar
    lineas = [f"Usuarios de {dev.get('serial') or dev.get('destino')} "
              f"({dev.get('modelo') or 'modelo desconocido'}) - {datetime.now():%Y-%m-%d %H:%M}",
              "Las contraseñas NO se incluyen: solo si el equipo las entrega y su forma.", ""]
    for u in lista:
        f = filas.get(u["nombre"], {})
        lineas += [
            f"Usuario: {u['nombre']}",
            f"  ID: {u.get('id')}   Grupo: {u['grupo']} (ID {u.get('id_grupo')})",
            f"  Permisos ({u.get('n_permisos', 0)}): {u['permisos']}",
            f"  Permisos tal cual los da el equipo: {', '.join(u.get('permisos_crudos') or []) or '—'}",
            f"  Creado: {f.get('creado', '—')}",
            f"  Último acceso (7 días): {f.get('ultimo', '—')}",
            f"  Contraseña entregada en la consulta: "
            + (f"SÍ, {u.get('largo_clave')} caracteres, {u.get('clave_formato') or 'forma desconocida'}"
               if u.get("clave_visible") else "no"),
        ]
        # Huella de la clave (no la clave): para ver si la misma se repite en
        # otras cuentas o en otros equipos. La de la cuenta usada para entrar
        # no se muestra; solo se dice si otra cuenta comparte esa misma clave.
        if u.get("clave_huella") and u["nombre"] != usado:
            mismas = [x["nombre"] for x in lista if x is not u
                      and x.get("clave_huella") == u["clave_huella"] and x["nombre"] != usado]
            lineas.append(f"  Huella de la contraseña: {u['clave_huella']}"
                          + (f" (igual a la de: {', '.join(mismas)})" if mismas else ""))
            if u.get("clave_igual_a_la_usada"):
                lineas.append(f"  ¡Usa la MISMA contraseña que '{usado}'!")
        lineas += [
            f"  Sesiones simultáneas: {'sí' if u.get('multisesion') else 'no'}",
            f"  Nota de la cuenta: {u.get('nota') or '—'}",
            f"  Observaciones: {f.get('obs', '—')}",
            "",
        ]
    import idioma  # en inglés o país Genérico, el .txt también
    with open(ruta, "w", encoding="utf-8") as fh:
        fh.write(idioma.traducir("\n".join(lineas)))
    return True


# Alertas que se repiten al final del reporte rápido, en rojo, para que no
# queden escondidas dentro del Word.
_ALERTAS_A_LA_VISTA = ("USUARIO NUEVO", "CUENTAS CON SEÑALES DE ATAQUE", "CUENTAS SOSPECHOSAS",
                       "TÚNEL P2P SIN CONTRASEÑA", "LOGIN DEL EQUIPO ABIERTO EN INTERNET")


def _rojo(texto):
    """Texto en rojo si la consola lo admite (Windows 10+ con VT activado)."""
    if not getattr(_rojo, "listo", None):
        _rojo.listo = "no"
        try:
            if os.name == "nt":
                k32 = ctypes.windll.kernel32
                h = k32.GetStdHandle(-11)
                modo = ctypes.c_uint32()
                if k32.GetConsoleMode(h, ctypes.byref(modo)) and \
                        k32.SetConsoleMode(h, modo.value | 0x0004):
                    _rojo.listo = "sí"
            elif sys.stdout.isatty():
                _rojo.listo = "sí"
        except Exception:
            pass
    return f"\033[91m{texto}\033[0m" if _rojo.listo == "sí" else texto


def _avisar_en_consola(resultados):
    """Al terminar el reporte: las alertas de compromiso y de cuentas nuevas,
    a la vista en la consola (además de en el informe)."""
    for dev in resultados:
        graves = [a for a in dev.get("alertas") or [] if any(p in a for p in _ALERTAS_A_LA_VISTA)]
        if not graves:
            continue
        equipo = dev.get("serial") or dev.get("destino")
        print(_rojo(f"[!!] ATENCIÓN en {equipo}:"))
        for alerta in graves:
            print(_rojo(f"     • {alerta[:220]}{'…' if len(alerta) > 220 else ''}"))


# Registro de entregas encadenado: cada fila guarda la huella de la anterior y
# la suya, así que borrar o cambiar una entrega rompe la cadena.
_CABECERA_REGISTRO = ["Fecha", "Copia", "Cliente", "Destinatario", "Técnico", "Equipos",
                      "Archivo", "SHA-256", "Huella anterior", "Huella de la fila"]


def _ruta_registro_entregas():
    return os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                        "DahuaAuditor", "registro_entregas.csv")


def _hash_fila_registro(fila):
    return hashlib.sha256(";".join(fila).encode("utf-8")).hexdigest()


def _leer_registro_entregas(ruta):
    """Filas del registro (sin cabecera). Un registro con el formato anterior
    (sin cadena) se aparta como registro_entregas_v1.csv y se empieza uno nuevo."""
    if not os.path.exists(ruta):
        return []
    with open(ruta, newline="", encoding="utf-8-sig") as f:
        filas = list(csv.reader(f, delimiter=";"))
    if filas and filas[0] != _CABECERA_REGISTRO:
        os.replace(ruta, ruta.replace(".csv", f"_v1_{datetime.now():%Y%m%d%H%M%S}.csv"))
        return []
    return filas[1:]


def _registrar_entrega(base, resultados, portada=None):
    """Registro de copias entregadas en esta PC (registro_entregas.csv): fecha,
    nº de copia, cliente, destinatario, equipos y la huella SHA-256 de cada
    archivo. Si una copia aparece donde no debe, se sabe de cuál se trata."""
    ruta = _ruta_registro_entregas()
    huellas = []
    try:
        with open(base + _sufijo("_huellas") + ".txt", encoding="utf-8") as f:
            huellas = [l.split(None, 1) for l in f if re.match(r"[0-9a-f]{64}\s", l)]
    except OSError:
        pass
    try:
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        filas = _leer_registro_entregas(ruta)
        anterior = filas[-1][-1] if filas else "0" * 64
        nueva = not filas
        with open(ruta, "a", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            if nueva:
                w.writerow(_CABECERA_REGISTRO)
            comun = [f"{datetime.now():%Y-%m-%d %H:%M}", f"{_COPIA['numero']}-{_COPIA['codigo']}",
                     (portada or {}).get("cliente") or "", _COPIA.get("destinatario") or "",
                     (portada or {}).get("autor") or "",
                     ", ".join(str(d.get("serial") or d.get("destino")) for d in resultados)]
            for huella, archivo in huellas or [("", "")]:
                fila = comun + [archivo.strip(), huella, anterior]
                anterior = _hash_fila_registro(fila)
                w.writerow(fila + [anterior])
        print(f"[i] Copia nº {_COPIA['numero']}-{_COPIA['codigo']} anotada en el registro de "
              f"entregas ({ruta}).")
    except OSError:
        log.debug("No se pudo anotar la entrega", exc_info=True)


# ---------------------------------------------------------------------------
# Opción 16: entrega de grabaciones a Fuerzas y Cuerpos de Seguridad o a un
# juzgado (LOPDGDD art. 22.3). Solo lectura en el equipo: descarga el tramo,
# calcula las huellas y genera el acta; no borra ni cambia nada.
# ---------------------------------------------------------------------------

_CABECERA_CESIONES = ["Fecha", "Acta", "Cliente", "Sitio", "Equipo", "Solicitante",
                      "Diligencias", "Canal", "Desde", "Hasta", "Archivo", "Bytes", "SHA-256",
                      "Huella anterior", "Huella de la fila"]


_LETRA_TIPO = {"R": "continua", "M": "movimiento", "A": "alarma", "H": "manual",
               "F": "evento inteligente", "E": "evento", "P": "evento inteligente"}
_EVENTO_TIPO = {"videomotion": "movimiento", "smdtypehuman": "SMD persona",
                "smdtypevehicle": "SMD vehículo", "crosslinedetection": "cruce de línea",
                "crossregiondetection": "intrusión", "alarmlocal": "alarma",
                "trafficjunction": "matrícula (ANPR)", "videoblind": "sabotaje"}


# Máscara del calendario de grabación (config 'Record', TimeSection "máscara
# HH:MM:SS-HH:MM:SS"): bit 0 continua, bit 1 movimiento, bit 2 alarma, bit 3
# movimiento y alarma (API HTTP de Dahua; el crudo queda en el log para
# comprobarlo con cada firmware).
_BITS_CALENDARIO = ((1, "continua"), (2, "movimiento"), (4, "alarma"), (8, "movimiento y alarma"))


def _calendario_canal(tabla_record, canal, dia):
    """[(desde, hasta, {tipos})] programados para ese canal (1-based) ese día.
    None si la config no se entiende."""
    if isinstance(tabla_record, dict):
        tabla_record = tabla_record.get("table", tabla_record.get("Record", tabla_record))
    if isinstance(tabla_record, dict):
        tabla_record = [tabla_record.get(str(i), tabla_record.get(i)) for i in range(len(tabla_record))]
    try:
        canal_cfg = tabla_record[canal - 1]
        secciones = canal_cfg["TimeSection"][(dia.weekday() + 1) % 7]  # 0 = domingo
    except (IndexError, KeyError, TypeError):
        return None
    salida = []
    for sec in secciones if isinstance(secciones, list) else []:
        m = re.match(r"\s*(\d+)\s+(\d{1,2}):(\d{2}):(\d{2})-(\d{1,2}):(\d{2}):(\d{2})", str(sec))
        if not m:
            continue
        mascara = int(m.group(1))
        tipos = {n for b, n in _BITS_CALENDARIO if mascara & b}
        if not tipos:
            continue
        base = datetime.combine(dia.date() if isinstance(dia, datetime) else dia, datetime.min.time())
        a = base + timedelta(hours=int(m.group(2)), minutes=int(m.group(3)), seconds=int(m.group(4)))
        b = base + timedelta(hours=int(m.group(5)), minutes=int(m.group(6)), seconds=int(m.group(7)))
        if b > a:
            salida.append((a, b, tipos))
    return salida


def _texto_modo(tipos):
    if not tipos:
        return "sin grabación programada"
    if tipos == {"continua"}:
        return "continua"
    if "continua" in tipos:
        return "mixta (continua y " + ", ".join(sorted(tipos - {"continua"})) + ")"
    return "solo por eventos (" + ", ".join(sorted(tipos)) + ")"


_PALABRAS_ENERGIA = ("apagar", "apagado", "reinici", "encend", "arranque", "shutdown", "reboot",
                     "boot", "power", "corte de", "disco", "hdd", "error de disco")


_PALABRAS_CAMBIO_HORA = ("hora", "time", "ntp", "horario", "dst", "reloj")
_NO_CAMBIO_HORA = ("login", "conectado", "apagar", "apagado", "encend", "reinici", "shutdown",
                   "boot", "timeout", "tiempo de espera")


_RE_SERIAL = re.compile(r"^[A-Z0-9]{8,24}$")


def _seriales_de_texto(texto):
    """Números de serie escritos (separados por espacios, comas o ;) o, si es la
    ruta de un .txt/.csv/.xlsx, los de ese archivo (primera columna que los tenga)."""
    texto = texto.strip().strip('"')
    palabras = []
    if os.path.isfile(texto):
        if texto.lower().endswith((".xlsx", ".xlsm")):
            from openpyxl import load_workbook
            libro = load_workbook(texto, read_only=True, data_only=True)
            for hoja in libro.worksheets:
                # La hoja de ayuda de las plantillas trae ejemplos que no son equipos.
                if hoja.title.strip().lower() in ("instrucciones", "instructions"):
                    continue
                for fila in hoja.iter_rows(values_only=True):
                    palabras += [str(v) for v in fila if v is not None]
        else:
            with open(texto, encoding="utf-8-sig", errors="ignore") as f:
                palabras = re.split(r"[\s,;]+", f.read())
    else:
        palabras = re.split(r"[\s,;]+", texto)
    vistos, salida = set(), []
    for p in palabras:
        sn = p.strip().upper()
        if _RE_SERIAL.match(sn) and sn not in vistos:
            vistos.add(sn)
            salida.append(sn)
    return salida


def _visible_en_dolink(exe, serial, espera=20.0):
    """¿La nube Dolink/DMSS (la de los equipos nuevos, que easy4ip no ve) llega
    al equipo? Se pide un canal P2P sin contraseña y se mira solo si el EQUIPO
    contesta (abre, o pide su contraseña); no se entra ni se manda nada.
    True / False / None (sin veredicto)."""
    import tempfile
    puerto_local = _puerto_libre_local()
    log_path = os.path.join(tempfile.gettempdir(), f"dh_fwd_enlinea_{puerto_local}.log")
    cmd = [exe, serial, "--app", "dmss", "--type", "0",
           "--port", f"{puerto_local}:37777", "-y"]
    flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    entorno = {k: v for k, v in os.environ.items() if k != "DH_FWD_PW"}
    # Respuestas que solo puede dar el propio equipo: está conectado.
    del_equipo = ("listening on", "requires authentication", "devpwd", "invalidsalt",
                  "invaliddigest", "no data path", "punch failed")
    log_f = open(log_path, "w", encoding="utf-8", errors="ignore")
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log_f,
                            stderr=subprocess.STDOUT, env=entorno,
                            creationflags=flags, cwd=_carpeta_trabajo_dhfwd())
    try:
        limite = time.monotonic() + espera
        low = ""
        while time.monotonic() < limite:
            try:
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    low = f.read().lower()
            except OSError:
                low = ""
            if any(p in low for p in del_equipo):
                return True
            if proc.poll() is not None:
                break
            time.sleep(0.5)
        if "404" in low or "not found" in low or "offline" in low:
            return False
        log.info("Consulta Dolink de %s sin veredicto; log en %s", serial, log_path)
        return False if proc.poll() is not None else None
    finally:
        _matar(proc)
        try:
            log_f.close()
        except Exception:
            pass


def _equipos_de_mi_red(sdk_manager, quien="opción 18"):
    """Busca los equipos Dahua de esta red local (la misma búsqueda que "Buscar
    en mi red y auditar"). Devuelve [(serial, info del broadcast)], sin
    repetidos y solo los que traen número de serie."""
    # La búsqueda espera 4 s fijos, pero corre en el SDK (DLL): si alguna vez
    # se trabara, se corta a los 30 s en vez de dejar el menú colgado. Hora y
    # cantidad quedan en el log (15/11/2026: no había rastro de la búsqueda).
    caja = {}

    def _buscar():
        try:
            caja["r"] = sdk_manager.buscar_dispositivos_en_red() or []
        except Exception:
            log.info("Búsqueda en la red local falló", exc_info=True)
            caja["r"] = []
    t0 = time.monotonic()
    hilo = threading.Thread(target=_buscar, name="busqueda_red_local", daemon=True)
    hilo.start()
    hilo.join(30)
    if hilo.is_alive():
        log.warning("Búsqueda en la red local sin terminar a los 30 s; se sigue sin ella")
        print("[!] La búsqueda en la red local no terminó en 30 s; se deja.")
    encontrados = caja.get("r") or []
    log.info("Búsqueda en la red local (%s): %d respuesta(s) en %.1f s",
             quien, len(encontrados), time.monotonic() - t0)
    equipos = []
    for e in encontrados:
        sn = str(e.get("serial") or "").strip()
        if re.fullmatch(r"[A-Za-z0-9]{8,24}", sn) and sn not in [x[0] for x in equipos]:
            equipos.append((sn, e))
    if not equipos:
        print("[-] No apareció ningún equipo Dahua con número de serie en esta red local.")
    return equipos


def _nombres_equipos_conocidos():
    """{SERIAL o IP: nombre} de la lista de equipos común del visor y de la
    ventana (visor_equipos.json en %LOCALAPPDATA%, carpeta DahuaAuditor). Vacío si no hay."""
    try:
        import equipos_comunes
        ruta = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                            "DahuaAuditor", "visor_equipos.json")
        lista = equipos_comunes.leer(ruta)
    except Exception:
        log.debug("Sin lista de equipos común", exc_info=True)
        return {}
    nombres = {}
    for eq in lista:
        dire = str(eq.get("direccion") or "").strip().upper()
        nombre = str(eq.get("nombre") or "").strip()
        if dire and nombre:
            nombres.setdefault(dire, nombre)
    return nombres


def _nombre_de_mi_red(nombres, sn, e):
    """Nombre conocido del equipo (por serie o por IP), o ""."""
    ip = e.get("ip_lan") or e.get("destino") or ""
    return nombres.get(sn.upper()) or nombres.get(str(ip).upper()) or ""


def _elegir_de_mi_red(equipos, preguntar=_entrada, uno_solo=False):
    """Lista los equipos encontrados (nombre si se conoce, serie, modelo, IP) y
    deja elegir uno, varios separados por comas o T para todos. Con uno_solo
    (limpieza: cambia el equipo) solo se acepta un número. Devuelve los
    elementos elegidos de 'equipos'."""
    if not equipos:
        return []
    nombres = _nombres_equipos_conocidos()
    print()
    for i, (sn, e) in enumerate(equipos, 1):
        ip = e.get("ip_lan") or e.get("destino") or ""
        nombre = _nombre_de_mi_red(nombres, sn, e)
        print(f"  {i}. {nombre + '  ' if nombre else ''}{sn}  {e.get('modelo') or ''}  {ip}"
              .rstrip())
    if uno_solo:
        eleccion = preguntar("Número del equipo (uno solo; Enter para salir): ").strip()
        if not eleccion:
            return []
        if not eleccion.isdigit() or not 1 <= int(eleccion) <= len(equipos):
            print("[-] Aquí se elige un solo equipo, por su número de la lista.")
            return []
        return [equipos[int(eleccion) - 1]]
    eleccion = preguntar("Número(s) del equipo, separados por comas, o T para todos "
                         "(Enter para salir): ").strip().lower()
    if eleccion in ("t", "todos"):
        return list(equipos)
    elegidos = []
    for parte in re.split(r"[\s,;]+", eleccion):
        if parte.isdigit() and 1 <= int(parte) <= len(equipos):
            eq = equipos[int(parte) - 1]
            if eq not in elegidos:
                elegidos.append(eq)
    return elegidos


def _objetivos_de_mi_red(sdk_manager, preguntar=_entrada):
    """Reporte rápido (opción 11), pedido 15/11/2026: como en la 18, elegir de
    los equipos de la red local. Devuelve objetivos ("ip", ip, puerto) por la
    IP local y el puerto NetSDK que dio el descubrimiento (37777 si no)."""
    equipos = _equipos_de_mi_red(sdk_manager, "opción 11")
    objetivos = []
    for _sn, e in _elegir_de_mi_red(equipos, preguntar):
        objetivo = ("ip",) + _ip_y_puerto_sdk(e)
        if objetivo[1] and objetivo not in objetivos:
            objetivos.append(objetivo)
    return objetivos


def _ip_y_puerto_sdk(e):
    """(IP local, puerto NetSDK) de un equipo del descubrimiento (37777 si no
    lo dio o no es válido)."""
    ip = str(e.get("ip_lan") or e.get("destino") or "").strip()
    try:
        puerto = int(e.get("_puerto_sdk") or 37777)
    except (TypeError, ValueError):
        puerto = 37777
    if not 0 < puerto < 65536:
        puerto = 37777
    return ip, puerto


def comprobar_seriales_nube(seriales):
    """Lo que hace la opción 18 con cada número de serie, sin mostrar la tabla:
    en qué nube está (easy4ip o Dolink/DMSS), si abre el túnel P2P sin
    contraseña (p2pwn) y, si lo abre, si da el video sin contraseña y si tiene
    Telnet. Devuelve la lista de resultados (dicts con "sn", "estado", "nube",
    "detalle", "version", "puertos", "p2pwn", "rtsp_sin_clave", "telnet"), o
    None si no se pudo hablar con ninguna nube. También lo usa el portable."""
    print(f"[i] Consultando {len(seriales)} equipo(s)...\n")
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(seriales))) as hilos:
        resultados = list(hilos.map(estado_nube_p2p, seriales))
    for r in resultados:
        if r["estado"] == "en_linea":
            r["nube"] = "easy4ip"
    # Los equipos nuevos (o dados de alta con DMSS) están en la nube Dolink, que
    # easy4ip no ve: a los que no salieron se les pregunta por esa otra nube.
    faltan = [r for r in resultados if r["estado"] != "en_linea"]
    exe = _ruta_dhfwd() if faltan else None
    if faltan and exe:
        print(f"[i] {len(faltan)} no visible(s) en easy4ip; pregunto a la nube Dolink/DMSS "
              f"(hasta 20 s)...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(faltan))) as hilos:
            vistos = list(hilos.map(lambda r: _visible_en_dolink(exe, r["sn"]), faltan))
        for r, visto in zip(faltan, vistos):
            if visto:
                r.update(estado="en_linea", nube="Dolink/DMSS",
                         detalle="responde por la nube Dolink/DMSS")
            elif visto is None and r["estado"] != "sin_nube":
                r["detalle"] += "; Dolink no dio respuesta clara"
            elif r["estado"] != "sin_nube":
                r.update(estado="fuera_de_linea",
                         detalle="ninguna de las dos nubes lo ve (apagado, sin Internet, "
                                 "P2P desactivado o SN mal escrito)")
    elif faltan:
        print("[i] Sin bin\\dh-fwd.exe solo se consulta easy4ip: los equipos nuevos "
              "(nube Dolink/DMSS) pueden salir como fuera de línea aunque no lo estén.")
    if all(r["estado"] == "sin_nube" for r in resultados):
        print(f"[!] No se pudo hablar con la nube: {resultados[0]['detalle']}.")
        print("    Revisa que esta red tenga Internet y deje salir UDP al puerto 8800.")
        return None
    # ¿Vulnerable a p2pwn? = ¿abre el túnel P2P sin la contraseña del equipo?
    # Solo se abre el túnel y se cierra, como en la auditoría (pedido 10/11/2026).
    vivos = [r for r in resultados if r["estado"] == "en_linea"]
    exe = exe or (_ruta_dhfwd() if vivos else None)
    if vivos and exe:
        seguidas = pruebas_p2p_recientes([r["sn"] for r in vivos])
        varias = {s: n for s, n in seguidas.items() if n >= 2}
        if varias:
            print(f"[!] {', '.join(f'{s} ({n})' for s, n in varias.items())}: ya probado(s) "
                  f"en los últimos {_MINUTOS_PRUEBAS_SEGUIDAS} min. Con pruebas seguidas los "
                  f"equipos pueden contestar «exige contraseña» un rato aunque sean "
                  f"vulnerables: un «no vulnerable» ahora no es seguro.")
        print(f"[i] Compruebo si {len(vivos)} equipo(s) abren el túnel P2P sin contraseña "
              f"(el fallo que aprovecha p2pwn) y, si lo abren, por ese mismo túnel si dan el "
              f"video sin contraseña, si tienen Telnet y qué entrega su web (hasta 1-2 min)...")

        def _p2pwn(r):
            # Un solo túnel por equipo (pedido 11/12/2026): ver _p2p_acepta_sin_clave_una_vez.
            perfil = "smartpss" if r.get("nube") == "easy4ip" else "dmss"
            puerto = (r.get("puertos") or {}).get("privport") or 37777
            extra = {}
            try:
                v = _p2p_acepta_sin_clave(exe, r["sn"], perfil, int(puerto),
                                          puertos=r.get("puertos") or None, extra=extra)
            except Exception as ex:
                log.info("Prueba p2pwn de %s: %s", r["sn"], ex)
                v = None
            return v, extra
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(vivos))) as hilos:
            veredictos = list(hilos.map(_p2pwn, vivos))
        for r, (v, extra) in zip(vivos, veredictos):
            r["p2pwn"] = ("VULNERABLE" if str(v or "").startswith("SÍ")
                          else "no vulnerable" if v else "sin veredicto")
            if r["p2pwn"] != "VULNERABLE":
                continue
            rtsp, telnet = extra.get("rtsp") or "", extra.get("telnet")
            r["rtsp_sin_clave"] = ("sin veredicto" if not _rtsp_con_veredicto(rtsp)
                                   else "SÍ" if "SIN PEDIR CREDENCIALES" in rtsp
                                   else "no")
            r["telnet"] = {"ABIERTO": "ABIERTO", "cerrado": "cerrado"}.get(
                telnet, "sin veredicto")
            if extra.get("ip_publica"):
                r["ip_publica"] = extra["ip_publica"]
            web = extra.get("web") or {}
            if web:
                r["datos_web"] = web
                r["modelo"] = web.get("modelo") or ""
                r["firmware"] = web.get("firmware") or ""
        _aplicar_historial_p2p(vivos, seguidas)
    elif vivos:
        print("[i] Sin bin\\dh-fwd.exe no se puede comprobar si son vulnerables a p2pwn.")
    return resultados


# Historial de la prueba P2P sin contraseña, por número de serie (pedido 11/12/2026).
# Visto real ese día: tras unas diez pruebas seguidas, cuatro equipos de dos redes
# distintas contestaron 403 («exige contraseña») en el mismo segundo, dos de ellos
# VULNERABLES con datos toda la tarde, y a los pocos segundos uno volvió a abrir sin
# contraseña. Un VULNERABLE solo sale si pasan datos sin contraseña (es seguro); un
# 403 suelto no prueba que esté arreglado.
_HISTORIAL_P2P = "historial_p2p.json"
_DIAS_RECORDAR_VULNERABLE = 7
_MINUTOS_PRUEBAS_SEGUIDAS = 15
_candado_historial_p2p = threading.Lock()


def _ruta_historial_p2p():
    """En el portable, junto a sus datos (viaja con el USB, como los informes, pero fuera
    de reportes\\, que se cifra y vacía al cerrar); si no, en %LOCALAPPDATA%\\DahuaAuditor."""
    if _modo_portable():
        return os.path.join(_carpeta_datos_portable(), _HISTORIAL_P2P)
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "DahuaAuditor", _HISTORIAL_P2P)


def _leer_historial_p2p():
    try:
        with open(_ruta_historial_p2p(), encoding="utf-8") as f:
            datos = json.load(f)
        return datos if isinstance(datos, dict) else {}
    except (OSError, ValueError):
        return {}


def _guardar_historial_p2p(historial):
    try:
        ruta = _ruta_historial_p2p()
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "w", encoding="utf-8") as f:
            json.dump(historial, f, ensure_ascii=False, indent=1)
    except OSError:
        log.debug("No se pudo guardar el historial P2P", exc_info=True)


def pruebas_p2p_recientes(seriales, ahora=None, minutos=_MINUTOS_PRUEBAS_SEGUIDAS):
    """{serial: n} con las pruebas P2P sin contraseña de los últimos 'minutos' (solo
    los que tienen alguna)."""
    ahora = time.time() if ahora is None else ahora
    historial = _leer_historial_p2p()
    salida = {}
    for s in seriales:
        s = str(s).upper()
        n = sum(1 for t in (historial.get(s) or {}).get("pruebas") or []
                if isinstance(t, (int, float)) and 0 <= ahora - t < minutos * 60)
        if n:
            salida[s] = n
    return salida


def _fecha_prueba_p2p(epoch):
    return datetime.fromtimestamp(epoch).strftime("%d/%m a las %H:%M")


def _aplicar_historial_p2p(resultados, seguidas=None, ahora=None):
    """Apunta las pruebas P2P de 'resultados' y, con lo que ya se sabía:
    - si un equipo dio VULNERABLE (con datos) hace menos de _DIAS_RECORDAR_VULNERABLE
      días y ahora contesta «exige contraseña», sigue VULNERABLE con un aviso;
    - si ahora no hay veredicto, se recuerda que lo fue;
    - si sale «no vulnerable» tras varias pruebas seguidas, se avisa de que puede no
      ser seguro.
    El aviso queda en r['p2pwn_aviso']. 'seguidas': pruebas_p2p_recientes de antes."""
    ahora = time.time() if ahora is None else ahora
    seguidas = seguidas or {}
    with _candado_historial_p2p:
        historial = _leer_historial_p2p()
        for r in resultados:
            veredicto = r.get("p2pwn")
            if not veredicto:
                continue
            s = str(r["sn"]).upper()
            datos = historial.get(s) if isinstance(historial.get(s), dict) else {}
            antes = datos.get("vulnerable")
            if not isinstance(antes, (int, float)) or \
                    ahora - antes > _DIAS_RECORDAR_VULNERABLE * 86400:
                antes = None
            if veredicto == "VULNERABLE":
                datos["vulnerable"] = ahora
            elif veredicto == "no vulnerable" and antes:
                r["p2pwn"] = "VULNERABLE"
                r["p2pwn_aviso"] = (
                    f"Ahora contesta «exige contraseña», pero el {_fecha_prueba_p2p(antes)} abrió "
                    f"el P2P sin contraseña con datos: se mantiene VULNERABLE. Puede ser un "
                    f"bloqueo por pruebas seguidas (o que lo hayan arreglado): repetir más tarde")
            elif veredicto == "sin veredicto" and antes:
                r["p2pwn_aviso"] = (f"El {_fecha_prueba_p2p(antes)} abrió el P2P sin contraseña "
                                    f"con datos (VULNERABLE)")
            elif veredicto == "no vulnerable" and seguidas.get(s, 0) >= 2:
                r["p2pwn_aviso"] = (
                    f"Probado {seguidas[s]} veces en los últimos {_MINUTOS_PRUEBAS_SEGUIDAS} "
                    f"min: con pruebas seguidas un equipo vulnerable puede contestar «exige "
                    f"contraseña» un rato. Para estar seguro, repetir más tarde")
            datos["pruebas"] = [t for t in datos.get("pruebas") or []
                                if isinstance(t, (int, float)) and 0 <= ahora - t < 86400]
            datos["pruebas"].append(ahora)
            historial[s] = datos
        for s in list(historial):
            d = historial[s] if isinstance(historial[s], dict) else {}
            viejo = not isinstance(d.get("vulnerable"), (int, float)) or \
                ahora - d["vulnerable"] > 30 * 86400
            if viejo and not [t for t in d.get("pruebas") or []
                              if isinstance(t, (int, float)) and ahora - t < 86400]:
                del historial[s]
        _guardar_historial_p2p(historial)


def celda_csv(valor):
    """Sin fórmulas de Excel en los CSV (ver exportar_excel.celda_csv; también la usa
    el visor)."""
    from exportar_excel import celda_csv as _celda
    return _celda(valor)


def _mostrar_seriales_nube(resultados, guardar=None, autorizacion=None):
    """Tabla y avisos de la opción 18. guardar: None pregunta si guardar el CSV
    (con más de un equipo); True lo guarda siempre (portable). autorizacion: la del
    portable (técnico, cliente, fecha), que va en el CSV. Devuelve la ruta del CSV
    o None."""
    seriales = [r["sn"] for r in resultados]
    marcas = {"en_linea": "EN LÍNEA", "fuera_de_linea": "FUERA DE LÍNEA",
              "rechazado": "RECHAZADO", "sin_nube": "SIN RESPUESTA"}
    ancho = max(len(s) for s in seriales)
    for r in resultados:
        linea = f"  {r['sn']:<{ancho}}  {marcas.get(r['estado'], r['estado']):<15}"
        if r["estado"] == "en_linea":
            p = r["puertos"] or {}
            extra = [f"nube {r.get('nube', '')}".strip()]
            if r["version"]:
                extra.append(f"P2P {r['version']}")
            if p:
                extra.append(f"HTTP {p.get('httpport')}, TCP {p.get('privport')}, "
                             f"RTSP {p.get('rtspport')}")
            if r.get("p2pwn"):
                extra.append(f"p2pwn: {r['p2pwn']}")
            if r.get("rtsp_sin_clave"):
                extra.append(f"video sin clave: {r['rtsp_sin_clave']}; Telnet: {r['telnet']}")
            if r.get("modelo") or r.get("firmware"):
                extra.append(" ".join(x for x in (r.get("modelo"), r.get("firmware") and
                                                  f"firmware {r['firmware']}") if x))
            if r.get("ip_publica"):
                extra.append(f"IP pública {r['ip_publica']}")
            linea += "  " + "; ".join(extra)
        else:
            linea += "  " + r["detalle"]
        print(linea)
    en_linea = sum(r["estado"] == "en_linea" for r in resultados)
    print(f"\n[i] {en_linea} de {len(resultados)} en línea ({datetime.now():%d/%m/%Y %H:%M:%S}).")
    print("    'Fuera de línea' no distingue entre apagado, sin Internet, P2P desactivado")
    print("    o número de serie mal escrito: las nubes responden igual en todos esos casos.")
    vulnerables = [r["sn"] for r in resultados if r.get("p2pwn") == "VULNERABLE"]
    if vulnerables:
        print(f"\n[!] VULNERABLE(S) A p2pwn: {', '.join(vulnerables)}")
        print("    Con solo el número de serie cualquiera llega a sus puertos por la nube de")
        print("    Dahua. Actualiza el firmware o desactiva el P2P, y usa contraseñas fuertes.")
        for r in resultados:
            if r.get("rtsp_sin_clave") == "SÍ":
                print(f"[!] {r['sn']}: entrega el VIDEO SIN CONTRASEÑA (RTSP): cualquiera con el "
                      f"serial puede ver las cámaras.")
            if r.get("telnet") == "ABIERTO":
                print(f"[!] {r['sn']}: TELNET ABIERTO: servicio de mantenimiento de fábrica; "
                      f"se cierra actualizando el firmware.")
    for r in resultados:
        web = r.get("datos_web") or {}
        if web.get("info_sin_clave"):
            print(f"[!] {r['sn']}: su web entrega SIN CONTRASEÑA {_lista_datos_web(web)}.")
        if r.get("firmware"):
            cves = vulnerabilidades_de(r.get("modelo"), r["firmware"])
            if cves:
                print(f"[!] {r['sn']}: CVE por su modelo y firmware: {_texto_cves(cves)}")
        if abs(web.get("desfase_hora") or 0) > _DESFASE_HORA_AVISO:
            print(f"[!] {r['sn']}: {_texto_desfase(web['desfase_hora'])}")
        if r.get("p2pwn_aviso"):
            print(f"[!] {r['sn']}: {r['p2pwn_aviso']}.")
        if r.get("ip_publica"):
            print(f"[i] {r['sn']}: se conecta a Internet desde la IP pública {r['ip_publica']}. "
                  f"Para ver qué puertos tiene abiertos ahí, revisar esa IP «Por IP» "
                  f"(con permiso para esa IP).")
    if any(r.get("p2pwn") == "sin veredicto" for r in resultados):
        print("    'sin veredicto': el túnel no respondió a tiempo (enlace inestable); repite.")
    if guardar is None:
        guardar = len(resultados) > 1 and input(
            "\n¿Guardar el resultado en un CSV (s/n, por defecto n)? ").strip().lower() == "s"
    if guardar:
        os.makedirs(_carpeta_reportes(), exist_ok=True)
        ruta = _carpeta_reportes(f"en_linea_{datetime.now():%Y%m%d_%H%M%S}.csv")
        with open(ruta, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["numero_serie", "estado", "nube", "detalle", "version_p2p", "p2pwn",
                        "video_sin_clave", "telnet", "modelo", "firmware",
                        "info_sin_clave", "ip_interna", "mac", "desfase_hora_s", "ip_publica",
                        "aviso_p2p", "consultado"]
                       + (["autorizado_por", "cliente", "fecha_autorizacion"]
                          if autorizacion else []))
            hora = f"{datetime.now():%Y-%m-%d %H:%M:%S}"
            for r in resultados:
                w.writerow([celda_csv(v) for v in (
                    [r["sn"], marcas.get(r["estado"], r["estado"]), r.get("nube", ""),
                     r["detalle"], r["version"], r.get("p2pwn", ""),
                     r.get("rtsp_sin_clave", ""), r.get("telnet", ""),
                     r.get("modelo", ""), r.get("firmware", ""),
                     "SÍ" if (r.get("datos_web") or {}).get("info_sin_clave") else "",
                     (r.get("datos_web") or {}).get("ip_interna", ""),
                     (r.get("datos_web") or {}).get("mac", ""),
                     (r.get("datos_web") or {}).get("desfase_hora", ""),
                     r.get("ip_publica", ""), r.get("p2pwn_aviso", ""), hora]
                    + ([autorizacion.get("tecnico") or "", autorizacion.get("cliente") or "",
                        autorizacion.get("fecha", "")] if autorizacion else []))])
        print(f"[OK] Guardado: {ruta}")
        return ruta
    return None


def _guardar_reporte_rapido(resultados, modo_seguridad, resumen, salida, nombre,
                            consolidado=False, portada=None):
    salida = salida or _carpeta_reportes()
    # Una carpeta por consulta: CLIENTE_EQUIPO_AAAAMMDD_HHMM (espacios a "_").
    ahora = datetime.now()
    cliente = (portada or {}).get("cliente")
    partes = [cliente] if cliente else []
    partes += [nombre, f"{ahora:%Y%m%d_%H%M}"]
    carpeta = re.sub(r'[<>:"/\\|?*\s]+', "_", "_".join(partes)).strip("_.")
    salida = os.path.join(salida, carpeta)
    os.makedirs(salida, exist_ok=True)
    base = os.path.join(salida, f"{nombre.replace(':', '_')}_{ahora:%Y%m%d_%H%M}")
    for dev in resultados:
        if (portada or {}).get("cliente"):
            dev["_cliente"] = portada["cliente"]
        if (portada or {}).get("sitio"):
            dev["_sitio"] = portada["sitio"]
    if not consolidado and len(resultados) == 1:
        try:
            if _escribir_usuarios_txt(resultados[0], base + _sufijo("_usuarios") + ".txt"):
                print(f"[✔] Usuarios guardados en '{base}_usuarios.txt'.")
        except OSError:
            log.debug("No se pudo escribir el txt de usuarios", exc_info=True)
    _COPIA["numero"] = _siguiente_numero_copia()
    _COPIA["destinatario"] = ((portada or {}).get("destinatario") or (portada or {}).get("cliente")
                              or _nombre_equipo_util(resultados))
    _COPIA["codigo"] = _codigo_verificacion_copia(_COPIA["numero"], _COPIA["destinatario"],
                                                  (portada or {}).get("cliente"))
    try:
        gestionar_reportes(resultados, modo_seguridad, resumen,
                           auto={"csv": base + ".csv", "docx": base + ".docx",
                                 "consolidado": consolidado,
                                 **{k: v for k, v in (portada or {}).items() if k != "destinatario"}})
        _registrar_entrega(base, resultados, portada)
    finally:
        _COPIA["numero"] = _COPIA["destinatario"] = _COPIA["codigo"] = None
    print(f"[i] Carpeta del reporte: {salida}")
    if not consolidado:
        for dev in resultados:
            linea_ubic = _linea_ubicacion(dev)
            if linea_ubic:
                quien = "" if len(resultados) == 1 else f" de {dev.get('serial') or dev.get('destino')}"
                print(f"[i] Ubicación{quien}: {linea_ubic}")
        _avisar_en_consola(resultados)


_LOTE_EN_PARALELO = 3  # equipos auditados a la vez en el lote


class _SalidaPorHilo:
    """Reemplaza a sys.stdout durante el lote en paralelo: lo que imprime
    cada hilo de auditoría se junta aparte y se muestra entero al terminar
    ese equipo, en vez de mezclarse línea a línea con los demás."""

    def __init__(self, real):
        self.real = real
        self.buffers = {}

    def write(self, texto):
        buf = self.buffers.get(threading.get_ident())
        if buf is None:
            return self.real.write(texto)
        buf.append(texto)
        return len(texto)

    def flush(self):
        self.real.flush()

    def __getattr__(self, nombre):
        return getattr(self.real, nombre)


def _auditar_en_paralelo(trabajos, auditar, sdk_manager, total):
    """Rinde (trabajo, resultado) a medida que terminan, con hasta
    _LOTE_EN_PARALELO equipos a la vez. Cada hilo usa su propia copia del
    gestor (comparten el NetSDK, que admite varias sesiones a la vez). Los
    informes se guardan en el hilo principal, de a uno."""
    import copy
    if len(trabajos) <= 1 or _LOTE_EN_PARALELO <= 1:
        for trabajo in trabajos:
            print(f"\n[i] === Equipo {trabajo[0]} de {total}: {trabajo[2]} ===")
            yield trabajo, auditar(trabajo, sdk_manager)
        return
    salida = _SalidaPorHilo(sys.stdout)

    def en_hilo(trabajo):
        salida.buffers[threading.get_ident()] = buf = []
        try:
            return auditar(trabajo, copy.copy(sdk_manager))
        finally:
            salida.buffers.pop(threading.get_ident(), None)
            trabajo_texto[trabajo[0]] = "".join(buf)

    trabajo_texto = {}
    print(f"[i] Auditando {len(trabajos)} equipos, {_LOTE_EN_PARALELO} a la vez "
          f"(la salida de cada uno se muestra al terminar)...", flush=True)
    # La consola por un duplicado del descriptor: mientras un hilo silencia
    # la salida de las DLL (fd 1 a NUL), lo del hilo principal sigue viéndose.
    original = sys.stdout
    try:
        consola = open(os.dup(original.fileno()), "w", encoding=original.encoding or "utf-8",
                       errors="replace", buffering=1)
        salida.real = consola
    except (OSError, AttributeError, ValueError):
        consola = None
    sys.stdout = salida
    ejecutor = concurrent.futures.ThreadPoolExecutor(max_workers=_LOTE_EN_PARALELO)
    try:
        futuros = {ejecutor.submit(en_hilo, t): t for t in trabajos}
        for futuro in concurrent.futures.as_completed(futuros):
            trabajo = futuros[futuro]
            print(f"\n[i] === Equipo {trabajo[0]} de {total}: {trabajo[2]} ===")
            print(trabajo_texto.get(trabajo[0], ""), end="")
            yield trabajo, futuro.result()
    finally:
        # Si se corta el lote, los que no empezaron no se auditan; se espera a
        # los que están en curso (cierran sus túneles).
        ejecutor.shutdown(wait=True, cancel_futures=True)
        sys.stdout = original
        if consola:
            consola.close()


def _reporte_rapido_lote(sdk_manager, objetivos, usuario, password, modo_seguridad,
                         salida=None, imagenes=True, portada=None, recoger=None, resumen_out=None):
    """Reporte rápido de una lista de equipos (seriales y/o IP[:puerto]): un
    informe por equipo y, al final, uno consolidado con todos y el resumen de
    conexión. Cada equipo usa el usuario/contraseña/cliente de su fila del
    Excel si los tiene, y si no los generales. Devuelve cuántos conectaron."""
    resultados, resumen = [], []
    total = len(objetivos)
    trabajos = []
    for n, objetivo in enumerate(objetivos, start=1):
        nombre = _nombre_objetivo(objetivo)
        fila_excel = _DATOS_FILA_EXCEL.get(objetivo) or {}
        usuario_eq = fila_excel.get("usuario") or usuario or "admin"
        password_eq = fila_excel.get("password") or password
        portada_eq = dict(portada or {}, _lote=True)  # el informe ENS, solo en el consolidado
        if fila_excel.get("cliente"):
            portada_eq["cliente"] = fila_excel["cliente"]
        if fila_excel.get("sitio"):
            portada_eq["sitio"] = fila_excel["sitio"]
        if password_eq is None:
            resumen.append({"n": n, "serial": nombre, "ok": False,
                            "motivo": "Sin contraseña (ni en el Excel ni general)"})
            continue
        trabajos.append((n, objetivo, nombre, usuario_eq, password_eq, portada_eq))

    def auditar(trabajo, gestor):
        n, objetivo, nombre, usuario_eq, password_eq, _p = trabajo
        try:
            return _auditar_objetivo_rapido(gestor, objetivo, usuario_eq, password_eq,
                                            modo_seguridad, imagenes)
        except Exception as e:
            log.exception("Error en el lote con %s", nombre)
            return None, f"Error inesperado: {e}"

    try:
        for trabajo, (res, motivo) in _auditar_en_paralelo(trabajos, auditar, sdk_manager, total):
            n, objetivo, nombre, _u, _pw, portada_eq = trabajo
            if not res:
                resumen.append({"n": n, "serial": nombre, "ok": False,
                                "motivo": motivo or "No conectó"})
                continue
            detalle = "relay" if "relay" in res.get("metodo", "") else (
                "directo" if objetivo[0] == "serie" else "IP")
            fila = {"n": n, "serial": nombre, "ok": True, "motivo": f"Conectado ({detalle})"}
            _guardar_reporte_rapido([res], modo_seguridad, [dict(fila, n=1)], salida, nombre,
                                    portada=portada_eq)
            resultados.append(res)
            resumen.append(fila)
    except KeyboardInterrupt:
        print("\n[i] Lote cortado; se guarda lo auditado hasta acá.")
    resumen.sort(key=lambda r: r["n"])
    if recoger is not None:      # la vigilancia programada mira qué cambió en cada uno
        recoger.extend(resultados)
    if resumen_out is not None:
        resumen_out.extend(resumen)
    conectados = sum(1 for r in resumen if r["ok"])
    print(f"\n[i] Lote: {conectados} de {total} conectaron.")
    for r in resumen:
        print(f"    [{'OK' if r['ok'] else '--'}] {r['n']}/{total} {r['serial']}: {r['motivo']}")
    if resumen:
        print("[i] Informe consolidado del lote:")
        _guardar_reporte_rapido(resultados, modo_seguridad, resumen, salida, "lote",
                                consolidado=True, portada=portada)
    return conectados


def _p2p_desactivado(res):
    """True si el equipo dijo que tiene apagados el P2P clásico (T2UServer) y el
    Modo Cuenta (PaaS): entonces ni dh-fwd ni la sonda easy4ip pueden dar su IP
    pública. Si no se sabe (no se leyó), False: se intenta igual."""
    clasico = str(res.get("p2p_clasico_estado") or "")
    paas = str(res.get("paas_estado") or "")
    return "Deshabilitado" in clasico and "Habilitado" not in paas.replace("Deshabilitado", "")


def _ip_publica_de_objetivo_ip(res, destino, usuario, password):
    """IP pública de un equipo auditado por IP (reporte rápido): la propia IP si
    es de internet, la de un dominio (DDNS) resuelto, la que el equipo conoce
    (DDNS/UPnP) o, en red local, la que declara a su nube P2P (túnel corto con su
    número de serie). Pedido 12/11/2026: en el reporte por IP no salía."""
    ip = fuente = None
    try:
        if ipaddress.ip_address(destino).is_global:
            ip, fuente = destino, "la IP a la que se conectó"
    except ValueError:  # dominio (DDNS)
        try:
            resuelta = socket.gethostbyname(destino)
            if _ip_es_publica(resuelta):
                ip, fuente = resuelta, f"el dominio {destino}"
        except OSError:
            pass
    if not ip and res.get("_ip_publica_equipo"):
        ip, fuente = res["_ip_publica_equipo"], res.get("_fuente_ip_equipo") or "el propio equipo"
    serial = str(res.get("serial") or "").strip()
    sin_p2p = _p2p_desactivado(res)
    if not ip and sin_p2p and re.fullmatch(r"[A-Za-z0-9]{8,20}", serial):
        print("[i] El equipo tiene el P2P desactivado (clásico y Modo Cuenta): su nube no "
              "puede dar la IP pública.")
    if not ip and not sin_p2p and re.fullmatch(r"[A-Za-z0-9]{8,20}", serial) and _ruta_dhfwd():
        print("[i] Consultando la IP pública del sitio (la que el equipo declara a su nube P2P)...")
        ip_p, confirmada, _perfil = _ip_publica_dhfwd(_ruta_dhfwd(), serial, usuario, password)
        if ip_p:
            ip = ip_p
            fuente = ("el equipo contestó desde ella por P2P" if confirmada
                      else "la que el equipo declara a su nube P2P")
        else:
            # Visto real 12/11/2026 (IPC 6F0000FPAG00006, en Modo Cuenta/PaaS): el
            # túnel da 403 y no deja ver la IP, pero la sonda easy4ip sí la da
            # (la misma vía que la opción 13).
            ip_p = _ip_publica_sonda(serial, usuario, password, "smartpss", esperas=(0.0, 6.0))
            if ip_p:
                ip, fuente = ip_p, "la que la nube easy4ip tiene para su número de serie"
    if ip:
        res["ip_publica"] = ip
        print(f"[i] IP pública: {ip} ({fuente}).")
    else:
        print("[i] No se pudo saber la IP pública (ni el equipo por DDNS/UPnP ni su nube P2P la dieron).")


def _auditar_objetivo_rapido(sdk_manager, objetivo, usuario, password, modo_seguridad,
                             imagenes=True):
    """Audita un equipo para el reporte rápido (--reporte y opción 11):
    número de serie por túnel P2P, o IP[:puerto] por NetSDK TCP. Incluye la
    imagen de cada canal salvo imagenes=False. No ofrece correcciones.
    Devuelve (resultado, motivo_si_falló)."""
    tipo, destino, puerto = objetivo
    nombre = _nombre_objetivo(objetivo)
    # Sin preguntas no se puede pedir confirmación: si el equipo ya rechazó la
    # contraseña varias veces hace poco, se salta para no bloquear la cuenta.
    fallos = _fallos_login_recientes(destino if tipo == "serie" else nombre)
    if fallos >= _MAX_FALLOS_AUTOMATICO:
        motivo = (f"Se omitió: rechazó la contraseña {fallos} veces en los últimos "
                  f"{_VENTANA_FALLOS_MIN} min (para no bloquear la cuenta)")
        print(f"[-] {nombre}: {motivo}.")
        return None, motivo
    corregir = getattr(sdk_manager, "ofrecer_correcciones", False)
    con_imagenes = getattr(sdk_manager, "capturar_imagenes", False)
    sdk_manager.ofrecer_correcciones = False
    sdk_manager.capturar_imagenes = imagenes
    try:
        print(f"[i] Reporte rápido de {nombre} "
              f"({'Ciberseguridad' if modo_seguridad else 'Información/Inventario'}"
              f"{', con imagen de cada canal' if imagenes else ''}).")
        if tipo == "serie":
            res, motivo = conectar_p2p_por_tunel(sdk_manager, destino, usuario, password)
        else:
            res = sdk_manager.conectar_y_extraer_configuracion(destino, puerto, usuario, password)
            motivo = "No conectó por NetSDK (IP/puerto, credenciales o equipo apagado)"
    finally:
        sdk_manager.ofrecer_correcciones = corregir
        sdk_manager.capturar_imagenes = con_imagenes
    if not res:
        print(f"[-] No se generó el informe: {motivo or 'No conectó'}.")
        return None, motivo or "No conectó"
    if tipo == "ip" and not res.get("ip_publica"):
        _ip_publica_de_objetivo_ip(res, destino, usuario, password)
    if imagenes and res.get("camaras_ip"):
        # También si faltan solo algunas (visto real 05/11/2026: faltaba el canal 3).
        # Se entra también en las que ya tienen imagen pero no MAC (visto
        # real 05/11/2026: las imágenes de los canales 1 y 2 llegaron por el
        # grabador y esas MAC quedaban vacías).
        con_mac = {int(c) for c in re.findall(r"^Canal (\d+)[^\n]*\| MAC ", res["camaras_ip"], re.M)}
        con_fw = {int(c) for c in re.findall(r"^Canal (\d+)[^\n]*\| FW (?!—)", res["camaras_ip"], re.M)}
        ya = set((res.get("capturas") or {}).keys()) & con_mac & con_fw
        capturas = _capturas_directas_camaras(res["camaras_ip"], usuario, password, destino, ya)
        res["camaras_ip"] = _agregar_macs(res["camaras_ip"],
                                          getattr(_capturas_directas_camaras, "macs", {}))
        res["camaras_ip"] = _agregar_firmwares(res["camaras_ip"],
                                               getattr(_capturas_directas_camaras, "firmwares", {}))
        if capturas:
            res["capturas"] = {**capturas, **(res.get("capturas") or {})}  # las del grabador mandan
            res["revision_imagenes"] = revisar_capturas(res["capturas"])
    if modo_seguridad and res.get("camaras_ip"):
        res["camaras_internet"] = _camaras_en_internet(res["camaras_ip"])
        res["p2p_camaras"] = _p2p_de_camaras(res["camaras_ip"])
    return res, None


_MAX_CAMARAS_P2P = 8


# Usuario y contraseña de las cámaras IP para esta sesión (opción 11): solo en
# memoria. None = no se indicó (se pregunta si las cámaras rechazan la clave).
_CREDENCIALES_CAMARAS = {"valor": None}


def _pedir_credenciales_camaras(usuario, password, preguntar=_entrada, pedir_clave=None):
    """Tras la contraseña del grabador: ¿las cámaras IP usan la misma? Si sí,
    se usan esas; si no, se piden las de las cámaras."""
    pedir_clave = pedir_clave or leer_password_con_asteriscos
    misma = preguntar("¿Las cámaras IP usan la misma contraseña que el grabador? (S/n): "
                      ).strip().lower()
    if misma in ("", "s", "si", "sí", "y"):
        # Sin contraseña general (lote con claves por fila): la de cada grabador.
        _CREDENCIALES_CAMARAS["valor"] = (usuario, password) if password else None
        _CREDENCIALES_CAMARAS["misma"] = True
        return _CREDENCIALES_CAMARAS["valor"]
    _CREDENCIALES_CAMARAS["misma"] = False
    usuario_cam = preguntar(f"Usuario de las cámaras [{usuario}]: ").strip() or usuario
    clave_cam = pedir_clave("Contraseña de las cámaras (se muestra como *): ")
    _CREDENCIALES_CAMARAS["valor"] = (usuario_cam, clave_cam) if clave_cam else None
    return _CREDENCIALES_CAMARAS["valor"]


def _agregar_macs(camaras_ip, macs):
    """Añade '| MAC xx' a las líneas de 'Cámaras IP' que no la tienen."""
    if not macs:
        return camaras_ip
    lineas = []
    for linea in str(camaras_ip or "").split("\n"):
        m = re.match(r"Canal (\d+)", linea)
        if m and int(m.group(1)) in macs and "| MAC " not in linea:
            linea += f" | MAC {macs[int(m.group(1))].lower()}"
        lineas.append(linea)
    return "\n".join(lineas)


def _agregar_firmwares(camaras_ip, firmwares):
    """Cambia 'FW —' por el firmware leído en la propia cámara."""
    if not firmwares:
        return camaras_ip
    lineas = []
    for linea in str(camaras_ip or "").split("\n"):
        m = re.match(r"Canal (\d+)", linea)
        if m and int(m.group(1)) in firmwares:
            linea = re.sub(r"\| FW —(?= \||$)", f"| FW {firmwares[int(m.group(1))]}", linea)
        lineas.append(linea)
    return "\n".join(lineas)


def _capturas_directas_camaras(camaras_ip, usuario, password, serial, ya=()):
    """Último recurso para las imágenes: si el grabador alcanza sus cámaras
    por IP pública, pedirle la imagen a cada cámara directamente
    (snapshot.cgi, como con la ITC413 por IP el 31/10/2026), con las mismas
    credenciales. Un solo intento por cámara: si rechaza la contraseña no se
    insiste (para no bloquearla). Devuelve {canal del grabador: ruta}."""
    camaras = [(int(c), ip, int(puerto or 37777)) for c, ip, puerto in re.findall(
        r"^Canal (\d+)[^:\n]*: IP ([\d.]+)(?::(\d+))?", str(camaras_ip or ""), re.M)
        if _ip_es_publica(ip) and int(c) not in ya]
    seriales = {c: sn for c, _n, _ip, _m, sn in _camaras_de_texto(camaras_ip)}
    _capturas_directas_camaras.macs = {}  # que no queden las de otro equipo
    _capturas_directas_camaras.firmwares = {}
    if not camaras:
        return {}
    print(f"[i] Pido la imagen directamente a {len(camaras)} cámara(s) con IP pública...")
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    nombre = re.sub(r"[^\w-]", "_", str(serial or "equipo"))
    carpeta = os.path.join(base, "DahuaAuditor", "capturas",
                           f"{nombre}_{datetime.now():%Y%m%d_%H%M%S}_camaras")
    rutas, macs, firmwares = {}, {}, {}

    def pedir(lista, u, p):
        rechazadas = []
        for canal, ip, puerto in lista:
            try:
                r = requests.get(f"http://{ip}:{puerto}/cgi-bin/snapshot.cgi", params={"channel": 1},
                                 auth=requests.auth.HTTPDigestAuth(u, p), timeout=15.0)
            except requests.RequestException:
                log.debug("snapshot directo canal %s (%s:%s) sin respuesta", canal, ip, puerto)
                continue
            if r.status_code == 401:
                rechazadas.append((canal, ip, puerto))
            if r.status_code != 200 or not _jpeg_completo(r.content):
                log.debug("snapshot directo canal %s (%s:%s): HTTP %s", canal, ip, puerto, r.status_code)
                continue
            os.makedirs(carpeta, exist_ok=True)
            ruta = _guardar_captura_reducida(r.content, os.path.join(carpeta, f"canal_{canal:02d}.jpg"))
            if ruta:
                rutas[canal] = ruta
            # Ya dentro de la cámara: su MAC (no viaja por internet, así que
            # el grabador no la conoce cuando la cámara está en otra red).
            red = _config_http(ip, puerto, u, p, "Network") or {}
            mac = next((v for k, v in red.items() if k.endswith("PhysicalAddress") and v), None)
            if mac:
                macs[canal] = mac
            # Y su firmware: por relay el grabador a veces manda la lista con
            # "FW —" (visto real 05/11/2026) y las CVE quedaban sin comprobar.
            fw = _leer_firmware_http(ip, puerto, u, p)
            if fw:
                firmwares[canal] = fw
        return rechazadas

    # Las que se indicaron al empezar la opción 11 (iguales al grabador o propias).
    credenciales = _CREDENCIALES_CAMARAS.get("valor") or (usuario, password)
    rechazadas = pedir(camaras, *credenciales)
    # Las cámaras tienen otra contraseña (visto real 02/11/2026): si no se
    # indicó al empezar, se pregunta una vez, solo con consola y fuera del lote
    # en paralelo, y un solo intento.
    if rechazadas and "misma" not in _CREDENCIALES_CAMARAS and _interactivo() \
            and threading.current_thread() is threading.main_thread():
        print(f"    [i] {len(rechazadas)} cámara(s) rechazaron la contraseña del grabador.")
        usuario_cam = input(f"    Usuario de las cámaras (Enter = omitir las imágenes): ").strip()
        if usuario_cam:
            clave_cam = leer_password_con_asteriscos("    Contraseña de las cámaras: ")
            if clave_cam:
                credenciales = (usuario_cam, clave_cam)
                pedir(rechazadas, usuario_cam, clave_cam)
    # Las que siguen sin imagen: por el P2P propio de la cámara, si está en
    # línea (visto real 05/11/2026: ITC413 en el puerto 5001, que no es el de
    # su web, pero con su P2P en línea).
    exe = _ruta_dhfwd()
    for canal, _ip, _puerto in camaras:
        sn = seriales.get(canal)
        if canal in rutas or not sn or not exe or not _en_linea_easy4ip(sn):
            continue
        print(f"    [i] Canal {canal}: pido la imagen por el P2P de la cámara ({sn})...")
        with _tunel_web_serial(exe, sn, *credenciales) as puerto_local:
            if not puerto_local:
                continue
            pedir([(canal, "127.0.0.1", puerto_local)], *credenciales)
    print(f"    [i] {len(rutas)} de {len(camaras)} imagen(es) tomadas directamente de las cámaras.")
    _capturas_directas_camaras.macs = macs  # para completar la tabla de cámaras
    _capturas_directas_camaras.firmwares = firmwares
    return rutas


def _camaras_en_internet(camaras_ip):
    """Cámaras IP que el grabador alcanza por una IP pública (visto real
    02/11/2026, NVR2104HS con ITC413 en 203.0.113.40:5004): su login queda
    en internet. Se prueba desde esta PC si ese puerto responde a cualquiera
    (con la IP de control, para no confundir un proxy tipo Zscaler)."""
    camaras = re.findall(r"^Canal (\d+)[^:\n]*: IP ([\d.]+)(?::(\d+))?", str(camaras_ip or ""), re.M)
    publicas = [(int(c), ip, int(puerto or 37777)) for c, ip, puerto in camaras if _ip_es_publica(ip)]
    if not publicas:
        return None
    print(f"[i] {len(publicas)} cámara(s) conectada(s) por internet; pruebo si su puerto está abierto...")
    interceptados = {}
    partes = []
    for canal, ip, puerto in publicas:
        if puerto not in interceptados:
            interceptados[puerto] = _abre_tcp(_IP_CONTROL, puerto, 3.0)
        if interceptados[puerto]:
            estado = "no concluyente (la red de esta PC intercepta ese puerto)"
        else:
            estado = "ABIERTO desde internet" if _abre_tcp(ip, puerto, 3.0) else "no responde desde aquí"
        partes.append(f"Canal {canal}: {ip}:{puerto} {estado}")
    return " | ".join(partes)


def _p2p_de_camaras(camaras_ip, exe=None):
    """De cada cámara IP con número de serie: si su propio P2P está en línea
    en la nube y, si lo está, si acepta el túnel sin contraseña. No usa las
    credenciales de nadie: solo la sonda de la nube y abrir/cerrar el túnel."""
    camaras = _camaras_de_texto(camaras_ip)
    if not camaras:
        return None
    exe = exe if exe is not None else _ruta_dhfwd()
    print(f"[i] Revisando el P2P propio de {min(len(camaras), _MAX_CAMARAS_P2P)} cámara(s) IP...")
    partes, en_linea = [], 0
    for canal, _nombre, _ip, modelo, serial in camaras[:_MAX_CAMARAS_P2P]:
        online = _en_linea_easy4ip(serial)
        if not online:
            partes.append(f"Canal {canal} ({serial}): P2P "
                          + ("no en línea" if online is False else "sin dato"))
            continue
        en_linea += 1
        estado = "en línea"
        if exe:
            sin_clave = _p2p_acepta_sin_clave(exe, serial, "smartpss")
            if str(sin_clave or "").startswith("SÍ"):
                estado = "en línea, acepta el túnel SIN CONTRASEÑA"
            elif sin_clave:
                estado = "en línea, exige contraseña"
        partes.append(f"Canal {canal} ({modelo}, {serial}): P2P {estado}")
    if len(camaras) > _MAX_CAMARAS_P2P:
        partes.append(f"{len(camaras) - _MAX_CAMARAS_P2P} cámara(s) más sin revisar")
    # Las con P2P en línea primero: es lo que importa.
    partes.sort(key=lambda p: ("SIN CONTRASEÑA" not in p, "en línea" not in p))
    return " | ".join(partes)


def _conexiones_udp(proceso):
    """psutil >= 6 renombró connections() a net_connections()."""
    metodo = getattr(proceso, "net_connections", None) or proceso.connections
    return metodo("udp")


def _limpiar_tuneles_huerfanos():
    """Mata procesos dh-fwd.exe que quedaron huérfanos (su auditor padre ya no
    existe), para que un túnel colgado no bloquee la carpeta/el build ni deje
    reenviadores vivos. Un dh-fwd cuyo padre siga siendo un auditor vivo NO se
    toca (por si hay otra instancia legítima con un túnel en uso)."""
    try:
        import psutil
    except Exception:
        return
    propios = {"dahuaauditor.exe", "python.exe", "pythonw.exe", "python312.exe"}
    yo = os.getpid()
    matados = 0
    try:
        for p in psutil.process_iter(["name", "ppid"]):
            try:
                if (p.info.get("name") or "").lower() != "dh-fwd.exe":
                    continue
                ppid = p.info.get("ppid")
                padre_es_auditor_vivo = False
                if ppid and ppid != yo and psutil.pid_exists(ppid):
                    try:
                        padre = psutil.Process(ppid)
                        if (padre.name() or "").lower() in propios:
                            padre_es_auditor_vivo = True
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        padre_es_auditor_vivo = False
                if not padre_es_auditor_vivo:
                    p.kill()
                    matados += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        return
    if matados:
        print(f"[i] Se cerraron {matados} túnel(es) dh-fwd que habían quedado "
              f"colgados de una sesión anterior.")


if __name__ == "__main__":
    # En el Verificador Dahua este módulo es el motor, no un programa: se abre con
    # verificador.py (doble clic: su ventana; --consola: el menú de texto).
    print("netsd.py es el motor del Verificador Dahua. Ábrelo con: python verificador.py")
    sys.exit(2)
