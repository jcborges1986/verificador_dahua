"""sdk_dahua.py - Descarga el NetSDK oficial de Dahua cuando faltan sus DLL.

Las DLL del NetSDK son de Dahua Technology y no se pueden repartir en este repositorio
(no son software libre). Por eso el programa, al arrancar, mira si están en dll\\; si
faltan, avisa de que va a bajar el NetSDK oficial de la web de Dahua (con su propia
licencia, aparte de la GPL de este programa), pide aceptarlo, lo descarga, comprueba su
huella SHA-256 y saca SOLO las DLL que hacen falta a dll\\ y dll\\netclient\\, y el
módulo de Python del NetSDK (sus .py) a dll\\python\\NetSDK\\. Si algo falla (Dahua
cambió el enlace, pide registro, no hay internet...), explica cómo hacerlo a mano.

El módulo de Python también es de Dahua: el verificador compilado no lo lleva dentro
(build.bat lo excluye) y lo carga de dll\\python (preparar_paquete, antes de importar
netsd).

Lo mismo desde la línea de comandos (para quien compila; también instala el paquete
NetSDK de Python, que hace falta para ejecutar desde el código y para compilar):

    python sdk_dahua.py                    descarga, verifica, instala
    python sdk_dahua.py --zip <archivo>    usa un .zip ya descargado (a mano)
    python sdk_dahua.py --sin-pip          solo las DLL, sin instalar el paquete
    python sdk_dahua.py --forzar           aunque ya estén las DLL

Nada de aquí habla con los equipos: solo descarga de la web de Dahua y copia archivos.
Este mismo archivo va en el Dahua Auditor y en el Verificador Dahua.
"""
# Copyright (C) 2026 Juan Borges. Licencia GPL-3.0 (ver LICENSE).
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
import zipfile
from datetime import datetime

# --- El paquete oficial -------------------------------------------------------------
# NetSDK de Dahua para Python, Windows 64 bits (lleva el .whl con las DLL de Windows).
# Página de descargas de Dahua (Dahua Partner Alliances, SDK): PAGINA_DESCARGA.
# Para pasar a una versión nueva: cambiar URL_SDK, SHA256_SDK y TAMANO_SDK (los tres
# salen de bajarla una vez: python -c "import hashlib;print(hashlib.sha256(open(r'archivo.zip','rb').read()).hexdigest())").
VERSION_SDK = "General_NetSDK_Eng_Python_win64_IS_V3.060.0000003.0.R.251201"
URL_SDK = ("https://materialfile.dahuasecurity.com/uploads/soft/20251225/"
           "General_NetSDK_Eng_Python_win64_IS_V3.060.0000003.0.R.251201.zip")
SHA256_SDK = "42138052eecc472c043fd8c40da866fd336f1872be1b2ae3607019032ee5ce5f"
TAMANO_SDK = 32381190
PAGINA_DESCARGA = "https://previous-depp.dahuasecurity.com/integration/guide/download/sdk"
# Tope de lo que se acepta bajar (por si el servidor manda otra cosa).
TAMANO_MAXIMO = 200 * 1024 * 1024

# Las que pide netsd.py a NetClient (dll\netclient) y las que se ponen además en dll\
# (las mismas que arma tools\dll_verificador.py). Las de soporte P2P del NetSDK
# (P2PDll, SIPClient, dslalien, p35114_sdk) no vienen en el paquete público: el login P2P
# va por dh-fwd (bin\dh-fwd.exe) o por las de sdk_extra\ si las tienes.
NETCLIENT = ("dhnetsdk.dll", "dhconfigsdk.dll", "RenderEngine.dll", "Infra.dll",
             "ImageAlg.dll", "play.dll")
RAIZ = ("avnetsdk.dll", "play.dll", "RenderEngine.dll", "Infra.dll", "ImageAlg.dll",
        "libeay32.dll", "ssleay32.dll")
# El módulo de Python del NetSDK (paquete sin __init__.py): sus .py van a
# dll\python\NetSDK\ para el programa compilado, que no lo lleva dentro.
PAQUETE_PY = ("NetSDK.py", "SDK_Callback.py", "SDK_Enum.py", "SDK_Struct.py")
CARPETA_PY = "python"
AVISOS_LIBRES = "NetSDK-software-libre.txt"     # avisos de software libre del SDK
ORIGEN = "NETSDK_ORIGEN.txt"                    # de dónde salieron las DLL


def _t(texto):
    """El texto en el idioma elegido (idioma.py), o tal cual si no se puede."""
    try:
        import idioma
        return idioma.traducir(texto)
    except Exception:
        return texto


# --- Comprobar ----------------------------------------------------------------------

def carpeta_programa():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def dll_por_defecto():
    """La carpeta dll del NetSDK: la del programa. Pero si corre desde el .exe de un solo
    archivo (tools\\lanzador_portable.cs: el programa va en una carpeta temporal que se
    borra al cerrar, y DAHUA_PORTABLE_DATOS es la carpeta de ese .exe) y no trae el
    NetSDK completo, la dll junto a ese .exe: así se descarga una sola vez."""
    propia = os.path.join(carpeta_programa(), "dll")
    datos = os.environ.get("DAHUA_PORTABLE_DATOS")
    if (getattr(sys, "frozen", False) and datos and os.path.isdir(datos)
            and (faltan(propia) or not paquete_en_dll(propia))):
        return os.path.join(datos, "dll")
    return propia


def faltan(carpeta_dll):
    """Las DLL imprescindibles del NetSDK que no están en carpeta_dll\\netclient."""
    return [n for n in NETCLIENT
            if not os.path.isfile(os.path.join(carpeta_dll, "netclient", n))]


def paquete_en_dll(carpeta_dll):
    """¿Están los .py del módulo NetSDK en carpeta_dll\\python\\NetSDK?"""
    return all(os.path.isfile(os.path.join(carpeta_dll, CARPETA_PY, "NetSDK", n))
               for n in PAQUETE_PY)


def preparar_paquete(carpeta_dll=None):
    """Compilado: si el módulo NetSDK está en dll\\python, añade esa carpeta a sys.path
    (al final: si el .exe lo llevara dentro, manda el de dentro). Hay que llamarlo
    ANTES de importar netsd. Desde el código no hace nada (usa el paquete instalado).
    True si la añadió (o ya estaba)."""
    if not getattr(sys, "frozen", False):
        return False
    carpeta_dll = carpeta_dll or dll_por_defecto()
    if not paquete_en_dll(carpeta_dll):
        return False
    ruta = os.path.abspath(os.path.join(carpeta_dll, CARPETA_PY))
    if ruta not in sys.path:
        sys.path.append(ruta)
        # El código de Dahua tiene «\G», «\d»... en cadenas normales: al compilarlo
        # desde los .py, Python avisa (SyntaxWarning) en la consola del programa.
        import warnings
        warnings.filterwarnings("ignore", message=r"(?s).*invalid escape sequence",
                                category=SyntaxWarning)
    return True


def paquete_python_instalado(carpeta_dll=None):
    """¿Se puede importar el módulo NetSDK de Python? Compilado: el de dentro del .exe
    (si lo lleva) o el de dll\\python; desde el código: el paquete instalado."""
    if getattr(sys, "frozen", False):
        preparar_paquete(carpeta_dll)
    try:
        import importlib.util
        # NetSDK.NetSDK y no NetSDK: el paquete no tiene __init__.py y cualquier
        # carpeta «NetSDK» en sys.path pasaría por él.
        return importlib.util.find_spec("NetSDK.NetSDK") is not None
    except Exception:
        return False


def texto_licencia():
    return _t(
        "Faltan las DLL del NetSDK de Dahua, que el programa necesita para hablar con "
        "los equipos.\n\n"
        "No vienen con el programa porque son software de Dahua Technology, con su "
        "propia licencia: no forman parte de este programa ni están cubiertas por su "
        "licencia GPL.\n\n"
        "Si aceptas, se descarga ahora el NetSDK oficial directamente de la web de Dahua:\n"
        f"{URL_SDK}\n"
        f"(unos {TAMANO_SDK // (1024 * 1024)} MB), se comprueba que es exactamente el "
        "paquete esperado (huella SHA-256) y se copian solo sus DLL y su módulo de "
        "Python en la carpeta dll del programa.\n\n"
        "Al aceptar, aceptas también las condiciones de uso de Dahua para su SDK. "
        "¿Descargar el NetSDK de Dahua?")


def texto_manual(carpeta_dll, motivo=""):
    return _t(
        (f"No se pudo instalar el NetSDK de Dahua: {motivo}\n\n" if motivo else "")
        + "Para hacerlo a mano:\n"
        f"1. Abre {PAGINA_DESCARGA}\n"
        "2. Descarga «General_NetSDK_Eng_Python_win64...» (el NetSDK para Python de "
        "Windows 64 bits).\n"
        "3. Instálalo con:\n"
        "   python sdk_dahua.py --zip <ruta del .zip descargado>\n"
        "   (si Dahua publicó otra versión, añade --sin-verificar)\n"
        "   (en el programa compilado: DahuaAuditor.exe --instalar-sdk <ruta del .zip> o "
        "VerificadorDahua.exe --instalar-sdk <ruta del .zip>)\n"
        "   o saca del .zip el .whl, y de él las DLL de NetSDK\\Libs\\win64: "
        f"{', '.join(NETCLIENT)} van en\n"
        f"   {os.path.join(carpeta_dll, 'netclient')}\n"
        f"   y {', '.join(n for n in RAIZ if n not in NETCLIENT)} en {carpeta_dll};\n"
        f"   y del .whl también {', '.join(PAQUETE_PY)} (carpeta NetSDK) en\n"
        f"   {os.path.join(carpeta_dll, CARPETA_PY, 'NetSDK')}")


# --- Descargar y verificar -----------------------------------------------------------

def descargar(destino, progreso=None, url=URL_SDK, abrir=None):
    """Baja 'url' a 'destino' (archivo). progreso(bajado, total) mientras tanto.
    Devuelve el SHA-256 (hex) de lo bajado. OSError/ValueError si falla."""
    abrir = abrir or urllib.request.urlopen
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0)"})
    h = hashlib.sha256()
    bajado = 0
    with abrir(req, timeout=60) as r:
        total = int(r.headers.get("Content-Length") or 0)
        if total > TAMANO_MAXIMO:
            raise ValueError(f"el servidor anuncia {total} bytes, demasiado")
        tipo = (r.headers.get("Content-Type") or "").lower()
        if "html" in tipo:
            # Dahua devolvió una página (registro, aviso, enlace cambiado), no el .zip.
            raise ValueError("la web de Dahua devolvió una página en vez del archivo "
                             "(el enlace pudo cambiar o pedir registro)")
        with open(destino, "wb") as f:
            while True:
                trozo = r.read(256 * 1024)
                if not trozo:
                    break
                bajado += len(trozo)
                if bajado > TAMANO_MAXIMO:
                    raise ValueError("el archivo es más grande de lo esperado")
                h.update(trozo)
                f.write(trozo)
                if progreso:
                    progreso(bajado, total or TAMANO_SDK)
    return h.hexdigest()


def sha256_archivo(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for trozo in iter(lambda: f.read(1024 * 1024), b""):
            h.update(trozo)
    return h.hexdigest()


# --- Instalar -----------------------------------------------------------------------

def _abrir_whl(zip_sdk):
    """El .whl del NetSDK (bytes) que va dentro del .zip oficial, y los avisos de
    software libre (texto o None). ValueError si no tiene la forma esperada."""
    with zipfile.ZipFile(zip_sdk) as z:
        whl = [n for n in z.namelist()
               if n.lower().endswith("-win_amd64.whl") and "/netsdk-" in "/" + n.lower()]
        if len(whl) != 1:
            raise ValueError("el .zip no trae un único NetSDK-...-win_amd64.whl")
        datos_whl = z.read(whl[0])
        avisos = [n for n in z.namelist()
                  if n.lower().endswith("open source software licenses-sdk.txt")]
        texto = z.read(avisos[0]) if avisos else None
    return whl[0].rsplit("/", 1)[-1], datos_whl, texto


def instalar_zip(zip_sdk, carpeta_dll, huella=None):
    """Saca del .zip oficial SOLO las DLL de NETCLIENT y RAIZ (por nombre, nunca con la
    ruta que traiga el archivo) a carpeta_dll\\netclient y carpeta_dll, y los .py de
    PAQUETE_PY a carpeta_dll\\python\\NetSDK. Primero en una carpeta temporal al lado;
    solo si está todo, se pasan a su sitio.
    Devuelve (nombre del .whl, bytes del .whl). ValueError/OSError si falla."""
    nombre_whl, datos_whl, avisos = _abrir_whl(zip_sdk)
    with zipfile.ZipFile(io.BytesIO(datos_whl)) as w:
        libs = {n.rsplit("/", 1)[-1].lower(): n for n in w.namelist()
                if n.lower().startswith("netsdk/libs/win64/") and n.lower().endswith(".dll")}
        # Solo los .py de la raíz del paquete (NetSDK/xxx.py), por nombre.
        modulos = {n.split("/", 1)[1].lower(): n for n in w.namelist()
                   if n.lower().startswith("netsdk/") and n.count("/") == 1
                   and n.lower().endswith(".py")}
        faltan_en_zip = ([n for n in NETCLIENT if n.lower() not in libs]
                         + [n for n in PAQUETE_PY if n.lower() not in modulos])
        if faltan_en_zip:
            raise ValueError(f"al paquete le faltan: {', '.join(faltan_en_zip)}")
        os.makedirs(carpeta_dll, exist_ok=True)
        tmp = tempfile.mkdtemp(prefix=".sdk_", dir=carpeta_dll)
        try:
            os.makedirs(os.path.join(tmp, "netclient"))
            for n in NETCLIENT:
                with open(os.path.join(tmp, "netclient", n), "wb") as f:
                    f.write(w.read(libs[n.lower()]))
            for n in RAIZ:
                if n.lower() in libs:
                    with open(os.path.join(tmp, n), "wb") as f:
                        f.write(w.read(libs[n.lower()]))
            os.makedirs(os.path.join(tmp, CARPETA_PY, "NetSDK"))
            for n in PAQUETE_PY:
                with open(os.path.join(tmp, CARPETA_PY, "NetSDK", n), "wb") as f:
                    f.write(w.read(modulos[n.lower()]))
            if avisos:
                with open(os.path.join(tmp, AVISOS_LIBRES), "wb") as f:
                    f.write(avisos)
            with open(os.path.join(tmp, ORIGEN), "w", encoding="utf-8") as f:
                f.write("DLL y módulo de Python (python\\NetSDK) del NetSDK de Dahua "
                        "Technology (no son parte de este programa ni de su licencia GPL).\n"
                        f"Paquete: {VERSION_SDK}\nDescargado de: {URL_SDK}\n"
                        f"SHA-256 del .zip: {huella or sha256_archivo(zip_sdk)}\n"
                        f"Instalado: {datetime.now():%Y-%m-%d %H:%M}\n")
            # Todo listo: a su sitio.
            for raiz, _, archivos in os.walk(tmp):
                rel = os.path.relpath(raiz, tmp)
                os.makedirs(os.path.normpath(os.path.join(carpeta_dll, rel)), exist_ok=True)
                for a in archivos:
                    destino = os.path.normpath(os.path.join(carpeta_dll, rel, a))
                    os.replace(os.path.join(raiz, a), destino)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return nombre_whl, datos_whl


def instalar_paquete_python(nombre_whl, datos_whl, avisar=print):
    """pip install del .whl oficial (solo ejecutando desde el código). True si quedó."""
    if getattr(sys, "frozen", False):
        return True
    carpeta = tempfile.mkdtemp(prefix="netsdk_whl_")
    try:
        ruta = os.path.join(carpeta, os.path.basename(nombre_whl))
        with open(ruta, "wb") as f:
            f.write(datos_whl)
        avisar(_t(f"[i] Instalando el paquete NetSDK de Python ({os.path.basename(nombre_whl)})..."))
        r = subprocess.run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                            "--no-deps", ruta], capture_output=True, text=True)
        if r.returncode != 0:
            avisar((r.stdout or "") + (r.stderr or ""))
            return False
        return True
    finally:
        shutil.rmtree(carpeta, ignore_errors=True)


def obtener(carpeta_dll, progreso=None, zip_local=None, verificar=True, con_pip=None,
            avisar=print, descargar_fn=None):
    """Todo el proceso: bajar (o usar zip_local), verificar la huella e instalar.
    Devuelve (True, mensaje) o (False, motivo)."""
    if con_pip is None:   # desde el código y sin el paquete: también pip install
        con_pip = not getattr(sys, "frozen", False) and not paquete_python_instalado()
    tmp_zip = None
    try:
        if zip_local:
            ruta = zip_local
            huella = sha256_archivo(ruta)
        else:
            os.makedirs(carpeta_dll, exist_ok=True)
            fd, tmp_zip = tempfile.mkstemp(prefix=".netsdk_", suffix=".zip.part", dir=carpeta_dll)
            os.close(fd)
            huella = (descargar_fn or descargar)(tmp_zip, progreso)
            ruta = tmp_zip
        if verificar and huella.lower() != SHA256_SDK:
            return False, _t("el archivo no es el paquete esperado (huella SHA-256 distinta: "
                             f"{huella}). Puede que Dahua haya publicado otra versión.")
        nombre_whl, datos_whl = instalar_zip(ruta, carpeta_dll, huella)
        if con_pip and not instalar_paquete_python(nombre_whl, datos_whl, avisar):
            return False, _t("las DLL quedaron instaladas, pero falló «pip install» del "
                             "paquete NetSDK de Python (ver arriba).")
        return True, _t(f"NetSDK de Dahua instalado en {carpeta_dll}")
    except PermissionError:
        return False, _t(f"no se puede escribir en {carpeta_dll} (sin permiso; ¿programa "
                         "instalado en Archivos de programa?)")
    except (OSError, ValueError, zipfile.BadZipFile) as e:
        return False, str(e) or e.__class__.__name__
    finally:
        if tmp_zip and os.path.exists(tmp_zip):
            try:
                os.remove(tmp_zip)
            except OSError:
                pass


# --- Al arrancar el programa --------------------------------------------------------

def asegurar(carpeta_dll=None, ventana=False, preguntar=None):
    """Lo que llama el programa al arrancar. Si están las DLL (y, desde el código, el
    paquete NetSDK de Python), no hace nada y devuelve True. Si no, avisa, pide
    aceptación, descarga e instala. Devuelve True si al final está todo, False si no (el
    programa sigue: sin el SDK, lo que lo necesita avisará al usarlo). 'ventana': con
    cuadros de Tk en vez de la consola."""
    carpeta_dll = carpeta_dll or dll_por_defecto()
    if not faltan(carpeta_dll) and paquete_python_instalado(carpeta_dll):
        return True
    if os.environ.get("DAHUA_SIN_DESCARGA_SDK") == "1":
        return False
    if ventana:
        try:
            import tkinter as tk
            raiz = tk.Tk()
        except Exception:
            raiz = None   # sin Tk: por la consola
        if raiz is not None:
            return _asegurar_ventana(carpeta_dll, raiz)
    return _asegurar_consola(carpeta_dll, preguntar or input)


def desde_argumentos(args):
    """--instalar-sdk [zip] del programa (también compilado): lo mismo que
    'python sdk_dahua.py [--zip zip]'. Devuelve el código de salida."""
    resto = [a for a in args[1:] if a]
    if resto and not resto[0].startswith("-"):
        resto = ["--zip"] + resto
    return main(resto)


def _asegurar_consola(carpeta_dll, preguntar):
    print()
    print(texto_licencia())
    try:
        r = preguntar(_t("Escribe S para aceptar y descargar (otra cosa para seguir sin él): "))
    except (EOFError, KeyboardInterrupt):
        r = ""
    if (r or "").strip().lower() not in ("s", "si", "sí", "y", "yes"):
        print(texto_manual(carpeta_dll))
        return False

    visto = {"pct": -1}

    def progreso(bajado, total):
        pct = bajado * 100 // max(total, 1)
        if pct // 5 != visto["pct"] // 5:
            visto["pct"] = pct
            print(f"\r    {pct:3d}%  ({bajado // 1048576} de {total // 1048576} MB)",
                  end="", flush=True)

    ok, mensaje = obtener(carpeta_dll, progreso=progreso)
    print()
    if ok:
        print("[OK] " + mensaje)
    else:
        print("[-] " + texto_manual(carpeta_dll, mensaje))
    return ok


def _asegurar_ventana(carpeta_dll, raiz):
    import tkinter as tk
    from tkinter import messagebox, ttk

    raiz.withdraw()
    # Delante de los demás programas: con la raíz escondida, Windows abría los avisos y la
    # barra detrás (visto 10/12/2026 en el .exe de la Release). «Siempre encima» en la
    # raíz lo heredan los avisos; la ventana de la barra lo pide aparte.
    try:
        raiz.attributes("-topmost", True)
    except tk.TclError:
        pass
    try:
        titulo = _t("NetSDK de Dahua")
        if not messagebox.askyesno(titulo, texto_licencia(), parent=raiz):
            messagebox.showinfo(titulo, texto_manual(carpeta_dll), parent=raiz)
            return False
        win = tk.Toplevel(raiz)
        win.title(titulo)
        win.resizable(False, False)
        win.protocol("WM_DELETE_WINDOW", lambda: None)   # no se cierra a medias
        try:
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
        win.lift()
        win.focus_force()
        etiqueta = tk.Label(win, text=_t("Descargando el NetSDK de Dahua..."), padx=16, pady=10)
        etiqueta.pack()
        barra = ttk.Progressbar(win, length=360, maximum=100)
        barra.pack(padx=16, pady=(0, 14))
        estado = {"pct": 0, "fin": None}

        def progreso(bajado, total):
            estado["pct"] = bajado * 100 // max(total, 1)

        def trabajo():
            try:
                estado["fin"] = obtener(carpeta_dll, progreso=progreso)
            except Exception as e:   # que la ventana no espere para siempre
                estado["fin"] = (False, str(e) or e.__class__.__name__)

        threading.Thread(target=trabajo, daemon=True).start()

        def mirar():
            barra["value"] = estado["pct"]
            if estado["fin"] is None:
                win.after(200, mirar)
            else:
                win.destroy()
        win.after(200, mirar)
        win.wait_window()
        ok, mensaje = estado["fin"]
        if ok:
            messagebox.showinfo(titulo, mensaje, parent=raiz)
        else:
            messagebox.showwarning(titulo, texto_manual(carpeta_dll, mensaje), parent=raiz)
        return ok
    finally:
        raiz.destroy()


def relanzar_si_hace_falta(antes_sin_paquete, carpeta_dll=None):
    """Si el módulo NetSDK de Python no estaba al importar el programa y ahora sí
    (desde el código: pip install; compilado: dll\\python), el programa ya cargó sin
    él; se vuelve a abrir (una sola vez) para que lo use."""
    if (antes_sin_paquete and os.environ.get("DAHUA_RELANZADO_SDK") != "1"
            and paquete_python_instalado(carpeta_dll)):
        entorno = dict(os.environ, DAHUA_RELANZADO_SDK="1")
        orden = [sys.executable] + (sys.argv[1:] if getattr(sys, "frozen", False)
                                    else sys.argv)
        sys.exit(subprocess.call(orden, env=entorno))


def al_arrancar(carpeta_dll, ventana, paquete_cargado):
    """Lo que hacen el Auditor y el Verificador al arrancar (modo interactivo): asegurar
    el NetSDK y, si se acaba de instalar el módulo de Python, volver a abrirse."""
    try:
        asegurar(carpeta_dll, ventana=ventana)
        relanzar_si_hace_falta(not paquete_cargado, carpeta_dll)
    except SystemExit:
        raise
    except Exception as e:   # nunca impide abrir el programa
        print(_t(f"[!] No se pudo comprobar el NetSDK de Dahua: {e}"))


# --- Línea de comandos ----------------------------------------------------------------

def main(args=None):
    import argparse
    p = argparse.ArgumentParser(description="Descarga e instala el NetSDK oficial de Dahua "
                                            "(sus DLL en dll\\ y el paquete de Python).")
    p.add_argument("--zip", help="usar un .zip del NetSDK ya descargado")
    p.add_argument("--dll", help="carpeta dll de destino (por defecto, la del programa)")
    p.add_argument("--sin-pip", action="store_true", help="no instalar el paquete de Python")
    p.add_argument("--sin-verificar", action="store_true",
                   help="aceptar un --zip con otra huella (otra versión del NetSDK)")
    p.add_argument("--forzar", action="store_true", help="aunque ya estén las DLL")
    p.add_argument("--si", action="store_true", help="aceptar sin preguntar")
    a = p.parse_args(args)
    if a.sin_verificar and not a.zip:
        p.error("--sin-verificar solo vale con --zip")
    carpeta_dll = os.path.abspath(a.dll or dll_por_defecto())
    if not a.forzar and not faltan(carpeta_dll) and (a.sin_pip
                                                     or paquete_python_instalado(carpeta_dll)):
        print(_t(f"[i] El NetSDK ya está en {carpeta_dll} (usa --forzar para reinstalarlo)."))
        return 0
    if not a.zip:
        print(texto_licencia())
        if not a.si:
            r = input(_t("Escribe S para aceptar y descargar: ")).strip().lower()
            if r not in ("s", "si", "sí", "y", "yes"):
                print(texto_manual(carpeta_dll))
                return 1

    visto = {"pct": -1}

    def progreso(bajado, total):
        pct = bajado * 100 // max(total, 1)
        if pct // 5 != visto["pct"] // 5:
            visto["pct"] = pct
            print(f"\r    {pct:3d}%", end="", flush=True)

    ok, mensaje = obtener(carpeta_dll, progreso=progreso, zip_local=a.zip,
                          verificar=not a.sin_verificar,
                          con_pip=False if a.sin_pip else (a.forzar or None))
    print()
    if ok:
        print("[OK] " + mensaje)
        return 0
    print("[-] " + texto_manual(carpeta_dll, mensaje))
    return 1


if __name__ == "__main__":
    sys.exit(main())
