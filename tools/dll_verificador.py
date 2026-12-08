"""dll_verificador.py - Arma la carpeta dll del Verificador Dahua (el portable, opción 24)
SOLO con las DLL del NetSDK oficial de Dahua (el paquete NetSDK de Python, el .whl del
SDK para desarrolladores) y los runtimes de Microsoft que piden. Nada de ConfigTool.

Uso (lo llama build.bat):  python tools\\dll_verificador.py <carpeta destino>

Probado 25/11/2026: con esta carpeta el verificador compilado carga el NetSDK y
NetClient igual y el broadcast encuentra los mismos equipos. Las DLL que se usan de
verdad eran ya idénticas (byte a byte) a las del paquete oficial; solo cambiaba
avnetsdk.dll (la de ConfigTool), que con la del SDK funciona igual.

Qué va:
- dll\\netclient: dhnetsdk, dhconfigsdk, RenderEngine, Infra, ImageAlg y play (las que
  netsd.py le da a NetClient);
- dll\\: P2PDll, SIPClient, dslalien, p35114_sdk (login P2P del NetSDK), avnetsdk,
  play, RenderEngine, Infra, ImageAlg, libeay32/ssleay32 y los certificados del SDK;
- msvcp140, vcruntime140 y vcruntime140_1 (Visual C++ 2015-2022, redistribuibles de
  Microsoft): los piden SIPClient, dslalien y p35114_sdk;
- dll\\python\\NetSDK: los .py del módulo NetSDK de Python (NetSDK, SDK_Callback,
  SDK_Enum, SDK_Struct). El verificador compilado no lo lleva dentro (es de Dahua;
  build.bat lo excluye) y lo carga de aquí (sdk_dahua.preparar_paquete).

Lo que el paquete instalado no trae (algunas versiones del .whl no llevan las DLL de
soporte P2P ni los certificados) se toma, solo si falta, de sdk_extra\\ del repo (no se
versiona) o de la carpeta de la variable DAHUA_SDK_EXTRA, y se dice de dónde salió.
"""
import os
import shutil
import sys

NETCLIENT = ("dhnetsdk.dll", "dhconfigsdk.dll", "RenderEngine.dll", "Infra.dll", "ImageAlg.dll",
             "play.dll")
RAIZ = ("P2PDll.dll", "SIPClient.dll", "dslalien.dll", "p35114_sdk.dll", "avnetsdk.dll",
        "play.dll", "RenderEngine.dll", "Infra.dll", "ImageAlg.dll", "libeay32.dll",
        "ssleay32.dll", "RootCert.cer", "netServer.pem", "public.pem")
# Imprescindibles: sin ellas no hay NetSDK. El resto, si falta, se avisa y se sigue.
OBLIGATORIAS = NETCLIENT
RUNTIMES = ("msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll")
# Los .py del módulo NetSDK (los mismos que saca sdk_dahua.py del .whl).
PAQUETE_PY = ("NetSDK.py", "SDK_Callback.py", "SDK_Enum.py", "SDK_Struct.py")


def carpeta_sdk():
    """Libs\\win64 del paquete NetSDK instalado (el .whl oficial de Dahua), o None."""
    try:
        import NetSDK
        base = list(NetSDK.__path__)[0]
    except Exception:
        return None
    ruta = os.path.join(base, "Libs", "win64")
    return ruta if os.path.isdir(ruta) else None


def buscar_runtime(nombre, sitios):
    for s in sitios:
        if s and os.path.isfile(os.path.join(s, nombre)):
            return os.path.join(s, nombre)
    return None


def carpetas_extra(repo, entorno=None):
    """Carpetas de donde sacar lo que el paquete instalado no trae (p. ej. las DLL de
    soporte P2P, que algunas versiones del .whl no llevan): sdk_extra\\ del repo (no se
    versiona) y la de la variable DAHUA_SDK_EXTRA si está definida. Solo las que existen."""
    entorno = os.environ if entorno is None else entorno
    sitios = [os.path.join(repo, "sdk_extra"), entorno.get("DAHUA_SDK_EXTRA", "").strip()]
    return [s for s in sitios if s and os.path.isdir(s)]


def buscar(nombre, sdk, extras):
    """Ruta de 'nombre': primero en el paquete NetSDK instalado; si no está, en la
    primera carpeta extra que la tenga. (ruta, carpeta extra o None) o (None, None)."""
    if sdk and os.path.isfile(os.path.join(sdk, nombre)):
        return os.path.join(sdk, nombre), None
    for e in extras:
        if os.path.isfile(os.path.join(e, nombre)):
            return os.path.join(e, nombre), e
    return None, None


def armar(sdk, destino, sitios_runtime, avisar=print, extras=()):
    """Crea 'destino' (la borra antes) con lo de arriba. Lo que el paquete instalado
    ('sdk') no trae se busca en 'extras' (en orden). Devuelve la lista de lo que faltó
    (no imprescindible). ValueError si falta algo imprescindible."""
    extras = list(extras)
    faltan = [n for n in OBLIGATORIAS if buscar(n, sdk, extras)[0] is None]
    if not sdk or faltan:
        raise ValueError(f"no encuentro el NetSDK oficial ({sdk or 'paquete NetSDK sin '
                         'instalar'}); falta: {', '.join(faltan) or 'todo'}")
    if os.path.isdir(destino):
        shutil.rmtree(destino)
    os.makedirs(os.path.join(destino, "netclient"))
    de_extra = []
    for n in NETCLIENT:
        o, e = buscar(n, sdk, extras)
        shutil.copy2(o, os.path.join(destino, "netclient", n))
        if e:
            de_extra.append((os.path.join("netclient", n), e))
    no_estan = []
    for n in RAIZ:
        o, e = buscar(n, sdk, extras)
        if o:
            shutil.copy2(o, os.path.join(destino, n))
            if e:
                de_extra.append((n, e))
        else:
            no_estan.append(n)
    for n in RUNTIMES:
        o = buscar_runtime(n, sitios_runtime)
        if o:
            shutil.copy2(o, os.path.join(destino, n))
        else:
            no_estan.append(n)
    # El módulo de Python: en la carpeta del paquete (sdk es su Libs\win64).
    paquete = os.path.dirname(os.path.dirname(sdk))
    carpeta_py = os.path.join(destino, "python", "NetSDK")
    for n in PAQUETE_PY:
        o = os.path.join(paquete, n)
        if os.path.isfile(o):
            os.makedirs(carpeta_py, exist_ok=True)
            shutil.copy2(o, os.path.join(carpeta_py, n))
        else:
            no_estan.append(os.path.join("python", "NetSDK", n))
    if de_extra:
        avisar("[i] No venían en el paquete NetSDK instalado; tomadas de la carpeta extra:")
        for n, e in de_extra:
            avisar(f"    {n}  <-  {e}")
    if no_estan:
        avisar(f"[AVISO] No están (el verificador puede funcionar igual): {', '.join(no_estan)}")
    return no_estan


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    aqui = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sitios = [sys.base_prefix, os.path.join(aqui, "dll"),
              os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32")]
    try:
        armar(carpeta_sdk(), argv[1], sitios, extras=carpetas_extra(aqui))
    except (OSError, ValueError) as e:
        print(f"[ERROR] {e}")
        return 1
    print(f"[i] dll del verificador (solo NetSDK oficial): {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
