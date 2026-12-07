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
  Microsoft): los piden SIPClient, dslalien y p35114_sdk.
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


def armar(sdk, destino, sitios_runtime, avisar=print):
    """Crea 'destino' (la borra antes) con lo de arriba. Devuelve la lista de lo que
    faltó (no imprescindible). ValueError si falta algo imprescindible."""
    faltan = [n for n in OBLIGATORIAS if not os.path.isfile(os.path.join(sdk or "", n))]
    if not sdk or faltan:
        raise ValueError(f"no encuentro el NetSDK oficial ({sdk or 'paquete NetSDK sin '
                         'instalar'}); falta: {', '.join(faltan) or 'todo'}")
    if os.path.isdir(destino):
        shutil.rmtree(destino)
    os.makedirs(os.path.join(destino, "netclient"))
    for n in NETCLIENT:
        shutil.copy2(os.path.join(sdk, n), os.path.join(destino, "netclient", n))
    no_estan = []
    for n in RAIZ:
        o = os.path.join(sdk, n)
        if os.path.isfile(o):
            shutil.copy2(o, os.path.join(destino, n))
        else:
            no_estan.append(n)
    for n in RUNTIMES:
        o = buscar_runtime(n, sitios_runtime)
        if o:
            shutil.copy2(o, os.path.join(destino, n))
        else:
            no_estan.append(n)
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
        armar(carpeta_sdk(), argv[1], sitios)
    except (OSError, ValueError) as e:
        print(f"[ERROR] {e}")
        return 1
    print(f"[i] dll del verificador (solo NetSDK oficial): {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
