"""generar_portable.py - Genera el portable del Verificador Dahua (carpeta, .zip o un
solo .exe) a partir de lo que dejó build.bat en dist\\VerificadorDahua.

    python tools\\generar_portable.py
        Pregunta el formato y la carpeta de destino (lo mismo que hacía la opción 24 del
        Dahua Auditor).

    python tools\\generar_portable.py --exe <destino.exe> [--sin-cifrar] [--origen <carpeta>]
        Sin preguntar: el portable en un solo .exe en <destino.exe> (lo usa build.bat).
        Si <destino.exe> ya existe, lo reemplaza (y su .sha256). Cifra los informes si el
        verificador compilado los cifra, salvo con --sin-cifrar. Código 1 si falla.

    python tools\\generar_portable.py --release <carpeta> [--cifrar] [--origen <carpeta>]
        Para la Release de GitHub en <carpeta>: VerificadorDahua_AAAAMMDD.zip (el portable
        en carpeta) y VerificadorDahua_AAAAMMDD.exe (el mismo en un solo archivo; si está
        el lanzador), cada uno con su .sha256. Los dos SIN las DLL ni el módulo NetSDK de
        Dahua, que no se pueden repartir (el verificador baja el NetSDK oficial al
        abrirse; el .exe único lo deja en una carpeta dll junto a él). No cifra los
        informes con tu clave salvo con --cifrar: quien lo descargue no podría leer los
        suyos.

El portable no lleva informes, registros ni configuración de este PC.
"""
import argparse
import os
import shutil
import sys
from datetime import datetime

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

import portable  # noqa: E402


def generar_exe_sin_preguntar(destino, sin_cifrar=False, origen=None, avisar=print):
    """El portable de un solo .exe en 'destino', reemplazando uno anterior. 0 si va
    bien; 1 (con el motivo en stderr) si no."""
    origen = origen or portable.origen_por_defecto()
    destino = os.path.abspath(destino)
    cifrar = portable.verificador_cifra(origen) and not sin_cifrar
    try:
        for viejo in (destino, destino + ".sha256"):
            if os.path.isfile(viejo):
                os.remove(viejo)
        ruta, tamano = portable.generar_exe(origen, destino, avisar=avisar, cifrar=cifrar)
    except (ValueError, OSError) as e:
        print(f"[ERROR] No se pudo generar el portable de un solo .exe: {e}", file=sys.stderr)
        return 1
    avisar(f"[✔] Portable de un solo archivo: {ruta} ({tamano / 1048576:.1f} MB"
           f"{', cifra los informes' if cifrar else ''})")
    return 0


def generar_release(carpeta, cifrar=False, origen=None, ahora=None, avisar=print):
    """El .zip de la Release de GitHub en 'carpeta': portable en carpeta sin las DLL de
    Dahua, comprimido, con su .sha256 al lado; la carpeta intermedia se borra (nunca
    pisa un .zip anterior). 0 si va bien; 1 (con el motivo en stderr) si no."""
    origen = origen or portable.origen_por_defecto()
    ahora = ahora or datetime.now()
    carpeta = os.path.abspath(carpeta)
    cifrar = cifrar and portable.verificador_cifra(origen)
    base = os.path.join(carpeta, f"VerificadorDahua_{ahora:%Y%m%d}")
    destino, n = base, 1
    while os.path.exists(destino) or os.path.exists(destino + ".zip"):
        n += 1
        destino = f"{base}_{n}"
    try:
        _d, zip_ruta, _t = portable.generar_portable(
            origen, destino, comprimir=True, ahora=ahora, avisar=avisar, cifrar=cifrar,
            sin_sdk=True)
        huella = portable.escribir_huella(zip_ruta)
    except (ValueError, OSError) as e:
        print(f"[ERROR] No se pudo generar el .zip de la Release: {e}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(destino, ignore_errors=True)
    avisar(f"[✔] Release: {zip_ruta} ({os.path.getsize(zip_ruta) / 1048576:.1f} MB, "
           f"sin DLL de Dahua{', cifra los informes' if cifrar else ''})")
    avisar(f"    SHA-256: {huella} (también en {os.path.basename(zip_ruta)}.sha256)")
    # El mismo, en un solo .exe (con el mismo nombre que el .zip).
    exe = os.path.splitext(zip_ruta)[0] + ".exe"
    if os.path.exists(exe):
        avisar(f"[!] Ya existe {exe}: no se genera el .exe de un solo archivo.")
        return 0
    try:
        ruta, tamano = portable.generar_exe(origen, exe, ahora=ahora, avisar=avisar,
                                            cifrar=cifrar, sin_sdk=True)
    except (ValueError, OSError) as e:
        avisar(f"[!] Sin .exe de un solo archivo para la Release ({e}); el .zip vale igual.")
        return 0
    avisar(f"[✔] Release, un solo archivo: {ruta} ({tamano / 1048576:.1f} MB, sin DLL de "
           f"Dahua)")
    avisar(f"    SHA-256: {portable.leer_huella(ruta + '.sha256')} (también en "
           f"{os.path.basename(ruta)}.sha256)")
    return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return 0 if portable.opcion_generar_portable() else 1
    p = argparse.ArgumentParser(description="Genera el portable del Verificador Dahua.")
    modo = p.add_mutually_exclusive_group(required=True)
    modo.add_argument("--exe", metavar="DESTINO.exe",
                      help="ruta del portable de un solo .exe (se reemplaza si existe)")
    modo.add_argument("--release", metavar="CARPETA",
                      help="carpeta donde dejar el .zip para la Release de GitHub (sin DLL "
                           "de Dahua)")
    p.add_argument("--sin-cifrar", action="store_true",
                   help="el portable no cifra los informes aunque el verificador sepa")
    p.add_argument("--cifrar", action="store_true",
                   help="con --release: cifra los informes con tu clave (por defecto no)")
    p.add_argument("--origen", help="carpeta que dejó build.bat (por defecto "
                                    "dist\\VerificadorDahua)")
    a = p.parse_args(argv)
    if a.release:
        return generar_release(a.release, a.cifrar and not a.sin_cifrar, a.origen)
    return generar_exe_sin_preguntar(a.exe, a.sin_cifrar, a.origen)


if __name__ == "__main__":
    for flujo in (sys.stdout, sys.stderr):   # build.bat: la consola puede no ser UTF-8
        try:
            flujo.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main())
