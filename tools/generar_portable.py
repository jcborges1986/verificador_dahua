"""generar_portable.py - Genera el portable del Verificador Dahua (carpeta, .zip o un
solo .exe) a partir de lo que dejó build.bat en dist\\VerificadorDahua.

    python tools\\generar_portable.py
        Pregunta el formato y la carpeta de destino (lo mismo que hacía la opción 24 del
        Dahua Auditor).

    python tools\\generar_portable.py --exe <destino.exe> [--sin-cifrar] [--origen <carpeta>]
        Sin preguntar: el portable en un solo .exe en <destino.exe> (lo usa build.bat).
        Si <destino.exe> ya existe, lo reemplaza (y su .sha256). Cifra los informes si el
        verificador compilado los cifra, salvo con --sin-cifrar. Código 1 si falla.

El portable no lleva informes, registros ni configuración de este PC.
"""
import argparse
import os
import sys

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


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        return 0 if portable.opcion_generar_portable() else 1
    p = argparse.ArgumentParser(description="Genera el portable del Verificador Dahua.")
    p.add_argument("--exe", required=True, metavar="DESTINO.exe",
                   help="ruta del portable de un solo .exe (se reemplaza si existe)")
    p.add_argument("--sin-cifrar", action="store_true",
                   help="el portable no cifra los informes aunque el verificador sepa")
    p.add_argument("--origen", help="carpeta que dejó build.bat (por defecto "
                                    "dist\\VerificadorDahua)")
    a = p.parse_args(argv)
    return generar_exe_sin_preguntar(a.exe, a.sin_cifrar, a.origen)


if __name__ == "__main__":
    for flujo in (sys.stdout, sys.stderr):   # build.bat: la consola puede no ser UTF-8
        try:
            flujo.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    sys.exit(main())
