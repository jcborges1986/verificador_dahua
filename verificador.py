"""verificador.py - El Verificador Dahua: el programa propio del portable (opción 24).

Se compila aparte (build.bat, VerificadorDahua.exe) y SOLO abre la verificación:
la ventana del verificador (ventana_portable.py), o con --consola su menú de texto,
y --desinstalar para la entrada de «Aplicaciones» de Windows. No tiene el menú del
Auditor, ni su ventana, ni el visor, ni los análisis de video: no se compilan dentro
(build.bat los excluye), así que no hay archivo que borrar ni opción que lo abra.

--tunnel-p2p es interno: la auditoría completa por número de serie se relanza a sí
misma así para abrir el túnel P2P en un proceso aparte.
"""
# Copyright (C) 2026 Juan Borges. Licencia GPL-3.0 (ver LICENSE).
import os
import sys

import sdk_dahua

# Compilado, el módulo de Python del NetSDK de Dahua no va dentro del .exe (es de Dahua):
# se carga de dll\python, donde lo deja sdk_dahua al descargarlo. Antes de importar netsd.
sdk_dahua.preparar_paquete()

import netsd  # noqa: E402

# Antes de nada: con esto netsd sabe que es el verificador (datos, CVE y reportes junto
# al programa o al .exe, como el portable), haya o no portable.json al lado.
netsd.SOLO_VERIFICACION = True
# Y lo primero de todo: las DLL solo se buscan en la carpeta del programa, System32 y
# las carpetas del SDK que se añadan a propósito (nunca en el directorio actual ni en
# el PATH). El verificador corre desde un USB o desde %TEMP%: ver netsd._endurecer_carga_dll.
netsd._endurecer_carga_dll()


def compilado_solo_lectura():
    """El .exe tiene que llevar el netsd recortado de tools\\fuente_verificador.py (sin
    nada que cambie equipos). Desde el código fuente (pruebas) no hace falta."""
    return not getattr(sys, "frozen", False) or getattr(netsd, "SOLO_LECTURA_COMPILADO", False)


def main(args=None):
    args = list(sys.argv[1:] if args is None else args)
    if not compilado_solo_lectura():
        print("[ERROR] Este verificador se compiló sin el recorte de solo lectura "
              "(tools\\fuente_verificador.py). No se abre: vuelve a compilar con build.bat.")
        return 1
    netsd._preparar_modo_ventana()
    if args[:1] == ["--tunnel-p2p"]:
        netsd._ejecutar_tunel_subproceso()
        return 0
    if args[:1] == ["--instalar-sdk"]:
        # Instalar el NetSDK de Dahua desde un .zip bajado a mano (o descargarlo).
        return sdk_dahua.desde_argumentos(args)
    if args in ([], ["--consola"]):
        # Si faltan las DLL del NetSDK de Dahua (no van en el repositorio), ofrece bajar
        # el NetSDK oficial de la web de Dahua (ver sdk_dahua.py).
        sdk_dahua.al_arrancar(os.path.join(sdk_dahua.carpeta_programa(), "dll"),
                              ventana=not args,
                              paquete_cargado=getattr(netsd, "NETSDK_WRAPPER_DISPONIBLE", False))
    return netsd.arrancar_verificador(args)


if __name__ == "__main__":
    sys.exit(main() or 0)
