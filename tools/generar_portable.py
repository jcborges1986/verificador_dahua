"""generar_portable.py - Genera el portable del Verificador Dahua (carpeta, .zip o un
solo .exe) a partir de lo que dejó build.bat en dist\\VerificadorDahua.

    python tools\\generar_portable.py

Pregunta el formato y la carpeta de destino (lo mismo que hacía la opción 24 del Dahua
Auditor). El portable no lleva informes, registros ni configuración de este PC.
"""
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

import portable  # noqa: E402

if __name__ == "__main__":
    sys.exit(0 if portable.opcion_generar_portable() else 1)
