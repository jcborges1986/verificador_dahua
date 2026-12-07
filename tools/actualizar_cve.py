"""Actualiza cve_dahua.json (junto a netsd.py) con las vulnerabilidades
públicas de equipos Dahua (NVD y CISA KEV). Es lo mismo que la opción 8 del
menú del auditor.

Uso (desde la carpeta del proyecto):
    python tools\\actualizar_cve.py
"""
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

import netsd  # noqa: E402

if __name__ == "__main__":
    total, explotadas = netsd.actualizar_base_cve(os.path.join(RAIZ, "cve_dahua.json"))
    print(f"{total} vulnerabilidades con equipos Dahua ({explotadas} explotadas activamente).")
