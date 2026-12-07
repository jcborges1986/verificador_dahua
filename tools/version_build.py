"""Escribe la versión del verificador (commit, fecha del commit y de la compilación)
en el archivo indicado. Lo llama build.bat para que el verificador muestre
con qué código se compiló.

Uso: python tools\\version_build.py dist\\VerificadorDahua\\version.txt
"""
import os
import subprocess
import sys
from datetime import datetime


def _git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True,
                              cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                              timeout=10).stdout.strip()
    except Exception:
        return ""


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    commit = _git("log", "-1", "--format=%h %cd", "--date=format:%Y-%m-%d %H:%M") or "sin git"
    sucio = " + cambios sin commit" if _git("status", "--porcelain", "netsd.py") else ""
    texto = f"{commit}{sucio} (compilado {datetime.now():%Y-%m-%d %H:%M})"
    with open(sys.argv[1], "w", encoding="utf-8") as f:
        f.write(texto + "\n")
    print(f"Versión: {texto}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
