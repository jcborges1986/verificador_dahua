"""version_info.py - Los datos de versión (producto, autor, descripción, copyright) que
llevan los .exe del Verificador: el de PyInstaller (VerificadorDahua.exe) y el lanzador del
portable de un solo .exe (tools/lanzador_portable.cs, con los mismos valores en sus
atributos [assembly: ...]; una prueba comprueba que coinciden).

Sin estos datos un .exe sale con versión 0.0.0.0 y sin producto ni autor, y los antivirus
que puntúan por aprendizaje automático lo ven más sospechoso (visto 09/12/2026: el .exe de
un solo archivo, 11 de 61 en VirusTotal, entre ellos Microsoft Defender).

    python tools\\version_info.py build\\version_info.txt     (lo llama build.bat)

Deja el archivo de versión que PyInstaller lee con --version-file.
"""
# Copyright (C) 2026 Juan Borges. Licencia GPL-3.0 (ver LICENSE).
import sys

VERSION = (1, 0, 0, 0)
PRODUCTO = "Verificador Dahua"
EMPRESA = "Juan Borges"
DESCRIPCION = "Verificador Dahua - comprobación de seguridad de equipos Dahua (solo lectura)"
COPYRIGHT = "Copyright (C) 2026 Juan Borges. GPL-3.0"
NOMBRE_INTERNO = "VerificadorDahua"
NOMBRE_ORIGINAL = "VerificadorDahua.exe"


def version_texto(version=VERSION):
    return ".".join(map(str, version))


def texto_pyinstaller(version=VERSION):
    """El archivo de versión en el formato de PyInstaller (VSVersionInfo)."""
    v = tuple(version)
    cadenas = (("CompanyName", EMPRESA), ("FileDescription", DESCRIPCION),
               ("FileVersion", version_texto(v)), ("InternalName", NOMBRE_INTERNO),
               ("LegalCopyright", COPYRIGHT), ("OriginalFilename", NOMBRE_ORIGINAL),
               ("ProductName", PRODUCTO), ("ProductVersion", version_texto(v)))
    filas = ",\n".join(f"          StringStruct({k!r}, {val!r})" for k, val in cadenas)
    return f"""# UTF-8
# Generado por tools/version_info.py: no editar a mano.
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={v},
    prodvers={v},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '0C0A04B0',
        [
{filas}
        ])
    ]),
    VarFileInfo([VarStruct('Translation', [0x0C0A, 1200])])
  ]
)
"""


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print(__doc__)
        return 2
    with open(argv[0], "w", encoding="utf-8") as f:
        f.write(texto_pyinstaller())
    print(f"Versión de los .exe: {version_texto()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
