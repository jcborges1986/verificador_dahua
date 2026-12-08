"""Datos de versión de los .exe (tools/version_info.py y el lanzador del portable): sin
ellos los antivirus por aprendizaje automático los puntúan peor (visto 09/12/2026)."""
import ctypes
import os
import re
import shutil
import sys
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
sys.path.insert(0, os.path.join(RAIZ, "tools"))

import portable  # noqa: E402
import version_info as vi  # noqa: E402


def _cs():
    with open(os.path.join(RAIZ, "tools", "lanzador_portable.cs"), encoding="utf-8") as f:
        return f.read()


def _atributo(texto, nombre):
    m = re.search(r'\[assembly: Assembly' + nombre + r'\("([^"]*)"\)\]', texto)
    return m and m.group(1)


def _version_de_exe(ruta, clave):
    """Un valor de la información de versión de un .exe (API de Windows, version.dll)."""
    v = ctypes.windll.version
    tam = v.GetFileVersionInfoSizeW(ruta, None)
    if not tam:
        return None
    buf = ctypes.create_string_buffer(tam)
    v.GetFileVersionInfoW(ruta, 0, tam, buf)
    trad, largo = ctypes.c_void_p(), ctypes.c_uint()
    v.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(trad), ctypes.byref(largo))
    idioma, pagina = ctypes.cast(trad, ctypes.POINTER(ctypes.c_ushort * 2)).contents
    valor = ctypes.c_void_p()
    ruta_valor = f"\\StringFileInfo\\{idioma:04x}{pagina:04x}\\{clave}"
    if not v.VerQueryValueW(buf, ruta_valor, ctypes.byref(valor), ctypes.byref(largo)):
        return None
    return ctypes.wstring_at(valor.value, largo.value).rstrip("\0")


class VersionInfo(unittest.TestCase):
    def test_lanzador_con_los_mismos_datos(self):
        cs = _cs()
        self.assertEqual(_atributo(cs, "Product"), vi.PRODUCTO)
        self.assertEqual(_atributo(cs, "Company"), vi.EMPRESA)
        self.assertEqual(_atributo(cs, "Description"), vi.DESCRIPCION)
        self.assertEqual(_atributo(cs, "Title"), vi.DESCRIPCION)
        self.assertEqual(_atributo(cs, "Copyright"), vi.COPYRIGHT)
        for nombre in ("Version", "FileVersion", "InformationalVersion"):
            self.assertEqual(_atributo(cs, nombre), vi.version_texto(), nombre)

    def test_archivo_para_pyinstaller(self):
        texto = vi.texto_pyinstaller()
        self.assertIn("filevers=(1, 0, 0, 0)", texto)
        for valor in (vi.PRODUCTO, vi.EMPRESA, vi.DESCRIPCION, vi.COPYRIGHT,
                      vi.NOMBRE_ORIGINAL):
            self.assertIn(repr(valor), texto)
        try:
            from PyInstaller.utils.win32 import versioninfo
        except ImportError:
            self.skipTest("sin PyInstaller")
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        ruta = os.path.join(d, "version_info.txt")
        self.assertEqual(vi.main([ruta]), 0)
        info = versioninfo.load_version_info_from_text_file(ruta)
        self.assertEqual(info.ffi.fileVersionMS, 1 << 16)
        self.assertIn(vi.PRODUCTO, str(info))

    def test_build_bat_lo_usa(self):
        with open(os.path.join(RAIZ, "build.bat"), encoding="utf-8") as f:
            texto = f.read()
        self.assertIn('tools\\version_info.py" "%~dp0build\\version_info.txt"', texto)
        linea = next(l for l in texto.splitlines()
                     if "pyinstaller " in l and "--name VerificadorDahua" in l)
        self.assertIn('--version-file "%~dp0build\\version_info.txt"', linea)
        self.assertLess(texto.index("tools\\version_info.py"), texto.index(linea))

    @unittest.skipUnless(sys.platform == "win32" and portable.ruta_csc(),
                         "sin csc.exe (.NET Framework 4)")
    def test_lanzador_compilado_lleva_la_version(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        exe = portable.compilar_lanzador(os.path.join(RAIZ, "tools", "lanzador_portable.cs"),
                                         os.path.join(d, portable.LANZADOR))
        self.assertEqual(_version_de_exe(exe, "ProductName"), vi.PRODUCTO)
        self.assertEqual(_version_de_exe(exe, "CompanyName"), vi.EMPRESA)
        self.assertEqual(_version_de_exe(exe, "FileVersion"), vi.version_texto())
        self.assertEqual(_version_de_exe(exe, "LegalCopyright"), vi.COPYRIGHT)


if __name__ == "__main__":
    unittest.main()
