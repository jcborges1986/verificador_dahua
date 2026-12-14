"""tools/licencias_terceros.py: créditos y licencias de lo que lleva el Verificador Dahua
(25/11/2026)."""
import ast
import importlib.metadata as md
import os
import re
import shutil
import sys
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "tools"))

import licencias_terceros as lt  # noqa: E402


class Armar(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.destino = os.path.join(self.dir, "licencias")

    def test_terceros_con_cada_licencia(self):
        os.makedirs(self.destino)
        with open(os.path.join(self.destino, "YOLOX-Apache-2.0.txt"), "w") as f:
            f.write("de antes")   # lo que había se borra
        faltan = lt.armar(self.destino, avisar=lambda *_: None)
        with open(os.path.join(self.destino, "TERCEROS.txt"), encoding="utf-8-sig") as f:
            texto = f.read()
        self.assertFalse(os.path.exists(os.path.join(self.destino, "YOLOX-Apache-2.0.txt")))
        nombres = ["dh-p2p", "NetSDK de Dahua", "Microsoft Visual C++", "NVD", "CISA",
                   "Desarrollado por Juan Borges con la ayuda de Claude (Anthropic)."]
        # Lo que solo está al compilar en Windows (Python de python.org, PyInstaller) o si
        # se puso la licencia de dh-fwd en terceros/dh-fwd/ (no viene en el repositorio).
        if os.path.isfile(os.path.join(sys.base_prefix, "LICENSE.txt")):
            nombres.append("Python")
        try:
            md.version("pyinstaller")
            nombres.append("PyInstaller")
        except md.PackageNotFoundError:
            pass
        if os.path.isfile(os.path.join(RAIZ, "terceros", "dh-fwd", "LICENSE")):
            nombres.append("dh-fwd")
        for nombre in nombres:
            self.assertIn(nombre, texto)
        instalados = []
        for dist, _para, _lic in lt.PAQUETES:
            try:
                md.version(dist)
            except md.PackageNotFoundError:
                continue
            instalados.append(dist)
            self.assertIn(f"* {dist} ", texto)
            # su licencia, copiada y nombrada en TERCEROS.txt
            carpeta = os.path.join(self.destino, lt._seguro(dist))
            self.assertTrue(os.listdir(carpeta), dist)
        self.assertGreater(len(instalados), 10)
        # todo lo que TERCEROS.txt dice que está, está
        for rutas in re.findall(r"Texto:\s+(.+)", texto):
            for r in rutas.split(", "):
                self.assertTrue(os.path.isfile(os.path.join(self.destino, r.strip())), r)
        self.assertEqual([f for f in faltan if "sin archivo" in f], [])

    def test_opcional_no_instalado_no_es_un_aviso(self):
        """Lo que no está instalado no lo mete PyInstaller: no falta su licencia."""
        real = lt.licencias_de

        def sin_fonttools(dist, destino):
            if dist == "fonttools":
                raise md.PackageNotFoundError(dist)
            return real(dist, destino)
        lt.licencias_de, orig = sin_fonttools, lt.licencias_de
        try:
            faltan = lt.armar(self.destino, avisar=lambda *_: None)
        finally:
            lt.licencias_de = orig
        self.assertNotIn("fonttools", faltan)
        with open(os.path.join(self.destino, "TERCEROS.txt"), encoding="utf-8-sig") as f:
            self.assertNotIn("* fonttools", f.read())

    def test_build_bat_la_usa(self):
        with open(os.path.join(RAIZ, "build.bat"), encoding="utf-8") as f:
            self.assertIn(r'python tools\licencias_terceros.py "dist\VerificadorDahua\verificador'
                          r'\licencias"', f.read())

    def test_librerias_que_importa_el_verificador_estan(self):
        """Las librerías de terceros que importan los módulos del verificador están en
        la lista (si se añade una, hay que añadir su licencia)."""
        nombres = {d for d, _p, _l in lt.PAQUETES}
        por_modulo = md.packages_distributions()
        propios = {f[:-3] for f in os.listdir(RAIZ) if f.endswith(".py")}
        estandar = set(sys.stdlib_module_names)
        sin_licencia = set()
        for archivo in ("netsd.py", "portable.py", "ventana_portable.py", "verificador.py",
                        "movimiento_lateral.py", "exportar_excel.py", "ubicacion.py",
                        "netsd_diagnostico_p2p.py", "sello_tiempo.py", "docx_a_pdf.py"):
            with open(os.path.join(RAIZ, archivo), encoding="utf-8") as f:
                arbol = ast.parse(f.read())
            for n in ast.walk(arbol):
                if isinstance(n, ast.Import):
                    mods = [a.name.split(".")[0] for a in n.names]
                elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
                    mods = [n.module.split(".")[0]]
                else:
                    continue
                for m in mods:
                    if m in estandar or m in propios or m in ("NetSDK", "PyInstaller"):
                        continue
                    for d in por_modulo.get(m, []):
                        if d not in nombres:
                            sin_licencia.add(f"{m} ({d}, en {archivo})")
        self.assertEqual(sorted(sin_licencia), [])


if __name__ == "__main__":
    unittest.main()
