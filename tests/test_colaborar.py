"""Enlace de Ko-fi en «Acerca de» del Auditor y del Verificador Dahua (04/12/2026).

Sin ventana: comprueba que el enlace es fijo en el código y que las dos ventanas lo usan.
    python -m unittest discover -s tests -v
"""
import ast
import os
import sys
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
import autor  # noqa: E402

KOFI = "https://ko-fi.com/juanborges86"


def _fuente(nombre):
    with open(os.path.join(RAIZ, nombre), encoding="utf-8") as f:
        return f.read()


def _metodo(nombre_archivo, metodo):
    for nodo in ast.walk(ast.parse(_fuente(nombre_archivo))):
        if isinstance(nodo, ast.FunctionDef) and nodo.name == metodo:
            return ast.unparse(nodo)
    raise AssertionError(f"no encuentro {metodo} en {nombre_archivo}")


class EnlaceKofi(unittest.TestCase):
    def test_enlace_fijo_y_seguro(self):
        self.assertEqual(autor.AUTOR["kofi"], KOFI)
        self.assertTrue(autor.TEXTO_COLABORAR)
        self.assertIn("Ko-fi", autor.TEXTO_COLABORAR)

    def test_autor_no_lee_archivos(self):
        """Que nadie pueda cambiar el enlace dejando un archivo en el USB."""
        codigo = _fuente("autor.py")
        for prohibido in ("open(", "json", "import os", "environ", "portable"):
            self.assertNotIn(prohibido, codigo)

    def test_acerca_del_verificador_lo_muestra(self):
        cuerpo = _metodo("ventana_portable.py", "acerca_de")
        self.assertIn("TEXTO_COLABORAR", cuerpo)
        self.assertIn("AUTOR['kofi']", cuerpo)

    def test_en_el_readme(self):
        readme = os.path.join(RAIZ, "README.md")
        if not os.path.exists(readme):
            self.skipTest("sin README.md")
        with open(readme, encoding="utf-8") as f:
            self.assertIn(KOFI, f.read())

    def test_traducido(self):
        import json
        with open(os.path.join(RAIZ, "textos_en.json"), encoding="utf-8") as f:
            self.assertIn(autor.TEXTO_COLABORAR, json.load(f))


if __name__ == "__main__":
    unittest.main()
