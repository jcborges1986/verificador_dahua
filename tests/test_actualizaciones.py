"""¿Hay una versión nueva en GitHub? (pedido 11/12/2026). Sin red: GitHub simulado."""
import io
import json
import os
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import actualizaciones as a  # noqa: E402
import portable  # noqa: E402

NOTAS = ("*English below.*\r\n\r\nPrimera versión del **Verificador**.\r\n\r\n"
         "## Novedades\r\n\r\n- Comprueba que pasen datos por el túnel.\r\n"
         "- Avisa de versiones nuevas.\r\n\r\n## Descargas\r\n\r\n| A | B |\r\n"
         "```\r\nabc  x.exe\r\n```\r\n\r\n---\r\n\r\n## English\r\n\r\n"
         "First release.\r\n\r\n### What's new\r\n\r\n- Checks data through the tunnel.\r\n\r\n"
         "### Downloads\r\n")


def github(commit="abcdef1234567890", fecha="2026-12-12T10:00:00Z", notas=NOTAS, falla=False):
    def abrir(req, timeout=None):
        if falla:
            raise OSError("sin red")
        url = req.full_url
        if url.endswith("/releases/latest"):
            datos = {"tag_name": "v1.0.0", "name": "Verificador Dahua 1.0.0",
                     "html_url": "https://github.com/x/y/releases/tag/v1.0.0", "body": notas}
        elif "/commits/v1.0.0" in url:
            datos = {"sha": commit, "commit": {"committer": {"date": fecha}}}
        else:
            raise AssertionError(url)
        r = io.BytesIO(json.dumps(datos).encode())
        r.__enter__ = lambda *s: r
        r.__exit__ = lambda *s: None
        return r
    return abrir


class Version(unittest.TestCase):
    def test_version_propia(self):
        self.assertEqual(a.version_propia("b1c22fa 2026-12-11 18:00 (compilado 2026-12-11 18:01)"),
                         ("b1c22fa", datetime(2026, 12, 11, 18, 0)))
        self.assertEqual(a.version_propia("desconocida (falta version.txt)"), (None, None))
        self.assertEqual(a.version_propia(""), (None, None))

    def test_es_mas_nueva(self):
        rel = {"commit": "abcdef1234567890", "fecha": datetime(2026, 12, 12, 10, 0)}
        self.assertTrue(a.es_mas_nueva(rel, "1111111 2026-12-11 18:00"))
        self.assertFalse(a.es_mas_nueva(rel, "abcdef1 2026-12-12 10:00"))     # la misma
        self.assertFalse(a.es_mas_nueva(rel, "2222222 2026-12-13 09:00"))     # esta es más nueva
        self.assertFalse(a.es_mas_nueva(rel, "3333333 2026-12-12 09:59"))     # margen de 1 min
        self.assertFalse(a.es_mas_nueva(rel, "sin git (desde netsd.py)"))


class Comprobar(unittest.TestCase):
    def test_hay_nueva_con_novedades(self):
        r = a.comprobar("1111111 2026-12-11 18:00", abrir=github())
        self.assertEqual(r["commit"], "abcdef1")
        self.assertIn("Comprueba que pasen datos por el túnel.", r["novedades"])
        self.assertNotIn("Descargas", r["novedades"])
        self.assertNotIn("**", r["novedades"])
        self.assertTrue(r["url"].startswith("https://github.com/"))

    def test_en_ingles(self):
        r = a.comprobar("1111111 2026-12-11 18:00", abrir=github(), ingles=True)
        self.assertIn("Checks data through the tunnel.", r["novedades"])
        self.assertNotIn("Comprueba", r["novedades"])

    def test_al_dia_o_sin_red(self):
        self.assertIsNone(a.comprobar("abcdef1 2026-12-12 10:00", abrir=github()))
        self.assertIsNone(a.comprobar("1111111 2026-12-11 18:00", abrir=github(falla=True)))


class Novedades(unittest.TestCase):
    def test_sin_seccion_el_principio(self):
        notas = "*English below.*\n\nPrimera versión.\n\n## Descargas\n| a |\n\n---\n## English\n\nFirst.\n### Downloads\n"
        self.assertEqual(a.novedades(notas), "Primera versión.")
        self.assertEqual(a.novedades(notas, ingles=True), "First.")

    def test_recorta(self):
        notas = "## Novedades\n" + "\n".join(f"- cambio {i}" for i in range(40))
        lineas = a.novedades(notas, max_lineas=5).split("\n")
        self.assertEqual(len(lineas), 6)
        self.assertEqual(lineas[-1], "…")


class Activado(unittest.TestCase):
    def test_en_pruebas_nunca(self):
        self.assertFalse(a.activado({}))
        with mock.patch.dict(os.environ, {"DAHUA_PROBAR_ACTUALIZACIONES": "1"}):
            self.assertTrue(a.activado({}))
            self.assertFalse(a.activado({"buscar_actualizaciones": False}))
            with mock.patch.dict(os.environ, {"DAHUA_SIN_ACTUALIZACIONES": "1"}):
                self.assertFalse(a.activado({}))

    def test_en_segundo_plano_sin_red_en_pruebas(self):
        with mock.patch.object(a, "comprobar", side_effect=AssertionError("red")):
            leer = portable.buscar_actualizacion_en_segundo_plano("1111111 2026-12-11 18:00")
            self.assertIsNone(leer(1))

    def test_texto(self):
        t = portable.texto_actualizacion({"nombre": "V 1.0.0", "fecha": "12/12/2026 10:00",
                                          "commit": "abcdef1", "novedades": "- algo"},
                                         "1111111 2026-12-11 18:00")
        self.assertIn("versión nueva", t)
        self.assertIn("Novedades:\n- algo", t)
        self.assertIn("SHA-256", t)


if __name__ == "__main__":
    unittest.main()
