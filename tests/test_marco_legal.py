"""Al abrir por primera vez: los informes están pensados para el marco legal de España;
en otro país se elige Español genérico o English generic (pedido 11/12/2026)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_idioma import _Base  # noqa: E402
import idioma  # noqa: E402
import netsd  # noqa: E402


class Marco(_Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(idioma, "instalar_todo")
        self.instalar = p.start()
        self.addCleanup(p.stop)

    def _cfg(self):
        with open(idioma._ruta_config(), encoding="utf-8") as f:
            return json.load(f)

    def test_primera_vez_pregunta_y_luego_no(self):
        self.assertTrue(idioma.falta_elegir_marco())
        idioma.elegir_marco(0)
        self.assertFalse(idioma.falta_elegir_marco())
        self.assertEqual((idioma.idioma(), idioma.pais()), ("es", "ES"))

    def test_las_tres_opciones(self):
        for respuesta, esperado in (("1", ("es", "ES")), ("2", ("es", "GEN")),
                                    ("3", ("en", "GEN")), ("", ("es", "ES")),
                                    ("9", ("es", "ES"))):
            with mock.patch("builtins.print"):
                r = idioma.preguntar_marco_consola(lambda _p: respuesta)
            self.assertEqual(r, esperado, respuesta)
            self.assertEqual((idioma.idioma(), idioma.pais()), esperado)
            cfg = self._cfg()
            self.assertEqual((cfg["idioma"], cfg["pais"]), esperado)
            self.assertTrue(cfg["marco_elegido"])
        self.assertTrue(self.instalar.called)   # se aplica desde ya

    def test_el_aviso_nombra_espana_y_es_bilingue(self):
        self.assertIn("marco legal de España", idioma.AVISO_MARCO)
        self.assertIn("Spanish legal framework", idioma.AVISO_MARCO)
        self.assertEqual(len(idioma.MARCOS), len(idioma.TEXTOS_MARCOS))

    def test_no_pregunta_con_pais_por_entorno_ni_en_tests(self):
        with mock.patch.dict(os.environ, {"DAHUA_PAIS": "GEN"}):
            self.assertFalse(idioma.falta_elegir_marco())
        with mock.patch.dict(os.environ, {"DAHUA_IDIOMA_CONFIG": ""}):
            self.assertFalse(idioma.falta_elegir_marco())   # en los tests, nunca


class Arranque(unittest.TestCase):
    def test_consola_o_ventana(self):
        with mock.patch.object(idioma, "falta_elegir_marco", return_value=True), \
                mock.patch.object(idioma, "preguntar_marco_consola") as consola, \
                mock.patch.object(idioma, "preguntar_marco_tk") as ventana:
            netsd._preguntar_marco_legal(consola=True)
            consola.assert_called_once_with()
            ventana.assert_not_called()
            netsd._preguntar_marco_legal(consola=False)
            ventana.assert_called_once_with()

    def test_ya_elegido_no_pregunta(self):
        with mock.patch.object(idioma, "falta_elegir_marco", return_value=False), \
                mock.patch.object(idioma, "preguntar_marco_tk") as ventana:
            netsd._preguntar_marco_legal()
        ventana.assert_not_called()

    def test_un_fallo_no_impide_abrir(self):
        with mock.patch.object(idioma, "falta_elegir_marco", return_value=True), \
                mock.patch.object(idioma, "preguntar_marco_tk", side_effect=RuntimeError("tk")):
            netsd._preguntar_marco_legal()   # no lanza


if __name__ == "__main__":
    unittest.main()
