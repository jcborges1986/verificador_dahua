"""Idioma (Español / English) y país (España / Genérico): idioma.py."""
import builtins
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import idioma  # noqa: E402


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p = mock.patch.dict(os.environ, {"LOCALAPPDATA": self.tmp.name,
                                         "DAHUA_IDIOMA_CONFIG": "1"}, clear=False)
        p.start()
        self.addCleanup(p.stop)
        for k in ("DAHUA_IDIOMA", "DAHUA_PAIS", "DAHUA_GUI"):
            os.environ.pop(k, None)
        self._reset()
        self.addCleanup(self._reset)

    def _reset(self):
        idioma._estado.update(idioma=None, pais=None)
        idioma._cache.clear()

    def _dic(self, datos):
        idioma._dic = None
        with mock.patch.object(idioma, "_carpetas", return_value=[self.tmp.name]):
            with open(os.path.join(self.tmp.name, "textos_en.json"), "w", encoding="utf-8") as f:
                json.dump(datos, f, ensure_ascii=False)
            idioma._diccionario()
        self.addCleanup(setattr, idioma, "_dic", None)


class TestConfiguracion(_Base):
    def test_por_defecto_espanol_y_espana(self):
        self.assertEqual(idioma.idioma(), "es")
        self.assertEqual(idioma.pais(), "ES")
        self.assertFalse(idioma.activo())
        self.assertEqual(idioma.traducir("Hola (RGPD)"), "Hola (RGPD)")

    def test_guardar_y_leer(self):
        idioma.guardar("en", "GEN")
        self._reset()
        self.assertEqual((idioma.idioma(), idioma.pais()), ("en", "GEN"))
        with open(idioma._ruta_config(), encoding="utf-8") as f:
            cfg = json.load(f)
        self.assertEqual((cfg["idioma"], cfg["pais"]), ("en", "GEN"))

    def test_consola_al_pasar_a_ingles_propone_generico(self):
        respuestas = iter(["2", ""])   # English y Enter en el país
        with mock.patch("builtins.input", lambda _p="": next(respuestas)), \
                mock.patch("builtins.print"):
            idioma.opcion_consola()
        self.assertEqual((idioma.idioma(), idioma.pais()), ("en", "GEN"))

    def test_consola_ingles_y_espana_a_mano(self):
        respuestas = iter(["2", "1"])
        with mock.patch("builtins.input", lambda _p="": next(respuestas)), \
                mock.patch("builtins.print"):
            idioma.opcion_consola()
        self.assertEqual((idioma.idioma(), idioma.pais()), ("en", "ES"))

    def test_valor_raro_vuelve_al_defecto(self):
        os.environ["DAHUA_IDIOMA"] = "fr"
        os.environ["DAHUA_PAIS"] = "XX"
        self.addCleanup(os.environ.pop, "DAHUA_IDIOMA", None)
        self.addCleanup(os.environ.pop, "DAHUA_PAIS", None)
        self.assertEqual((idioma.idioma(), idioma.pais()), ("es", "ES"))


class TestTraducir(_Base):
    def setUp(self):
        super().setUp()
        idioma.guardar("en", "ES")
        self._dic({"Selecciona una opción:": "Choose an option:",
                   "[i] Leyendo": "[i] Reading",
                   "canal": "channel",
                   "Igual": "Igual"})

    def test_frase_entera_conserva_espacios(self):
        self.assertEqual(idioma.traducir("\n  Selecciona una opción: "), "\n  Choose an option: ")

    def test_trozo_de_fstring(self):
        self.assertEqual(idioma.traducir("[i] Leyendo 10.0.0.1..."), "[i] Reading 10.0.0.1...")

    def test_solo_palabras_enteras(self):
        self.assertEqual(idioma.traducir("canales del canal 3"), "canales del channel 3")

    def test_sin_traduccion_sale_igual(self):
        self.assertEqual(idioma.traducir("Texto desconocido"), "Texto desconocido")

    def test_respuesta_y_es_s(self):
        self.assertEqual(idioma.respuesta("y"), "s")
        self.assertEqual(idioma.respuesta(" YES "), " s ")
        self.assertEqual(idioma.respuesta("n"), "n")

    def test_respuesta_en_espanol_no_cambia(self):
        idioma.guardar("es", "ES")
        self.assertEqual(idioma.respuesta("y"), "y")


class TestPaisGenerico(_Base):
    def setUp(self):
        super().setUp()
        idioma.guardar("es", "GEN")

    def test_quita_citas(self):
        t = idioma.traducir("CONSERVACIÓN SUPERIOR A 30 DÍAS (RGPD): el equipo guarda 40 días")
        self.assertEqual(t, "CONSERVACIÓN SUPERIOR A 30 DÍAS: el equipo guarda 40 días")

    def test_aepd(self):
        self.assertIn("la autoridad de protección de datos",
                      idioma.traducir("no es proporcionado según la AEPD"))

    def test_celda_solo_de_leyes(self):
        self.assertEqual(idioma.traducir("LOPDGDD art. 22.3; RGPD art. 5.1.e"), "—")
        self.assertEqual(idioma.traducir("RGPD art. 32; ISO 27001 A.8.8"), "ISO 27001 A.8.8")

    def test_el_rgpd(self):
        self.assertEqual(idioma.traducir("para cumplir el RGPD/LOPDGDD."),
                         "para cumplir la normativa de protección de datos.")

    def test_aviso_legal_y_ens(self):
        import netsd
        self.assertNotIn("Código Penal", netsd._aviso_legal())
        idioma.guardar("es", "ES")
        self.assertIn("Código Penal", netsd._aviso_legal())


class TestConsola(_Base):
    def test_print_e_input_traducidos(self):
        idioma.guardar("en", "ES")
        self._dic({"Selecciona una opción:": "Choose an option:"})
        salida = []
        orig_p, orig_i = builtins.print, builtins.input
        self.addCleanup(setattr, builtins, "print", orig_p)
        self.addCleanup(setattr, builtins, "input", orig_i)
        self.addCleanup(setattr, idioma, "_global_instalado", False)
        builtins.print = lambda *a, **k: salida.append(a)
        builtins.input = lambda p="": salida.append(p) or "y"
        with mock.patch.object(idioma, "instalar_tk"), mock.patch.object(idioma, "instalar_informes"):
            idioma._global_instalado = False
            idioma.instalar_todo()
        print("Selecciona una opción:")
        r = input("Selecciona una opción: ")
        self.assertEqual(salida[0], ("Choose an option:",))
        self.assertEqual(salida[1], "Choose an option: ")
        self.assertEqual(r, "s")

    def test_motor_de_la_ventana_sigue_en_espanol(self):
        idioma.guardar("en", "ES")
        os.environ["DAHUA_GUI"] = "1"
        self.addCleanup(os.environ.pop, "DAHUA_GUI", None)
        self._dic({"Selecciona una opción:": "Choose an option:"})
        salida = []
        orig_p, orig_i = builtins.print, builtins.input
        self.addCleanup(setattr, builtins, "print", orig_p)
        self.addCleanup(setattr, builtins, "input", orig_i)
        self.addCleanup(setattr, idioma, "_global_instalado", False)
        builtins.print = lambda *a, **k: salida.append(a)
        builtins.input = lambda p="": salida.append(p) or "yes"
        with mock.patch.object(idioma, "instalar_tk"), mock.patch.object(idioma, "instalar_informes"):
            idioma._global_instalado = False
            idioma.instalar_todo()
        print("Selecciona una opción:")
        r = input("Selecciona una opción: ")
        self.assertEqual(salida[0], ("Selecciona una opción:",))
        self.assertEqual(salida[1], "Selecciona una opción: ")
        self.assertEqual(r, "s")


class TestDocx(_Base):
    def test_word_traducido_al_guardar(self):
        idioma.guardar("en", "ES")
        self._dic({"Resultados por equipo": "Results by device", "Cumple": "Compliant"})
        import docx
        doc = docx.Document()
        doc.add_heading("4. Resultados por equipo", level=1)
        t = doc.add_table(rows=1, cols=1)
        t.rows[0].cells[0].text = "Cumple"
        idioma.traducir_docx(doc)
        self.assertEqual(doc.paragraphs[0].text, "4. Results by device")
        self.assertEqual(t.rows[0].cells[0].text, "Compliant")

    def test_todas_las_celdas_de_una_tabla(self):
        # Visto real 30/11/2026: con id() se saltaban celdas («Cliente», «Sitio»...).
        idioma.guardar("en", "ES")
        self._dic({"Cliente": "Customer", "Sitio": "Site", "Fecha": "Date"})
        import docx
        doc = docx.Document()
        t = doc.add_table(rows=30, cols=2)
        for fila in t.rows:
            fila.cells[0].text = "Cliente"
            fila.cells[1].text = "Sitio"
        idioma.traducir_docx(doc)
        self.assertEqual({c.text for f in t.rows for c in f.cells}, {"Customer", "Site"})

    def test_numero_de_pagina_no_se_borra(self):
        # Visto real 30/11/2026: el pie salía «Page of», sin los campos PAGE/NUMPAGES.
        idioma.guardar("en", "ES")
        self._dic({"Página": "Page"})
        import docx
        import netsd
        doc = docx.Document()
        pie = doc.sections[0].footer.paragraphs[0]
        pie.add_run("Copia nº 2026-0001-AAAA para PEPE · Página ")
        netsd._campo_word(pie, "PAGE")
        pie.add_run(" de ")
        netsd._campo_word(pie, "NUMPAGES")
        idioma.traducir_docx(doc)
        xml = pie._p.xml
        self.assertIn("PAGE", xml)
        self.assertIn("NUMPAGES", xml)
        self.assertEqual(pie.text, "Copia nº 2026-0001-AAAA para PEPE · Page  of ")

    def test_nombres_de_archivo(self):
        idioma.guardar("en", "ES")
        self.assertEqual(idioma.sufijo_archivo("_huellas"), "_hashes")
        self.assertEqual(idioma.sufijo_archivo("_cumplimiento"), "_compliance")
        self.assertEqual(idioma.sufijo_archivo("_otro"), "_otro")
        self.assertEqual(idioma.traducir("ver '_huellas.txt'"), "ver '_hashes.txt'")
        idioma.guardar("es", "ES")
        self.assertEqual(idioma.sufijo_archivo("_huellas"), "_huellas")

    def test_firma(self):
        idioma.guardar("en", "ES")
        self._dic({"Firma del técnico": "Technician's signature", "Nombre:": "Name:",
                   "Fecha:": "Date:", "Lugar:": "Place:", "Firma:": "Signature:"})
        import docx
        import netsd
        doc = docx.Document()
        netsd._agregar_bloque_firma(doc, "PEDRO")
        idioma.traducir_docx(doc)
        datos, firma = doc.tables[0].rows[0].cells
        self.assertTrue(datos.text.startswith("Name: PEDRO\nDate: "))
        self.assertIn("Place:", datos.text)
        self.assertTrue(firma.text.startswith("Signature:"))

    def test_reglas_con_datos(self):
        idioma.guardar("en", "ES")
        self._dic({"Últimos 7 días:": "Latest 7 days:"})
        self.assertEqual(idioma.traducir("puerto 53: DNS"), "port 53: DNS")
        self.assertEqual(idioma.traducir("Red 192.168.1.0/24"), "Network 192.168.1.0/24")
        self.assertEqual(idioma.traducir("4 desde 2026-11-25"), "4 since 2026-11-25")
        self.assertEqual(idioma.traducir("admin desde 192.168.1.55"), "admin from 192.168.1.55")
        self.assertEqual(idioma.traducir("Y 10 más"), "And 10 más")

    def test_trozo_que_acaba_en_signo_pegado_a_lo_que_sigue(self):
        # Visto real 30/11/2026: «... del cliente (» + «sin nombre) ...» no se traducía.
        idioma.guardar("en", "ES")
        self._dic({"Si tienes permiso del cliente (": "If you have the client's permission (",
                   ") para revisar esa red": ") to review that network"})
        self.assertEqual(idioma.traducir("Si tienes permiso del cliente (X) para revisar esa red"),
                         "If you have the client's permission (X) to review that network")

    def test_autorizo_en_ingles(self):
        idioma.guardar("en", "ES")
        self._dic({"Escribe AUTORIZO:": "Type AUTORIZO:"})
        self.assertEqual(idioma.traducir("Escribe AUTORIZO:"), "Type AUTHORIZE:")
        for bueno in ("AUTORIZO", "AUTHORIZE", " AUTHORIZE "):
            self.assertTrue(idioma.es_autorizo(bueno))
        for malo in ("", "autorizo", "authorize", "SI"):
            self.assertFalse(idioma.es_autorizo(malo))
        import movimiento_lateral as ml
        self.assertIsNotNone(ml.pedir_autorizacion("10.0.0.0/24", None, "T", lambda _p: "AUTHORIZE"))
        import portable
        self.assertIsNotNone(portable.autorizar_seriales(["AB12CD34EF56"], None, "T", "AUTHORIZE"))

    def test_autorizo_en_espanol_no_cambia(self):
        idioma.guardar("es", "ES")
        self.assertEqual(idioma.traducir("Escribe AUTORIZO:"), "Escribe AUTORIZO:")

    def test_n_de_m_y_trozo_suelto(self):
        idioma.guardar("en", "ES")
        self._dic({"canal": "channel"})
        self.assertEqual(idioma.traducir("1 de 4 canal"), "1 of 4 channel")
        self.assertEqual(idioma.traducir(" de "), " of ")
        self.assertEqual(idioma.traducir("Ayuntamiento de Villaejemplo"), "Ayuntamiento de Villaejemplo")


if __name__ == "__main__":
    unittest.main()
