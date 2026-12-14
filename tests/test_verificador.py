"""El Verificador Dahua (verificador.py): el programa del portable, compilado aparte y
sin el resto del Auditor (pedido 25/11/2026: que no baste con borrar portable.json
para tener la herramienta completa)."""
import ast
import os
import re
import sys
import unittest
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

import netsd  # noqa: E402


def importar_verificador():
    # Sin endurecer de verdad la carga de DLL del proceso de las pruebas.
    with mock.patch.object(netsd, "SOLO_VERIFICACION", netsd.SOLO_VERIFICACION), \
            mock.patch.object(netsd, "_endurecer_carga_dll"):
        import verificador  # noqa: F401
    return sys.modules["verificador"]


class Arranque(unittest.TestCase):
    def setUp(self):
        p = mock.patch.object(netsd, "SOLO_VERIFICACION", True)
        p.start()
        self.addCleanup(p.stop)
        self.v = importar_verificador()

    def test_siempre_es_portable_aunque_no_haya_portable_json(self):
        with mock.patch.object(netsd, "_info_portable", return_value={}):
            self.assertTrue(netsd._modo_portable())
        # con una carpeta concreta (p. ej. al instalar) sigue mirando su portable.json
        with mock.patch.object(netsd, "_info_portable", return_value={}):
            self.assertFalse(netsd._modo_portable("C:/otra"))

    def test_cualquier_argumento_abre_solo_el_verificador(self):
        """Ni --visor, ni --gui, ni nada abre el Auditor: todo va a arrancar_verificador."""
        import sdk_dahua
        for args in ([], ["--visor"], ["--gui"], ["--consola"], ["--reporte", "x"],
                     ["--desinstalar"]):
            # Sin el NetSDK (GitHub Actions) al_arrancar abriría «¿Descargar?» y la prueba
            # se quedaba esperando para siempre (visto 08/12/2026).
            with mock.patch.object(netsd, "arrancar_verificador", return_value=0) as arr, \
                    mock.patch.object(sdk_dahua, "al_arrancar") as sdk:
                self.assertEqual(self.v.main(args), 0)
            arr.assert_called_once_with(args)
            self.assertEqual(sdk.called, args in ([], ["--consola"]))
        # Y el menú del Auditor ni siquiera está en este netsd.
        self.assertFalse(hasattr(netsd, "menu"))

    def test_tunel_p2p_interno(self):
        with mock.patch.object(netsd, "_ejecutar_tunel_subproceso") as tunel, \
                mock.patch.object(netsd, "arrancar_verificador") as arr:
            self.v.main(["--tunnel-p2p", "SN", "1", "admin", "dmss"])
        tunel.assert_called_once()
        arr.assert_not_called()

    def test_arrancar_verificador(self):
        import portable
        import ventana_portable
        with mock.patch.object(netsd, "_limpiar_tuneles_huerfanos"), \
                mock.patch.object(netsd, "_esconder_consola_propia"), \
                mock.patch.object(netsd, "_datos_solo_en_portable") as datos:
            with mock.patch.object(portable, "menu_verificacion") as menu:
                self.assertEqual(netsd.arrancar_verificador(["--consola"]), 0)
            menu.assert_called_once()
            with mock.patch.object(portable, "desinstalar_con_aviso", return_value=1) as d:
                self.assertEqual(netsd.arrancar_verificador(["--desinstalar"]), 1)
            d.assert_called_once()
            with mock.patch.object(ventana_portable, "main") as ventana:
                self.assertEqual(netsd.arrancar_verificador([]), 0)
            ventana.assert_called_once()
            # Config y temporales al USB, menos al desinstalar.
            self.assertEqual(datos.call_count, 2)


class SinElAuditor(unittest.TestCase):
    """Lo que build.bat deja fuera al compilarlo y lo que el verificador importa."""

    def _linea_build(self):
        with open(os.path.join(RAIZ, "build.bat"), encoding="utf-8") as f:
            for linea in f:
                if "pyinstaller " in linea and "--name VerificadorDahua" in linea:
                    return linea
        self.fail("build.bat no compila el Verificador Dahua")

    def test_build_excluye_el_auditor(self):
        linea = self._linea_build()
        fuera = set(re.findall(r"--exclude-module (\S+)", linea))
        for m in ("interfaz", "visor", "visor_mosaico", "visor_salud", "visor_directo",
                  "visor_smd", "visor_busqueda_objetos", "anpr_camara", "captura_manual",
                  "clip_directo", "conteo", "ventana_avance"):
            self.assertIn(m, fuera)
        self.assertTrue(linea.rstrip().endswith('verificador.py"'))

    def test_ningun_modulo_del_verificador_importa_lo_excluido(self):
        """Si un módulo que va dentro importara algo excluido, fallaría en el .exe."""
        fuera = set(re.findall(r"--exclude-module (\S+)", self._linea_build()))
        for nombre in ("verificador.py", "portable.py", "ventana_portable.py", "autor.py",
                       "movimiento_lateral.py", "exportar_excel.py", "cifrado_informes.py",
                       "docx_a_pdf.py"):
            with open(os.path.join(RAIZ, nombre), encoding="utf-8") as f:
                arbol = ast.parse(f.read())
            for n in ast.walk(arbol):
                if isinstance(n, ast.Import):
                    usados = [a.name.split(".")[0] for a in n.names]
                elif isinstance(n, ast.ImportFrom) and n.module:
                    usados = [n.module.split(".")[0]]
                else:
                    continue
                for u in usados:
                    self.assertNotIn(u, fuera, f"{nombre} importa {u}")

    def test_el_portable_usa_el_verificador(self):
        import portable
        self.assertEqual(portable.NOMBRE_EXE, "VerificadorDahua.exe")
        with open(os.path.join(RAIZ, "tools", "lanzador_portable.cs"), encoding="utf-8") as f:
            self.assertIn('"VerificadorDahua.exe"', f.read())



class CargaDeDll(unittest.TestCase):
    """Revisión de seguridad del verificador (04/12/2026): las DLL no se buscan en el
    directorio actual ni en el PATH (DLL planting desde el USB o %TEMP%)."""
    def setUp(self):
        for nombre, valor in (("_CARGA_DLL_ENDURECIDA", False), ("_CARPETAS_DLL", {})):
            p = mock.patch.object(netsd, nombre, valor)
            p.start()
            self.addCleanup(p.stop)

    def test_el_verificador_endurece_al_arrancar(self):
        with open(os.path.join(RAIZ, "verificador.py"), encoding="utf-8") as f:
            self.assertIn("netsd._endurecer_carga_dll()", f.read())

    def test_fuera_de_windows_no_hace_nada(self):
        with mock.patch.object(netsd.os, "name", "posix"):
            self.assertFalse(netsd._endurecer_carga_dll())

    def test_endurecida_no_toca_el_path(self):
        import tempfile
        carpeta = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, carpeta)
        netsd._CARGA_DLL_ENDURECIDA = True
        anadir = mock.Mock(return_value="asa")
        with mock.patch.object(netsd.os, "add_dll_directory", anadir, create=True), \
                mock.patch.dict(os.environ, {"PATH": "x"}):
            netsd._agregar_carpeta_dll(carpeta)
            netsd._agregar_carpeta_dll(carpeta)   # una sola vez
            self.assertEqual(os.environ["PATH"], "x")
        anadir.assert_called_once_with(os.path.abspath(carpeta))
        self.assertEqual(netsd._CARPETAS_DLL, {os.path.abspath(carpeta): "asa"})

    def test_sin_endurecer_sigue_como_antes(self):
        import tempfile
        carpeta = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, carpeta)
        with mock.patch.dict(os.environ, {"PATH": "x"}):
            netsd._agregar_carpeta_dll(carpeta)
            self.assertEqual(os.environ["PATH"], os.path.abspath(carpeta) + os.pathsep + "x")

    def test_carpeta_que_no_existe_no_se_anade(self):
        with mock.patch.dict(os.environ, {"PATH": "x"}):
            netsd._agregar_carpeta_dll(os.path.join(RAIZ, "no_existe_esta_carpeta"))
            self.assertEqual(os.environ["PATH"], "x")

    def test_cargar_sdks_ya_no_escribe_el_path_a_mano(self):
        with open(os.path.join(RAIZ, "netsd.py"), encoding="utf-8") as f:
            codigo = f.read()
        self.assertNotIn('os.environ["PATH"] = self.', codigo)

if __name__ == "__main__":
    unittest.main()
