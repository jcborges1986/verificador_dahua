"""Portable de verificación (opción 24, portable.py): qué se copia y qué no, la marca
del modo, dónde guarda, y la verificación de la red local con su autorización."""
import csv
import io
import ipaddress
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402
import portable  # noqa: E402

AHORA = datetime(2026, 11, 25, 18, 30, 0)


def escribir(ruta, texto="x"):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(texto)


def silencio(funcion, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return funcion(*args, **kwargs)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)


class Generar(Base):
    def setUp(self):
        super().setUp()
        self.origen = os.path.join(self.dir, "DahuaAuditor")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/base_library.zip",
                  # el Auditor (su .exe y su _internal) NO viaja en el portable
                  "DahuaAuditor.exe", "_internal/visor.pyc", "verificador/dll/netclient/dhnetsdk.dll",
                  "verificador/dll/play.dll", "verificador/dll/sdk_log/a.txt",
                  "verificador/dll/viejo.log", "dll/7z.dll", "dll/PlayDiag.dll", "bin/dh-fwd.exe",
                  "bin/dh-fwd.viejo.exe", "cve_dahua.json", "verificador/licencias/TERCEROS.txt",
                  "licencias/YOLOX-Apache-2.0.txt",
                  # lo que NO debe viajar
                  "ANALISIS DE VIDEO/python/python.exe", "ANALISIS FORENSE CCTV/f.ps1",
                  "reportes/cliente.docx", "logs/dahua_auditor.log", "descargas_visor/v.dav",
                  "sdk_log/x.txt", "README.md"):
            escribir(os.path.join(self.origen, r))
        escribir(os.path.join(self.origen, "version.txt"), "abc123 2026-11-25")
        self.destino = os.path.join(self.dir, "USB", "DahuaVerificador_20261125")

    def test_copia_solo_lo_necesario(self):
        destino, zip_ruta, tamano = silencio(
            portable.generar_portable, self.origen, self.destino, False, AHORA)
        hay = lambda r: os.path.exists(os.path.join(destino, r))  # noqa: E731
        for r in ("VerificadorDahua.exe", "_internal/base_library.zip",
                  "dll/netclient/dhnetsdk.dll", "dll/play.dll", "bin/dh-fwd.exe",
                  "cve_dahua.json", "licencias/TERCEROS.txt", "version.txt",
                  "LEEME.txt", "portable.json"):
            self.assertTrue(hay(r), r)
        for r in ("ANALISIS DE VIDEO", "ANALISIS FORENSE CCTV", "reportes", "logs",
                  "descargas_visor", "sdk_log", "README.md", "bin/dh-fwd.viejo.exe",
                  "dll/sdk_log", "dll/viejo.log", "DahuaAuditor.exe", "_internal/visor.pyc",
                  # la dll del Auditor (ConfigTool) tampoco: solo la del NetSDK oficial
                  "dll/7z.dll", "dll/PlayDiag.dll", "verificador",
                  "licencias/YOLOX-Apache-2.0.txt"):
            self.assertFalse(hay(r), r)
        self.assertIsNone(zip_ruta)
        self.assertGreater(tamano, 0)
        with open(os.path.join(destino, "portable.json"), encoding="utf-8") as f:
            marca = json.load(f)
        self.assertEqual(marca["modo"], "verificacion")
        self.assertEqual(marca["version"], "abc123 2026-11-25")
        self.assertTrue(netsd._modo_portable(destino))
        self.assertFalse(netsd._modo_portable(self.origen))

    def test_zip(self):
        destino, zip_ruta, _ = silencio(
            portable.generar_portable, self.origen, self.destino, True, AHORA)
        self.assertTrue(zip_ruta.endswith("DahuaVerificador_20261125.zip"))
        with zipfile.ZipFile(zip_ruta) as z:
            nombres = z.namelist()
        self.assertIn("DahuaVerificador_20261125/portable.json", nombres)
        self.assertIn("DahuaVerificador_20261125/VerificadorDahua.exe", nombres)
        self.assertNotIn("DahuaVerificador_20261125/DahuaAuditor.exe", nombres)
        self.assertFalse(any("reportes" in n for n in nombres))
        # un segundo .zip no pisa el primero
        otro = os.path.join(self.dir, "USB", "x")
        os.makedirs(otro)
        escribir(os.path.join(otro, "algo"))
        silencio(portable.generar_portable, self.origen, self.destino + "_b", True, AHORA)
        self.assertTrue(os.path.exists(zip_ruta))

    def test_sin_bin_avisa_pero_genera(self):
        shutil.rmtree(os.path.join(self.origen, "bin"))
        avisos = []
        destino, _z, _t = portable.generar_portable(self.origen, self.destino, False, AHORA,
                                                    avisar=avisos.append)
        self.assertTrue(os.path.exists(os.path.join(destino, "portable.json")))
        self.assertTrue(any("dh-fwd" in a for a in avisos))

    def test_manual_desde_dist_o_desde_docs(self):
        escribir(os.path.join(self.origen, portable.MANUAL), "pdf de dist")
        destino, _z, _t = silencio(portable.generar_portable, self.origen, self.destino,
                                   False, AHORA)
        with open(os.path.join(destino, portable.MANUAL), encoding="utf-8") as f:
            self.assertEqual(f.read(), "pdf de dist")
        # sin el manual en dist: el de docs\ del proyecto
        os.remove(os.path.join(self.origen, portable.MANUAL))
        docs = os.path.join(self.dir, "docs", portable.MANUAL)
        escribir(docs, "pdf de docs")
        with mock.patch.object(portable, "ruta_manual_proyecto", return_value=docs):
            destino, _z, _t = silencio(portable.generar_portable, self.origen,
                                       self.destino + "_b", False, AHORA)
        with open(os.path.join(destino, portable.MANUAL), encoding="utf-8") as f:
            self.assertEqual(f.read(), "pdf de docs")

    def test_manual_en_ingles_tambien(self):
        escribir(os.path.join(self.origen, portable.MANUAL), "es")
        escribir(os.path.join(self.origen, portable.MANUAL_EN), "en")
        destino, _z, _t = silencio(portable.generar_portable, self.origen, self.destino,
                                   False, AHORA)
        for nombre, texto in ((portable.MANUAL, "es"), (portable.MANUAL_EN, "en")):
            with open(os.path.join(destino, nombre), encoding="utf-8") as f:
                self.assertEqual(f.read(), texto)
        self.assertEqual(portable.ruta_manual_proyecto(portable.MANUAL_EN),
                         os.path.join(os.path.dirname(os.path.abspath(portable.__file__)), "docs",
                                      portable.MANUAL_EN))

    def test_sin_manual_avisa_y_genera(self):
        avisos = []
        with mock.patch.object(portable, "ruta_manual_proyecto", return_value=None):
            destino, _z, _t = portable.generar_portable(self.origen, self.destino, False, AHORA,
                                                        avisar=avisos.append)
        self.assertFalse(os.path.exists(os.path.join(destino, portable.MANUAL)))
        self.assertTrue(any("manual" in a for a in avisos))
        with open(os.path.join(destino, "LEEME.txt"), encoding="utf-8-sig") as f:
            self.assertIn(portable.MANUAL, f.read())

    def test_errores(self):
        # Sin el verificador compilado no se genera (y nunca se usa el Auditor en su lugar).
        verificador = os.path.join(self.origen, "verificador", "VerificadorDahua.exe")
        os.remove(verificador)
        with self.assertRaises(ValueError):
            portable.generar_portable(self.origen, self.destino, avisar=lambda *_: None)
        escribir(verificador)
        with self.assertRaises(ValueError):  # dentro del propio auditor
            portable.generar_portable(self.origen, os.path.join(self.origen, "p"),
                                      avisar=lambda *_: None)
        escribir(os.path.join(self.destino, "algo.txt"))
        with self.assertRaises(ValueError):  # no pisa una carpeta con cosas
            portable.generar_portable(self.origen, self.destino, avisar=lambda *_: None)

    def test_faltan_en_origen(self):
        self.assertEqual(portable.faltan_en_origen(self.origen), [])
        self.assertEqual(portable.faltan_en_origen(os.path.join(self.dir, "no")),
                         list(portable.OBLIGATORIAS))


class Destino(Base):
    def test_vacio_va_al_escritorio(self):
        self.assertEqual(portable.destino_elegido("", AHORA, escritorio=self.dir),
                         os.path.join(self.dir, "DahuaVerificador_20261125"))

    def test_carpeta_con_cosas_crea_subcarpeta(self):
        escribir(os.path.join(self.dir, "otra.txt"))
        self.assertEqual(portable.destino_elegido(f'"{self.dir}"', AHORA),
                         os.path.join(self.dir, "DahuaVerificador_20261125"))

    def test_no_repite_nombre(self):
        escribir(os.path.join(self.dir, "DahuaVerificador_20261125", "a"))
        self.assertEqual(portable.destino_elegido("", AHORA, escritorio=self.dir),
                         os.path.join(self.dir, "DahuaVerificador_20261125_2"))

    def test_ruta_nueva_tal_cual(self):
        ruta = os.path.join(self.dir, "nueva")
        self.assertEqual(portable.destino_elegido(ruta, AHORA), ruta)


class ModoPortable(Base):
    def test_marca(self):
        self.assertFalse(netsd._modo_portable(self.dir))
        escribir(os.path.join(self.dir, "portable.json"), '{"modo": "otro"}')
        self.assertFalse(netsd._modo_portable(self.dir))
        escribir(os.path.join(self.dir, "portable.json"), "no es json")
        self.assertFalse(netsd._modo_portable(self.dir))
        escribir(os.path.join(self.dir, "portable.json"), '{"modo": "verificacion"}')
        self.assertTrue(netsd._modo_portable(self.dir))

    def test_reportes_junto_al_portable(self):
        escribir(os.path.join(self.dir, "portable.json"), '{"modo": "verificacion"}')
        with mock.patch.object(netsd, "_carpeta_programa", return_value=self.dir):
            self.assertEqual(netsd._carpeta_reportes("a.csv"),
                             os.path.join(self.dir, "reportes", "a.csv"))


class Hallazgos(unittest.TestCase):
    def test_todo(self):
        h = portable.hallazgos({
            "estado_init": "SIN INICIALIZAR (de fábrica)", "firmware": "2.800",
            "cve_afectado": [{"cve": "CVE-2021-33044", "kev": True},
                             {"cve": "CVE-2022-1", "kev": False}],
            "cve_posible": [{"cve": "CVE-2023-9"}], "p2pwn": "VULNERABLE",
            "rtsp_sin_clave": "SÍ", "telnet": "ABIERTO"})
        texto = "\n".join(h)
        self.assertIn("SIN INICIALIZAR", texto)
        self.assertIn("2 CVE que le afectan (1 explotada activamente", texto)
        self.assertIn("CVE posibles", texto)
        self.assertIn("P2P SIN CONTRASEÑA", texto)
        self.assertIn("VIDEO SIN CONTRASEÑA", texto)
        self.assertIn("TELNET", texto)

    def test_sin_firmware_y_limpio(self):
        self.assertEqual(len(portable.hallazgos({"firmware": ""})), 1)
        self.assertEqual(portable.hallazgos({"firmware": "2.8", "estado_init": "Inicializado",
                                             "p2pwn": "no vulnerable"}), [])


class RedLocal(Base):
    RED = ipaddress.ip_network("192.168.1.0/24")

    def setUp(self):
        super().setUp()
        p = mock.patch.object(netsd, "_carpeta_reportes",
                              side_effect=lambda *s: os.path.join(self.dir, *s))
        p.start()
        self.addCleanup(p.stop)
        # La autorización caduca: el reloj, en la hora fija de AHORA (si no, la prueba
        # falla unas horas después del 25/11/2026).
        import movimiento_lateral as ml
        t = mock.patch.object(ml.time, "time", return_value=AHORA.timestamp() + 60)
        t.start()
        self.addCleanup(t.stop)
        self.buscados = []

    def _buscar(self):
        self.buscados.append(1)
        return [("AB12CD34EF56", {"ip_lan": "192.168.1.20", "modelo": "DH-XVR5108HS",
                                  "firmware": "4.001.0000000.0.R, Build Date: 2020-01-01",
                                  "estado_init": "Inicializado", "mac": "aa:bb",
                                  "puerto": "80"})]

    def test_sin_autorizo_no_revisa(self):
        respuestas = iter(["Pedro", "", "no"])
        r = silencio(portable.verificar_red_local, None, lambda p: next(respuestas),
                     red=self.RED, buscar=self._buscar, sondear=lambda *a: None,
                     nube=lambda s: [], ahora=AHORA)
        self.assertIsNone(r)
        self.assertEqual(self.buscados, [])
        self.assertEqual(os.listdir(self.dir), [])

    def test_con_autorizo(self):
        respuestas = iter(["Pedro", "Cliente X", "AUTORIZO", "n", "s"])
        sondeos = []

        def sondear(ip, puerto=80):
            sondeos.append((ip, puerto))
            return {"ip": ip, "web": "401", "tcp_37777": True, "rtsp": "Rtsp Server/3.0",
                    "serial": ""}

        def nube(seriales):
            self.assertEqual(seriales, ["AB12CD34EF56"])
            return [{"sn": "AB12CD34EF56", "estado": "en_linea", "nube": "easy4ip",
                     "p2pwn": "VULNERABLE", "rtsp_sin_clave": "no", "telnet": "cerrado"}]
        cves = [{"cve": "CVE-2021-33044", "cvss": 9.8, "kev": True, "estado": "afectado"},
                {"cve": "CVE-2020-1", "cvss": 5, "kev": False, "estado": "posible"}]
        with mock.patch.object(netsd, "vulnerabilidades_de", return_value=cves) as vul:
            filas, ruta = silencio(portable.verificar_red_local, None,
                                   lambda p: next(respuestas), red=self.RED,
                                   buscar=self._buscar, sondear=sondear, nube=nube,
                                   ahora=AHORA)
        vul.assert_called_once_with("DH-XVR5108HS", "4.001.0000000.0.R, Build Date: 2020-01-01")
        self.assertEqual(sondeos, [("192.168.1.20", 80)])
        self.assertEqual(filas[0]["p2pwn"], "VULNERABLE")
        with open(ruta, encoding="utf-8-sig") as f:
            fila = list(csv.DictReader(f, delimiter=";"))[0]
        self.assertEqual(fila["numero_serie"], "AB12CD34EF56")
        self.assertEqual(fila["cve_afectan"], "CVE-2021-33044")
        self.assertEqual(fila["cve_kev"], "CVE-2021-33044")
        self.assertEqual(fila["cve_posibles"], "CVE-2020-1")
        self.assertEqual(fila["puerto_37777"], "abierto")
        self.assertEqual(fila["p2pwn"], "VULNERABLE")
        self.assertEqual(fila["red_autorizada"], "192.168.1.0/24")
        self.assertEqual(fila["autorizado_por"], "Pedro")
        self.assertEqual(fila["cliente"], "Cliente X")
        self.assertIn("P2P SIN CONTRASEÑA", fila["hallazgos"])

    def test_propone_la_red_de_los_equipos(self):
        """Visto real 11/12/2026: el PC en una red y los equipos en otra del mismo cable.
        Se propone 192.168.1.0/24 con su propio AUTORIZO y se revisa esa."""
        respuestas = iter(["Pedro", "", "AUTORIZO", "n", "n", "AUTORIZO"])
        red_pc = ipaddress.ip_network("192.168.50.0/24")
        filas, ruta = silencio(portable.verificar_red_local, None,
                               lambda p: next(respuestas), red=red_pc,
                               buscar=self._buscar, sondear=lambda *a: None,
                               nube=lambda s: [], ahora=AHORA)
        self.assertEqual([f["ip"] for f in filas], ["192.168.1.20"])
        with open(ruta, encoding="utf-8-sig") as f:
            fila = list(csv.DictReader(f, delimiter=";"))[0]
        self.assertEqual(fila["red_autorizada"], "192.168.1.0/24")

    def test_sin_autorizo_para_la_otra_red_no_la_revisa(self):
        respuestas = iter(["Pedro", "", "AUTORIZO", "n", "n", ""])
        sondeos = []
        r = silencio(portable.verificar_red_local, None, lambda p: next(respuestas),
                     red=ipaddress.ip_network("192.168.50.0/24"), buscar=self._buscar,
                     sondear=lambda ip, puerto=80: sondeos.append(ip),
                     nube=lambda s: self.fail("no se pidió la nube"), ahora=AHORA)
        self.assertIsNone(r)
        self.assertEqual(sondeos, [])
        self.assertEqual(os.listdir(self.dir), [])

    def test_redes_sugeridas(self):
        red = ipaddress.ip_network("192.168.50.0/24")
        self.assertEqual(
            portable.redes_sugeridas(["192.168.1.20", "192.168.1.21", "192.168.50.5",
                                      "8.8.8.8", "no-ip", "10.1.2.3"], red),
            [ipaddress.ip_network("192.168.1.0/24"), ipaddress.ip_network("10.1.2.0/24")])
        self.assertEqual(portable.redes_sugeridas([], red), [])

    def test_busqueda_web_del_segmento(self):
        respuestas = iter(["Pedro", "", "AUTORIZO", "s", "n"])
        red = ipaddress.ip_network("10.0.0.0/30")

        def escanear(ips, funcion, max_hilos=15):
            self.assertEqual(ips, ["10.0.0.1", "10.0.0.2"])
            return [{"ip": "10.0.0.2", "web": "401", "tcp_37777": False, "rtsp": "",
                     "serial": "ZX98YW76VU54"}], []
        with mock.patch.object(netsd, "_escanear_paralelo", side_effect=escanear):
            filas, ruta = silencio(portable.verificar_red_local, None,
                                   lambda p: next(respuestas), red=red,
                                   buscar=lambda: [], sondear=lambda *a: None,
                                   nube=lambda s: self.fail("no se pidió la nube"),
                                   ahora=AHORA)
        self.assertEqual([(f["ip"], f["serial"], f["origen"]) for f in filas],
                         [("10.0.0.2", "ZX98YW76VU54", "web")])
        self.assertTrue(os.path.exists(ruta))


class Seguridad(Base):
    """Revisión de seguridad (25/11/2026): fórmulas en los CSV, IPs fuera de la red
    autorizada y AUTORIZO por número de serie."""
    RED = RedLocal.RED

    def setUp(self):
        super().setUp()
        p = mock.patch.object(netsd, "_carpeta_reportes",
                              side_effect=lambda *s: os.path.join(self.dir, *s))
        p.start()
        self.addCleanup(p.stop)

    MALO = {"ip_lan": "192.168.1.30", "modelo": '=HYPERLINK("http://x","ver")',
            "firmware": "+1+1", "puerto": "80", "estado_init": "@SUMA(1)", "mac": "-2"}

    def _autorizacion(self):
        import movimiento_lateral as ml
        return ml.pedir_autorizacion(self.RED, "=Cliente", "Pedro", lambda p: "AUTORIZO")

    def test_celda_csv(self):
        for malo in ("=1+1", "+A1", "-1+1", "-2+3+cmd|' /C calc'!A0", "@A1", "\t=1", "\r=1"):
            self.assertEqual(netsd.celda_csv(malo), "'" + malo)
        # Los números con signo y el «-» suelto siguen como están (suman en Excel).
        for bueno in ("DH-XVR5108HS", "192.168.1.20", "", "4.001", "CVE-2021-33044",
                      "-12.5", "+34", "-3,5", "-", "+"):
            self.assertEqual(netsd.celda_csv(bueno), bueno)
        self.assertEqual(netsd.celda_csv(None), "")

    def test_csv_de_la_red_sin_formulas(self):
        aut = self._autorizacion()
        filas = silencio(portable.revisar_red, self.RED, aut,
                         buscar=lambda: [("SN1234567890", dict(self.MALO))],
                         sondear=lambda ip, p=80: {"ip": ip, "web": "401",
                                                   "rtsp": "=cmd|'/c calc'!A1", "serial": ""},
                         comprobar_nube=False)
        ruta = silencio(portable.guardar_csv_red, filas, aut, AHORA)
        with open(ruta, encoding="utf-8-sig") as f:
            fila = list(csv.DictReader(f, delimiter=";"))[0]
        self.assertEqual(fila["modelo"], "'" + self.MALO["modelo"])
        self.assertEqual(fila["firmware"], "'+1+1")
        self.assertEqual(fila["rtsp"], "'=cmd|'/c calc'!A1")
        self.assertEqual(fila["estado_inicializacion"], "'@SUMA(1)")
        self.assertEqual(fila["cliente"], "'=Cliente")
        self.assertEqual(fila["mac"], "-2")   # un número: se deja
        for valor in fila.values():
            self.assertNotIn(valor[:1], ("=", "@"), valor)

    def test_csv_de_seriales_sin_formulas(self):
        res = [{"sn": "AB12CD34EF56", "estado": "en_linea", "nube": "easy4ip",
                "detalle": "=HYPERLINK(1)", "version": "-1+1", "puertos": {}}]
        ruta = silencio(netsd._mostrar_seriales_nube, res, guardar=True)
        with open(ruta, encoding="utf-8-sig") as f:
            fila = list(csv.DictReader(f, delimiter=";"))[0]
        self.assertEqual(fila["detalle"], "'=HYPERLINK(1)")
        self.assertEqual(fila["version_p2p"], "'-1+1")

    def test_excel_sin_formulas(self):
        """exportar_excel (visor, conteo, salud): openpyxl guardaría «=...» como fórmula."""
        import zipfile
        import exportar_excel
        ruta = exportar_excel.guardar(os.path.join(self.dir, "x.xlsx"), [
            ("Hoja", ["nombre", "n"], [['=HYPERLINK("http://x","ver")', 5], ["normal", "7"]])])
        with zipfile.ZipFile(ruta) as z:
            hoja = z.read("xl/worksheets/sheet1.xml").decode("utf-8")
        self.assertNotIn("<f>", hoja)
        self.assertIn("=HYPERLINK", hoja)
        self.assertIn("<v>7</v>", hoja)   # los números siguen siendo números

    def test_reporte_del_auditor_sin_formulas(self):
        """El CSV de la auditoría pasa por celda_csv."""
        import inspect
        fuente = inspect.getsource(netsd)
        # (en inglés el texto se traduce antes, pero siempre pasa por celda_csv)
        self.assertIn("w.writerow([celda_csv(idioma.traducir(v) if isinstance(v, str) else v)",
                      fuente)

    def test_no_toca_ips_fuera_de_la_red(self):
        sondeos, pedidos = [], []

        def buscar():
            return [("DENTRO123456", {"ip_lan": "192.168.1.20", "firmware": "", "puerto": "80"}),
                    ("FUERA1234567", {"ip_lan": "10.9.9.9", "firmware": "", "puerto": "80"}),
                    ("RARO12345678", {"ip_lan": "no-es-ip", "firmware": "", "puerto": "80"})]

        def nube(seriales):
            pedidos.extend(seriales)
            return []
        salida = io.StringIO()
        with redirect_stdout(salida):
            filas = portable.revisar_red(
                self.RED, self._autorizacion(), buscar=buscar,
                sondear=lambda ip, p=80: sondeos.append(ip), nube=nube)
        self.assertEqual([f["ip"] for f in filas], ["192.168.1.20"])
        self.assertEqual(sondeos, ["192.168.1.20"])
        self.assertEqual(pedidos, ["DENTRO123456"])
        self.assertIn("10.9.9.9 (FUERA1234567)", salida.getvalue())
        self.assertIn("fuera de 192.168.1.0/24", salida.getvalue())

    def test_seriales_sin_autorizo_no_comprueba(self):
        for respuestas in (["AB12CD34EF56", "Pedro", "", ""],          # Enter
                           ["AB12CD34EF56", "Pedro", "", "autorizo"],  # minúsculas
                           ["AB12CD34EF56", "", "", "AUTORIZO"]):     # sin técnico
            r = iter(respuestas)
            self.assertIsNone(silencio(portable.verificar_seriales, lambda p: next(r),
                                       nube=lambda s: self.fail("comprobó sin permiso")))
        self.assertEqual(os.listdir(self.dir), [])

    def test_seriales_con_autorizo_y_registro_en_csv(self):
        r = iter(["AB12CD34EF56 ZX98YW76VU54", "Pedro", "Cliente X", "AUTORIZO"])
        pedidos = []

        def nube(seriales):
            pedidos.append(seriales)
            return [{"sn": s, "estado": "fuera_de_linea", "detalle": "", "version": "",
                     "puertos": {}} for s in seriales]
        res = silencio(portable.verificar_seriales, lambda p: next(r), nube=nube, ahora=AHORA)
        self.assertEqual(pedidos, [["AB12CD34EF56", "ZX98YW76VU54"]])
        self.assertEqual(len(res), 2)
        (nombre,) = os.listdir(self.dir)
        with open(os.path.join(self.dir, nombre), encoding="utf-8-sig") as f:
            filas = list(csv.DictReader(f, delimiter=";"))
        self.assertEqual({(f["autorizado_por"], f["cliente"], f["fecha_autorizacion"])
                          for f in filas}, {("Pedro", "Cliente X", "2026-11-25 18:30:00")})

    def test_la_autorizacion_cubre_solo_esos_seriales(self):
        aut = portable.autorizar_seriales(["AB12CD34EF56"], None, "Pedro", "AUTORIZO", AHORA)
        with self.assertRaises(PermissionError):
            portable.comprobar_seriales_autorizados(["AB12CD34EF56", "OTRO12345678"], aut,
                                                    nube=lambda s: self.fail("sin permiso"))
        with self.assertRaises(PermissionError):
            portable.comprobar_seriales_autorizados(["AB12CD34EF56"], None,
                                                    nube=lambda s: self.fail("sin permiso"))
        self.assertEqual(portable.comprobar_seriales_autorizados(
            ["AB12CD34EF56"], aut, nube=lambda s: ["ok"]), ["ok"])


class Huellas(Base):
    """Huella SHA-256 para comprobar que nadie cambió el portable (25/11/2026)."""

    def test_sha256_de(self):
        ruta = os.path.join(self.dir, "a.bin")
        escribir(ruta, "hola")
        self.assertEqual(portable.sha256_de(ruta),
                         "b221d9dbb083a7f33428d7c2a3c3198ae925614d70210e28716ccaa7cd4ddb79")

    def test_huellas_de_la_carpeta(self):
        carpeta = os.path.join(self.dir, "P")
        for r in ("VerificadorDahua.exe", "_internal/b.pyd", "portable.json"):
            escribir(os.path.join(carpeta, r), r)
        del_exe = portable.escribir_huellas_carpeta(carpeta)
        manifiesto = os.path.join(carpeta, portable.ARCHIVO_HUELLAS)
        self.assertEqual(del_exe, portable.sha256_de(os.path.join(carpeta, "VerificadorDahua.exe")))
        self.assertEqual(portable.leer_huella(manifiesto, "VerificadorDahua.exe"), del_exe)
        self.assertEqual(portable.leer_huella(manifiesto, "_internal/b.pyd"),
                         portable.sha256_de(os.path.join(carpeta, "_internal", "b.pyd")))
        # portable.json cambia al instalar: no va
        self.assertEqual(portable.leer_huella(manifiesto, "portable.json"), "")
        self.assertEqual(portable.leer_huella(os.path.join(self.dir, "no.sha256")), "")

    def test_programa_del_exe_unico(self):
        exe = os.path.join(self.dir, "DahuaVerificador.exe")
        escribir(exe, "exe")
        portable.escribir_huella(exe)
        with mock.patch.dict(os.environ, {"DAHUA_PORTABLE_EXE": exe}):
            self.assertEqual(portable.programa_a_verificar(), (exe, portable.sha256_de(exe)))

    def test_programa_en_carpeta(self):
        carpeta = os.path.join(self.dir, "P")
        exe = os.path.join(carpeta, "VerificadorDahua.exe")
        escribir(exe, "exe")
        huella = portable.escribir_huellas_carpeta(carpeta)
        entorno = {k: v for k, v in os.environ.items() if k != "DAHUA_PORTABLE_EXE"}
        with mock.patch.dict(os.environ, entorno, clear=True), \
                mock.patch.object(sys, "frozen", True, create=True), \
                mock.patch.object(sys, "executable", exe):
            self.assertEqual(portable.programa_a_verificar(), (exe, huella))
        with mock.patch.dict(os.environ, entorno, clear=True):
            self.assertIsNone(portable.programa_a_verificar())   # desde netsd.py

    def test_generar_carpeta_con_huellas(self):
        origen = os.path.join(self.dir, "DahuaAuditor")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/a.pyd", "verificador/dll/x.dll"):
            escribir(os.path.join(origen, r), r)
        destino = os.path.join(self.dir, "USB", "V")
        with mock.patch.object(portable, "ruta_manual_proyecto", return_value=None):
            silencio(portable.generar_portable, origen, destino, False, AHORA)
        self.assertEqual(
            portable.leer_huella(os.path.join(destino, portable.ARCHIVO_HUELLAS),
                                 "VerificadorDahua.exe"),
            portable.sha256_de(os.path.join(destino, "VerificadorDahua.exe")))


class Opcion18(Base):
    def test_guardar_siempre(self):
        res = [{"sn": "AB12CD34EF56", "estado": "en_linea", "nube": "easy4ip", "detalle": "",
                "version": "", "puertos": {}, "p2pwn": "no vulnerable"}]
        with mock.patch.object(netsd, "_carpeta_reportes",
                               side_effect=lambda *s: os.path.join(self.dir, *s)):
            ruta = silencio(netsd._mostrar_seriales_nube, res, guardar=True)
        self.assertTrue(ruta and os.path.exists(ruta))

    def test_un_equipo_sin_preguntar_no_guarda(self):
        res = [{"sn": "AB12CD34EF56", "estado": "fuera_de_linea", "detalle": "x",
                "version": "", "puertos": {}}]
        self.assertIsNone(silencio(netsd._mostrar_seriales_nube, res))


class UnSoloExe(Base):
    """El portable en un solo .exe: lanzador + .zip + "DHVERIF1" + posición del .zip."""
    def setUp(self):
        super().setUp()
        self.carpeta = os.path.join(self.dir, "portable")
        escribir(os.path.join(self.carpeta, "VerificadorDahua.exe"), "exe")
        escribir(os.path.join(self.carpeta, "_internal", "base_library.zip"), "lib")
        escribir(os.path.join(self.carpeta, "dll", "netclient", "dhnetsdk.dll"), "dll")
        escribir(os.path.join(self.carpeta, "portable.json"), '{"modo": "verificacion"}')
        self.lanzador = os.path.join(self.dir, "lanzador.exe")
        with open(self.lanzador, "wb") as f:
            f.write(b"MZ lanzador falso " * 50)

    def test_pegar_y_leer_la_cola(self):
        exe = os.path.join(self.dir, "Verificador.exe")
        silencio(portable.pegar_exe, self.lanzador, self.carpeta, exe)
        with open(exe, "rb") as f:
            datos = f.read()
        self.assertTrue(datos.startswith(b"MZ lanzador falso"))
        self.assertEqual(datos[-16:-8], portable.MARCA_EXE)
        inicio, largo = portable.leer_cola_exe(exe)
        self.assertEqual(inicio, os.path.getsize(self.lanzador))
        with zipfile.ZipFile(io.BytesIO(datos[inicio:inicio + largo])) as z:
            self.assertEqual(sorted(z.namelist()),
                             ["VerificadorDahua.exe", "_internal/base_library.zip",
                              "dll/netclient/dhnetsdk.dll", "portable.json"])
            self.assertEqual(z.read("portable.json"), b'{"modo": "verificacion"}')
        self.assertIsNone(portable.leer_cola_exe(self.lanzador))

    def test_generar_exe(self):
        origen = os.path.join(self.dir, "DahuaAuditor")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/a.pyd", "verificador/dll/x.dll", "bin/dh-fwd.exe",
                  "bin/" + portable.LANZADOR_BIN, "reportes/cliente.docx", "cve_dahua.json"):
            escribir(os.path.join(origen, r))
        shutil.copy(self.lanzador, os.path.join(origen, "bin", portable.LANZADOR_BIN))
        exe = os.path.join(self.dir, "USB", "DahuaVerificador_20261125.exe")
        with mock.patch.object(portable, "ruta_manual_proyecto", return_value=None):
            ruta, tamano = silencio(portable.generar_exe, origen, exe, AHORA)
        self.assertEqual((ruta, tamano), (exe, os.path.getsize(exe)))
        inicio, largo = portable.leer_cola_exe(exe)
        with open(exe, "rb") as f:
            f.seek(inicio)
            nombres = zipfile.ZipFile(io.BytesIO(f.read(largo))).namelist()
        self.assertIn("portable.json", nombres)
        self.assertIn("bin/dh-fwd.exe", nombres)
        self.assertNotIn("bin/" + portable.LANZADOR_BIN, nombres)   # el lanzador no va dos veces
        self.assertFalse(any(n.startswith("reportes") for n in nombres))
        self.assertIn(portable.ARCHIVO_HUELLAS, nombres)
        # Junto al .exe, su huella SHA-256 en el formato de sha256sum.
        with open(exe + ".sha256", encoding="ascii") as f:
            self.assertEqual(f.read(), f"{portable.sha256_de(exe)} *DahuaVerificador_20261125.exe\n")
        with self.assertRaises(ValueError):   # no pisa un .exe que ya está
            portable.generar_exe(origen, exe, AHORA, avisar=lambda *_: None)

    # -- Firma Authenticode (revisión de seguridad del verificador, 04/12/2026) --------
    @staticmethod
    def _pe_falso(relleno=b"lanzador falso " * 40):
        """Un PE mínimo (MZ, PE\\0\\0, cabecera opcional de 64 bits) sin firma."""
        datos = bytearray(b"MZ" + b"\0" * 0x3A + (0x80).to_bytes(4, "little"))
        datos += b"\0" * (0x80 - len(datos))
        datos += b"PE\0\0" + b"\0" * 20 + (0x20B).to_bytes(2, "little")
        datos += b"\0" * (112 + 16 * 8 - 2)
        return bytes(datos) + relleno

    @staticmethod
    def _firmar_falso(ruta, relleno=0):
        """Lo que hace signtool: (ceros de relleno y) la tabla de certificados al final,
        y su posición y tamaño en el directorio de seguridad de la cabecera."""
        with open(ruta, "rb") as f:
            datos = bytearray(f.read())
        entrada, _p, _t = portable._directorio_firma(bytes(datos))
        datos += b"\0" * relleno
        posicion = len(datos)
        firma = b"\x08\x02\0\0" + b"FIRMA" * 40
        datos += firma
        datos[entrada:entrada + 8] = posicion.to_bytes(4, "little") + len(firma).to_bytes(4, "little")
        with open(ruta, "wb") as f:
            f.write(datos)

    def test_la_cola_se_encuentra_aunque_el_exe_este_firmado(self):
        lanzador = os.path.join(self.dir, "pe.exe")
        with open(lanzador, "wb") as f:
            f.write(self._pe_falso())
        for relleno in (0, 3, 7):
            exe = os.path.join(self.dir, f"Verificador_{relleno}.exe")
            silencio(portable.pegar_exe, lanzador, self.carpeta, exe)
            sin_firma = portable.leer_cola_exe(exe)
            self._firmar_falso(exe, relleno)
            self.assertEqual(portable.leer_cola_exe(exe), sin_firma)
            inicio, largo = sin_firma
            with open(exe, "rb") as f:
                f.seek(inicio)
                self.assertIn("portable.json",
                              zipfile.ZipFile(io.BytesIO(f.read(largo))).namelist())

    def test_un_lanzador_firmado_se_pega_sin_su_firma(self):
        lanzador = os.path.join(self.dir, "pe.exe")
        with open(lanzador, "wb") as f:
            f.write(self._pe_falso())
        self._firmar_falso(lanzador)
        exe = os.path.join(self.dir, "Verificador.exe")
        silencio(portable.pegar_exe, lanzador, self.carpeta, exe)
        with open(exe, "rb") as f:
            datos = f.read()
        self.assertNotIn(b"FIRMA", datos)
        self.assertEqual(portable._directorio_firma(datos)[1:], (0, 0))
        self.assertEqual(portable.leer_cola_exe(exe)[0], len(self._pe_falso()))

    def test_sin_FIRMA_CERT_no_se_firma_y_avisa(self):
        avisos = []
        with mock.patch.dict(os.environ, {"FIRMA_CERT": ""}):
            self.assertFalse(portable.firmar_exe("x.exe", avisos.append))
        self.assertIn("SIN FIRMAR", avisos[0])

    def test_firmar_llama_a_signtool_y_comprueba_el_paquete(self):
        exe = os.path.join(self.dir, "Verificador.exe")
        silencio(portable.pegar_exe, self.lanzador, self.carpeta, exe)
        hecho = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.dict(os.environ, {"FIRMA_CERT": "AB" * 20}), \
                mock.patch.object(portable, "ruta_signtool", return_value="signtool.exe"), \
                mock.patch.object(portable.subprocess, "run", return_value=hecho) as run:
            self.assertTrue(portable.firmar_exe(exe, lambda *_: None))
        orden = run.call_args[0][0]
        self.assertEqual(orden[:4], ["signtool.exe", "sign", "/sha1", "AB" * 20])
        self.assertIn("/tr", orden)
        self.assertEqual(orden[-1], exe)

    def test_si_la_firma_falla_no_queda_el_exe(self):
        origen = os.path.join(self.dir, "DahuaAuditor")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/a.pyd",
                  "verificador/dll/x.dll"):
            escribir(os.path.join(origen, r))
        escribir(os.path.join(origen, "bin", portable.LANZADOR_BIN))
        shutil.copy(self.lanzador, os.path.join(origen, "bin", portable.LANZADOR_BIN))
        exe = os.path.join(self.dir, "V.exe")
        with mock.patch.object(portable, "ruta_manual_proyecto", return_value=None), \
                mock.patch.object(portable, "firmar_exe", side_effect=OSError("sin cert")), \
                self.assertRaises(OSError):
            portable.generar_exe(origen, exe, AHORA, avisar=lambda *_: None)
        self.assertFalse(os.path.exists(exe))

    @unittest.skipUnless(portable.ruta_csc(), "sin csc.exe (.NET Framework 4)")
    def test_lanzador_real_descomprime_firmado(self):
        """El lanzador de verdad encuentra el portable con una firma (simulada) al final."""
        lanzador = portable.compilar_lanzador(
            os.path.join(os.path.dirname(portable.__file__), "tools", "lanzador_portable.cs"),
            os.path.join(self.dir, portable.LANZADOR))
        exe = os.path.join(self.dir, "Verificador.exe")
        silencio(portable.pegar_exe, lanzador, self.carpeta, exe)
        self._firmar_falso(exe, relleno=5)
        destino = os.path.join(self.dir, "extraido")
        import subprocess
        r = subprocess.run([exe, "--solo-extraer", destino], timeout=120)
        self.assertEqual(r.returncode, 0)
        with open(os.path.join(destino, "portable.json"), encoding="utf-8") as f:
            self.assertEqual(f.read(), '{"modo": "verificacion"}')

    @unittest.skipUnless(portable.ruta_csc(), "sin csc.exe (.NET Framework 4)")
    def test_lanzador_real_prepara_junto_al_exe_y_reutiliza(self):
        """Sin %TEMP% (pedido 11/12/2026: Defender lo marcaba como «dropper»): descomprime en
        VerificadorDahua_programa\\<huella> la primera vez, la reutiliza si está intacta, la
        rehace si alguien cambió un archivo, y otra versión borra la anterior."""
        import subprocess
        lanzador = portable.compilar_lanzador(
            os.path.join(os.path.dirname(portable.__file__), "tools", "lanzador_portable.cs"),
            os.path.join(self.dir, portable.LANZADOR))
        exe = os.path.join(self.dir, "Verificador.exe")
        silencio(portable.pegar_exe, lanzador, self.carpeta, exe)
        usb = os.path.join(self.dir, "USB")

        def preparar(e=exe):
            r = subprocess.run([e, "--preparar", usb], timeout=120, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout.decode("utf-8", "replace").strip()
        primera = preparar()
        self.assertEqual(os.path.dirname(primera), os.path.join(usb, "VerificadorDahua_programa"))
        json_ = os.path.join(primera, "portable.json")
        with open(json_, encoding="utf-8") as f:
            self.assertEqual(f.read(), '{"modo": "verificacion"}')
        self.assertTrue(os.path.isfile(os.path.join(primera, "_extraido.ok")))
        # reutiliza: la misma carpeta, sin volver a escribir los archivos
        antes = os.path.getmtime(json_)
        self.assertEqual(preparar(), primera)
        self.assertEqual(os.path.getmtime(json_), antes)
        # alguien cambia un archivo: se vuelve a descomprimir
        with open(json_, "w", encoding="utf-8") as f:
            f.write("cambiado")
        self.assertEqual(preparar(), primera)
        with open(json_, encoding="utf-8") as f:
            self.assertEqual(f.read(), '{"modo": "verificacion"}')
        # otra versión: otra carpeta, y la anterior se borra
        escribir(os.path.join(self.carpeta, "nuevo.txt"), "versión 2")
        exe2 = os.path.join(self.dir, "Verificador2.exe")
        silencio(portable.pegar_exe, lanzador, self.carpeta, exe2)
        segunda = preparar(exe2)
        self.assertNotEqual(segunda, primera)
        self.assertFalse(os.path.exists(primera))
        self.assertEqual(os.listdir(os.path.dirname(segunda)), [os.path.basename(segunda)])

    def test_ruta_lanzador_prefiere_el_bin_y_acepta_el_exe_de_antes(self):
        origen = os.path.join(self.dir, "DahuaAuditor")
        viejo = os.path.join(origen, "bin", portable.LANZADOR)
        escribir(viejo)
        with mock.patch.object(portable.sys, "frozen", True, create=True):
            self.assertEqual(portable.ruta_lanzador(origen), viejo)
            nuevo = os.path.join(origen, "bin", portable.LANZADOR_BIN)
            escribir(nuevo)
            self.assertEqual(portable.ruta_lanzador(origen), nuevo)

    def test_sin_lanzador(self):
        origen = os.path.join(self.dir, "DahuaAuditor")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/a.pyd", "verificador/dll/x.dll"):
            escribir(os.path.join(origen, r))
        exe = os.path.join(self.dir, "V.exe")
        with mock.patch.object(portable, "ruta_lanzador", return_value=None), \
                self.assertRaises(ValueError):
            portable.generar_exe(origen, exe, AHORA, avisar=lambda *_: None)
        self.assertFalse(os.path.exists(exe))

    def test_destino_exe(self):
        self.assertEqual(portable.destino_exe_elegido("", AHORA, escritorio=self.dir),
                         os.path.join(self.dir, "DahuaVerificador_20261125.exe"))
        escribir(os.path.join(self.dir, "DahuaVerificador_20261125.exe"))
        self.assertEqual(portable.destino_exe_elegido(self.dir, AHORA),
                         os.path.join(self.dir, "DahuaVerificador_20261125_2.exe"))
        self.assertEqual(portable.destino_exe_elegido(os.path.join(self.dir, "X.exe"), AHORA),
                         os.path.join(self.dir, "X.exe"))

    @unittest.skipUnless(portable.ruta_csc(), "sin csc.exe (.NET Framework 4)")
    def test_lanzador_real_descomprime(self):
        """Compila tools\\lanzador_portable.cs y le pide que descomprima el portable."""
        escribir(os.path.join(self.carpeta, "dll", "sub dir", "ñandú.txt"), "acentos ok")
        lanzador = portable.compilar_lanzador(
            os.path.join(os.path.dirname(portable.__file__), "tools", "lanzador_portable.cs"),
            os.path.join(self.dir, portable.LANZADOR))
        exe = os.path.join(self.dir, "Verificador.exe")
        silencio(portable.pegar_exe, lanzador, self.carpeta, exe)
        destino = os.path.join(self.dir, "extraido")
        import subprocess
        r = subprocess.run([exe, "--solo-extraer", destino], timeout=120)
        self.assertEqual(r.returncode, 0)
        for raiz, _d, archivos in os.walk(self.carpeta):
            for a in archivos:
                rel = os.path.relpath(os.path.join(raiz, a), self.carpeta)
                with open(os.path.join(self.carpeta, rel), "rb") as f1, \
                        open(os.path.join(destino, rel), "rb") as f2:
                    self.assertEqual(f1.read(), f2.read(), rel)
        # un .exe sin el portable detrás no extrae nada, y dice que es el lanzador vacío
        r = subprocess.run([lanzador, "--solo-extraer", os.path.join(self.dir, "nada")],
                           timeout=60, capture_output=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("lanzador vac", r.stderr.decode("utf-8", "replace")
                      + r.stderr.decode("cp850", "replace"))
        self.assertIn("generar_portable.py", r.stderr.decode("ascii", "replace"))


def _cargar_generar_portable():
    import importlib.util
    ruta = os.path.join(os.path.dirname(portable.__file__), "tools", "generar_portable.py")
    spec = importlib.util.spec_from_file_location("generar_portable_cli", ruta)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


class GenerarPortableExeSinPreguntar(Base):
    """tools\\generar_portable.py --exe: el modo que usa build.bat (sin preguntar)."""
    def setUp(self):
        super().setUp()
        self.gp = _cargar_generar_portable()
        self.origen = os.path.join(self.dir, "dist", "VerificadorDahua")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/a.pyd",
                  "verificador/dll/x.dll", "bin/dh-fwd.exe", "cve_dahua.json",
                  # datos de uso: nunca en el portable
                  "verificador/reportes/cliente.csv", "verificador/datos_pc/config.json",
                  "verificador/logs/v.log", "reportes/r.csv", "logs/l.log"):
            escribir(os.path.join(self.origen, r))
        with open(os.path.join(self.origen, "bin", portable.LANZADOR_BIN), "wb") as f:
            f.write(b"MZ lanzador falso " * 50)
        self.exe = os.path.join(self.dir, "dist", "VerificadorDahua.exe")
        self.parche = mock.patch.object(portable, "ruta_manual_proyecto", return_value=None)
        self.parche.start()
        self.addCleanup(self.parche.stop)

    def _ejecutar(self, *args):
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", err):
            codigo = self.gp.main(["--exe", self.exe, "--origen", self.origen, *args])
        return codigo, err.getvalue()

    def _portable_json(self):
        inicio, largo = portable.leer_cola_exe(self.exe)
        with open(self.exe, "rb") as f:
            f.seek(inicio)
            z = zipfile.ZipFile(io.BytesIO(f.read(largo)))
        return z.namelist(), json.loads(z.read(netsd.ARCHIVO_PORTABLE))

    def test_genera_y_reemplaza_el_anterior(self):
        escribir(self.exe, "exe viejo")
        escribir(self.exe + ".sha256", "huella vieja")
        self.assertEqual(self._ejecutar(), (0, ""))
        nombres, datos = self._portable_json()
        self.assertIn("VerificadorDahua.exe", nombres)
        for prohibido in ("reportes", "datos_pc", "logs"):
            self.assertFalse(any(prohibido in n for n in nombres), prohibido)
        self.assertFalse(datos["cifrar_informes"])   # el verificador no lleva la marca
        with open(self.exe + ".sha256", encoding="ascii") as f:
            self.assertEqual(f.read(), f"{portable.sha256_de(self.exe)} *VerificadorDahua.exe\n")

    def test_cifra_solo_si_el_verificador_cifra(self):
        escribir(os.path.join(self.origen, "verificador", portable.MARCA_CIFRA))
        self.assertEqual(self._ejecutar()[0], 0)
        self.assertTrue(self._portable_json()[1]["cifrar_informes"])
        self.assertEqual(self._ejecutar("--sin-cifrar")[0], 0)
        self.assertFalse(self._portable_json()[1]["cifrar_informes"])

    def test_sin_lanzador_falla_con_codigo_1(self):
        os.remove(os.path.join(self.origen, "bin", portable.LANZADOR_BIN))
        with mock.patch.object(portable, "ruta_lanzador", return_value=None):
            codigo, err = self._ejecutar()
        self.assertEqual(codigo, 1)
        self.assertIn("lanzador", err)
        self.assertFalse(os.path.exists(self.exe))

    def test_dentro_del_origen_falla(self):
        self.exe = os.path.join(self.origen, "VerificadorDahua.exe")
        codigo, err = self._ejecutar()
        self.assertEqual(codigo, 1)
        self.assertIn("[ERROR]", err)

    def test_sin_argumentos_pregunta(self):
        with mock.patch.object(portable, "opcion_generar_portable", return_value=True) as op:
            self.assertEqual(self.gp.main([]), 0)
        op.assert_called_once_with()

    def test_build_bat_lo_genera(self):
        with open(os.path.join(os.path.dirname(portable.__file__), "build.bat"),
                  encoding="utf-8") as f:
            bat = f.read()
        self.assertIn('generar_portable.py --exe "%PORTABLE_EXE%"', bat)
        self.assertIn('set "PORTABLE_EXE=dist\\VerificadorDahua.exe"', bat)
        # los datos de uso se apartan antes de borrar la carpeta y se devuelven al final
        self.assertLess(bat.index("robocopy \"%DESTINO%\\%%~D\" \"%CONSERVA%\\%%~D\" /E /MOVE"),
                        bat.index('rmdir /S /Q "%DESTINO%"'))
        for d in ("verificador\\reportes", "verificador\\datos_pc", "verificador\\logs"):
            self.assertIn(d, bat)
        # el portable se genera antes de devolverlos (nunca los lleva)
        self.assertLess(bat.index("generar_portable.py --exe"), bat.rindex("call :restaurar_datos"))


class GenerarRelease(Base):
    """tools\\generar_portable.py --release: el .zip para GitHub, sin las DLL de Dahua."""
    def setUp(self):
        super().setUp()
        self.gp = _cargar_generar_portable()
        self.origen = os.path.join(self.dir, "dist", "VerificadorDahua")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/a.pyd",
                  "verificador/dll/netclient/dhnetsdk.dll", "verificador/dll/msvcp140.dll",
                  "verificador/licencias/TERCEROS.txt", "bin/dh-fwd.exe", "cve_dahua.json",
                  "verificador/reportes/cliente.csv", "verificador/datos_pc/config.json",
                  "verificador/logs/v.log", "reportes/r.csv", "logs/l.log"):
            escribir(os.path.join(self.origen, r))
        with open(os.path.join(self.origen, "bin", portable.LANZADOR_BIN), "wb") as f:
            f.write(b"MZ lanzador falso " * 50)
        self.salida = os.path.join(self.dir, "dist", "Release")
        self.parche = mock.patch.object(portable, "ruta_manual_proyecto", return_value=None)
        self.parche.start()
        self.addCleanup(self.parche.stop)

    def _ejecutar(self, *args):
        err = io.StringIO()
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", err), \
                mock.patch.object(self.gp, "datetime") as dt:
            dt.now.return_value = AHORA
            codigo = self.gp.main(["--release", self.salida, "--origen", self.origen, *args])
        return codigo, err.getvalue()

    def _zip(self, nombre="VerificadorDahua_20261125.zip"):
        return os.path.join(self.salida, nombre)

    def test_zip_sin_dll_de_dahua_ni_datos(self):
        self.assertEqual(self._ejecutar(), (0, ""))
        with zipfile.ZipFile(self._zip()) as z:
            nombres = z.namelist()
            datos = json.loads(z.read("VerificadorDahua_20261125/" + netsd.ARCHIVO_PORTABLE))
            leeme = z.read("VerificadorDahua_20261125/LEEME.txt").decode("utf-8-sig")
        self.assertIn("VerificadorDahua_20261125/VerificadorDahua.exe", nombres)
        self.assertIn("VerificadorDahua_20261125/bin/dh-fwd.exe", nombres)
        self.assertIn("VerificadorDahua_20261125/licencias/TERCEROS.txt", nombres)
        for prohibido in ("/dll/", ".dll", "reportes", "datos_pc", "logs"):
            self.assertFalse(any(prohibido in n for n in nombres), prohibido)
        self.assertFalse(datos["cifrar_informes"])
        self.assertIn("--instalar-sdk", leeme)
        # solo quedan el .zip, el .exe de un solo archivo y sus huellas: la carpeta
        # intermedia se borra
        self.assertEqual(sorted(os.listdir(self.salida)),
                         ["VerificadorDahua_20261125.exe", "VerificadorDahua_20261125.exe.sha256",
                          "VerificadorDahua_20261125.zip", "VerificadorDahua_20261125.zip.sha256"])
        self.assertEqual(portable.leer_huella(self._zip() + ".sha256"),
                         portable.sha256_de(self._zip()))
        # la compilación no pierde su dll (el portable para el USB la sigue llevando)
        self.assertTrue(os.path.isfile(os.path.join(
            self.origen, "verificador", "dll", "netclient", "dhnetsdk.dll")))

    def test_exe_de_un_solo_archivo_sin_dll_de_dahua(self):
        self.assertEqual(self._ejecutar()[0], 0)
        exe = self._zip("VerificadorDahua_20261125.exe")
        inicio, largo = portable.leer_cola_exe(exe)
        with open(exe, "rb") as f:
            f.seek(inicio)
            z = zipfile.ZipFile(io.BytesIO(f.read(largo)))
        nombres = z.namelist()
        self.assertTrue(any(n.endswith("VerificadorDahua.exe") for n in nombres))
        for prohibido in ("/dll/", ".dll", "reportes", "datos_pc", "logs"):
            self.assertFalse(any(prohibido in n for n in nombres), prohibido)
        datos = json.loads(z.read(next(n for n in nombres
                                       if n.endswith(netsd.ARCHIVO_PORTABLE))))
        self.assertFalse(datos["cifrar_informes"])
        self.assertEqual(portable.leer_huella(exe + ".sha256"), portable.sha256_de(exe))

    def test_sin_lanzador_queda_el_zip(self):
        os.remove(os.path.join(self.origen, "bin", portable.LANZADOR_BIN))
        with mock.patch.object(portable, "ruta_lanzador", return_value=None):
            self.assertEqual(self._ejecutar(), (0, ""))
        self.assertEqual(sorted(os.listdir(self.salida)),
                         ["VerificadorDahua_20261125.zip", "VerificadorDahua_20261125.zip.sha256"])

    def test_no_pisa_un_zip_anterior(self):
        escribir(self._zip(), "zip viejo")
        self.assertEqual(self._ejecutar()[0], 0)
        with open(self._zip(), encoding="utf-8") as f:
            self.assertEqual(f.read(), "zip viejo")
        self.assertTrue(os.path.isfile(self._zip("VerificadorDahua_20261125_2.zip")))

    def test_cifra_solo_si_se_pide(self):
        escribir(os.path.join(self.origen, "verificador", portable.MARCA_CIFRA))
        self.assertEqual(self._ejecutar("--cifrar")[0], 0)
        with zipfile.ZipFile(self._zip()) as z:
            datos = json.loads(z.read("VerificadorDahua_20261125/" + netsd.ARCHIVO_PORTABLE))
        self.assertTrue(datos["cifrar_informes"])

    def test_sin_el_programa_falla_con_codigo_1(self):
        os.remove(os.path.join(self.origen, "verificador", "VerificadorDahua.exe"))
        codigo, err = self._ejecutar()
        self.assertEqual(codigo, 1)
        self.assertIn("[ERROR]", err)
        self.assertFalse(os.path.exists(self.salida) and os.listdir(self.salida))

    def test_exe_y_release_no_van_juntos(self):
        with redirect_stdout(io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                self.gp.main(["--exe", "a.exe", "--release", self.salida])

    def test_build_bat_pregunta_antes_de_devolver_los_datos(self):
        with open(os.path.join(os.path.dirname(portable.__file__), "build.bat"),
                  encoding="utf-8") as f:
            bat = f.read()
        self.assertIn('generar_portable.py --release "%RELEASE_DIR%"', bat)
        self.assertLess(bat.index("choice /C SN"), bat.index("generar_portable.py --release"))
        self.assertLess(bat.index("generar_portable.py --release"),
                        bat.rindex("call :restaurar_datos"))


class DatosJuntoAlExe(Base):
    def test_reportes_logs_y_cve_junto_al_exe(self):
        programa, usb = os.path.join(self.dir, "temp"), os.path.join(self.dir, "USB")
        escribir(os.path.join(programa, "portable.json"), '{"modo": "verificacion"}')
        os.makedirs(usb)
        with mock.patch.object(netsd, "_carpeta_programa", return_value=programa), \
                mock.patch.dict(os.environ, {"DAHUA_PORTABLE_DATOS": usb}):
            self.assertEqual(netsd._carpeta_datos_portable(), usb)
            self.assertEqual(netsd._carpeta_reportes("a.csv"),
                             os.path.join(usb, "reportes", "a.csv"))
        with mock.patch.object(netsd, "_carpeta_programa", return_value=programa), \
                mock.patch.dict(os.environ, {"DAHUA_PORTABLE_DATOS": ""}):
            self.assertEqual(netsd._carpeta_datos_portable(), programa)
        with mock.patch.object(netsd, "_carpeta_programa", return_value=programa), \
                mock.patch.dict(os.environ, {"DAHUA_PORTABLE_DATOS": os.path.join(usb, "no")}):
            self.assertEqual(netsd._carpeta_datos_portable(), programa)   # no existe


class Instalar(Base):
    """«Instalar en este PC»: en carpetas temporales, sin accesos reales ni registro."""
    def setUp(self):
        super().setUp()
        self.origen = os.path.join(self.dir, "Temp", "DahuaVerificador_ab12")
        for r in ("VerificadorDahua.exe", "_internal/a.pyd", "dll/x.dll", "bin/dh-fwd.exe",
                  "reportes/en_linea.csv", "logs/dahua_auditor.log", "_en_uso.lock"):
            escribir(os.path.join(self.origen, r))
        escribir(os.path.join(self.origen, "portable.json"),
                 '{"modo": "verificacion", "version": "v1"}')
        self.destino = os.path.join(self.dir, "Programs", "Verificador Dahua")

    def _instalar(self, **kw):
        return silencio(portable.instalar, self.origen, self.destino, accesos=False,
                        registrar=False, ahora=AHORA, **kw)

    def test_instala_sin_datos_y_marcado(self):
        self.assertEqual(self._instalar(), self.destino)
        hay = lambda r: os.path.exists(os.path.join(self.destino, r))  # noqa: E731
        for r in ("VerificadorDahua.exe", "_internal/a.pyd", "dll/x.dll", "bin/dh-fwd.exe"):
            self.assertTrue(hay(r), r)
        for r in ("reportes", "logs", "_en_uso.lock"):
            self.assertFalse(hay(r), r)
        self.assertTrue(netsd._portable_instalado(self.destino))
        self.assertFalse(netsd._portable_instalado(self.origen))   # el original no cambia
        self.assertEqual(netsd._info_portable(self.destino)["version"], "v1")
        self.assertFalse(os.path.exists(self.destino + ".nuevo"))

    def test_reinstalar_reemplaza(self):
        self._instalar()
        escribir(os.path.join(self.destino, "viejo.txt"))
        self._instalar()
        self.assertFalse(os.path.exists(os.path.join(self.destino, "viejo.txt")))

    def test_no_pisa_otra_carpeta_ni_se_instala_a_si_mismo(self):
        escribir(os.path.join(self.destino, "de otro programa.txt"))
        with self.assertRaises(ValueError):
            self._instalar()
        with self.assertRaises(ValueError):   # ejecutándose ya desde la instalación
            silencio(portable.instalar, self.origen, os.path.join(self.origen, "x"),
                     accesos=False, registrar=False)
        os.remove(os.path.join(self.origen, "portable.json"))
        with self.assertRaises(ValueError):   # solo el portable de verificación
            silencio(portable.instalar, self.origen, os.path.join(self.dir, "otro"),
                     accesos=False, registrar=False)

    def test_desinstalar_solo_una_instalacion(self):
        with self.assertRaises(ValueError):
            portable.desinstalar(self.origen, borrar_despues=False, registrar=False)
        self._instalar()
        self.assertEqual(portable.desinstalar(self.destino, borrar_despues=False,
                                              registrar=False), self.destino)

    def test_instalado_guarda_en_documentos(self):
        self._instalar()
        docs = os.path.join(self.dir, "Documentos")
        with mock.patch.object(netsd, "_carpeta_programa", return_value=self.destino), \
                mock.patch.object(netsd, "_carpeta_documentos", return_value=docs), \
                mock.patch.dict(os.environ, {"DAHUA_PORTABLE_DATOS": ""}):
            self.assertEqual(netsd._carpeta_reportes("a.csv"),
                             os.path.join(docs, "Verificador Dahua", "reportes", "a.csv"))

    @unittest.skipUnless(os.name == "nt", "solo Windows")
    def test_crear_acceso_directo(self):
        lnk = os.path.join(self.dir, "Prueba '1'.lnk")
        portable.crear_acceso(lnk, os.path.join(self.origen, "VerificadorDahua.exe"), self.origen)
        self.assertTrue(os.path.getsize(lnk) > 0)


class CarpetaConExplorador(Base):
    """Opción 24: la carpeta de destino se elige con el explorador (26/11/2026)."""

    def _generar(self, formato, elegir, respuestas=()):
        cola = [formato, *respuestas]
        with mock.patch.object(portable, "faltan_en_origen", return_value=[]), \
                mock.patch.object(portable, "generar_exe",
                                  side_effect=lambda o, d, **k: (d, 1048576)) as exe, \
                mock.patch.object(portable, "generar_portable",
                                  side_effect=lambda o, d, z, **k: (d, None, 1048576)) as carpeta, \
                mock.patch.object(portable, "leer_huella", return_value="abc"), \
                mock.patch.object(portable, "verificador_cifra", return_value=False):
            r = silencio(portable.opcion_generar_portable, preguntar=lambda _: cola.pop(0),
                         elegir_carpeta=elegir)
        return r, exe, carpeta

    def test_exe_en_la_carpeta_elegida(self):
        r, exe, _ = self._generar("1", lambda titulo: self.dir)
        self.assertEqual(os.path.dirname(exe.call_args[0][1]), self.dir)
        self.assertTrue(r.endswith(".exe"))

    def test_carpeta_en_la_elegida(self):
        escribir(os.path.join(self.dir, "otra_cosa.txt"))  # con cosas: crea subcarpeta dentro
        _, _, carpeta = self._generar("2", lambda titulo: self.dir)
        self.assertEqual(os.path.dirname(carpeta.call_args[0][1]), self.dir)

    def test_cancelar_no_crea_nada(self):
        r, exe, carpeta = self._generar("1", lambda titulo: portable._CANCELADO)
        self.assertIsNone(r)
        exe.assert_not_called()
        carpeta.assert_not_called()

    def test_sin_explorador_pregunta_por_texto(self):
        _, exe, _ = self._generar("1", lambda titulo: None, respuestas=[self.dir])
        self.assertEqual(os.path.dirname(exe.call_args[0][1]), self.dir)


class PlantillaSeries(Base):
    """Botón «Descargar plantilla Excel» del portable (26/11/2026)."""

    def test_plantilla_vacia_no_trae_equipos(self):
        from openpyxl import load_workbook
        ruta = portable.escribir_plantilla_series(os.path.join(self.dir, "p.xlsx"))
        libro = load_workbook(ruta)
        self.assertEqual(libro.sheetnames, ["Números de serie", "Instrucciones"])
        self.assertEqual(libro.active["A1"].value, "Serial")
        self.assertEqual(netsd._seriales_de_texto(ruta), [])

    def test_rellenada_se_lee_y_las_instrucciones_no(self):
        from openpyxl import load_workbook
        ruta = portable.escribir_plantilla_series(os.path.join(self.dir, "p.xlsx"))
        libro = load_workbook(ruta)
        for sn in ("2B0000BPAZ00002", "7G0000GPAZ00007", "2B0000BPAZ00002"):
            libro["Números de serie"].append([sn])
        libro["Instrucciones"].append(["ABCD1234EFGH567"])  # un ejemplo escrito en la ayuda
        libro.save(ruta)
        self.assertEqual(netsd._seriales_de_texto(ruta), ["2B0000BPAZ00002", "7G0000GPAZ00007"])

    def test_varios_equipos_escritos(self):
        import ventana_portable
        objetivos, malos = ventana_portable.objetivos_de_texto(
            "2B0000BPAZ00002, 192.168.1.108\n192.168.1.64:37778; 2B0000BPAZ00002 x-1")
        self.assertEqual(objetivos, [("serie", "2B0000BPAZ00002", None),
                                     ("ip", "192.168.1.108", 37777),
                                     ("ip", "192.168.1.64", 37778)])
        self.assertEqual(malos, ["x-1"])

    def test_la_ventana_tiene_el_boton(self):
        import ventana_portable
        self.assertTrue(callable(getattr(ventana_portable.VentanaPortable, "descargar_plantilla",
                                         None)))


if __name__ == "__main__":
    unittest.main()


class FiltroPorRecuadro(unittest.TestCase):
    """Clic en Críticos/Con avisos/Sin avisos/Sin respuesta = solo esos en la tabla."""
    FILAS = [
        {"ip": "10.0.0.1", "firmware": "1", "p2pwn": "VULNERABLE"},          # crítico
        {"ip": "10.0.0.2", "firmware": ""},                                 # aviso
        {"ip": "10.0.0.3", "firmware": "2"},                                # sin avisos
        {"ip": "", "serial": "ABCDEFGH1234", "origen": "serie", "en_linea": "fuera"},
    ]

    def test_funcion(self):
        import ventana_portable as vp
        self.assertEqual(len(vp.filas_filtradas(self.FILAS, None)), 4)
        for nivel in (portable.CRITICO, portable.AVISO, portable.BIEN, portable.SIN_DATOS):
            filas = vp.filas_filtradas(self.FILAS, nivel)
            self.assertEqual(len(filas), 1, nivel)
            self.assertEqual(portable.nivel(filas[0]), nivel)

    def test_en_la_ventana(self):
        import tkinter as tk
        import ventana_portable as vp
        try:
            v = vp.VentanaPortable(iniciar_sdk=False)
        except tk.TclError as e:
            self.skipTest(f"sin pantalla: {e}")
        try:
            v.withdraw()
            v.mostrar_filas(self.FILAS)
            self.assertEqual(len(v.tabla.get_children()), 4)
            v.filtrar(portable.CRITICO)
            self.assertEqual([f["ip"] for f in v.por_item.values()], ["10.0.0.1"])
            self.assertEqual(v.lbl_cuentas["total"].cget("text"), "4")  # las cuentas no cambian
            self.assertEqual(int(v.tarjetas[portable.CRITICO][0].cget("highlightthickness")), 3)
            v.filtrar(portable.CRITICO)          # otro clic: todos
            self.assertEqual(len(v.tabla.get_children()), 4)
            v.filtrar(portable.SIN_DATOS)
            self.assertEqual(len(v.tabla.get_children()), 1)
            v.filtrar("total")                    # «Equipos»: todos
            self.assertIsNone(v.filtro)
            v.filtrar(portable.BIEN)
            v.mostrar_filas([dict(f) for f in self.FILAS])   # lista nueva: se quita el filtro
            self.assertIsNone(v.filtro)
            self.assertEqual(len(v.tabla.get_children()), 4)
        finally:
            v.destroy()


class BuscarYExportar(unittest.TestCase):
    FILAS = FiltroPorRecuadro.FILAS + [
        {"ip": "10.0.0.9", "serial": "2B0000BPAZ00002", "modelo": "XVR5104H-X1", "firmware": "4"}]

    def test_busqueda(self):
        import ventana_portable as vp
        self.assertEqual(len(vp.filas_filtradas(self.FILAS, None, "xvr5104")), 1)
        self.assertEqual(len(vp.filas_filtradas(self.FILAS, None, "10.0.0")), 4)
        self.assertEqual(len(vp.filas_filtradas(self.FILAS, None, "10.0.0 xvr")), 1)
        self.assertEqual(vp.filas_filtradas(self.FILAS, portable.CRITICO, "xvr"), [])

    def test_hoja(self):
        import ventana_portable as vp
        cab, datos = vp.hoja_exportar(self.FILAS[:1])
        self.assertEqual(cab[0], "Nivel")
        self.assertEqual(cab[-1], "Hallazgos")
        self.assertEqual(datos[0][0], "Crítico")
        self.assertEqual(len(cab), len(datos[0]))

    def test_en_la_ventana(self):
        import tkinter as tk
        import ventana_portable as vp
        from openpyxl import load_workbook
        try:
            v = vp.VentanaPortable(iniciar_sdk=False)
        except tk.TclError as e:
            self.skipTest(f"sin pantalla: {e}")
        try:
            v.withdraw()
            v.mostrar_filas(self.FILAS)
            v.var_buscar.set("xvr5104")
            self.assertEqual(len(v.tabla.get_children()), 1)
            ruta = os.path.join(tempfile.mkdtemp(), "t.xlsx")
            self.assertEqual(v.exportar_excel(ruta, preguntar_abrir=False), ruta)
            hoja = load_workbook(ruta)["Equipos"]
            valores = [c.value for fila in hoja.iter_rows() for c in fila]
            self.assertIn("2B0000BPAZ00002", valores)
            self.assertNotIn("10.0.0.1", valores)
            v.filtrar(portable.CRITICO)           # filtro + búsqueda: ninguno
            self.assertEqual(len(v.tabla.get_children()), 0)
            v.var_buscar.set("")
            self.assertEqual(len(v.tabla.get_children()), 1)
            v.filtrar("total")
            v.var_buscar.set("10.0")
            v.mostrar_filas([dict(f) for f in self.FILAS])   # lista nueva: se borra la búsqueda
            self.assertEqual(v.var_buscar.get(), "")
            self.assertEqual(len(v.tabla.get_children()), 5)
        finally:
            v.destroy()
