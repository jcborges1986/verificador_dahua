"""Endurecimiento del Verificador Dahua (pedido 04/12/2026, revisión de seguridad):
1) compilado de solo lectura (tools/fuente_verificador.py), 3) lista de CVE y dh-fwd.exe
solo si su huella es la de dentro, 4) config y temporales en el USB, 5) informes
cifrados con la clave pública (cifrado_informes.py)."""
import importlib.util
import ipaddress
import json
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
sys.path.insert(0, os.path.join(RAIZ, "tools"))

import cifrado_informes as ci  # noqa: E402
import fuente_verificador as fv  # noqa: E402
import netsd  # noqa: E402

try:
    import cryptography  # noqa: F401
    CRYPTO = True
except ImportError:
    CRYPTO = False


def _huellas(**valores):
    m = types.ModuleType("huellas_internas")
    m.GENERADO = "2026-12-04 18:00:00"
    m.CVE_SHA256 = valores.get("cve")
    m.DHFWD_SHA256 = valores.get("dhfwd")
    m.CLAVE_PUBLICA_INFORMES = valores.get("clave")
    m.CLAVE_RECUPERACION_INFORMES = valores.get("recuperacion")
    return m


class _ConHuellas(unittest.TestCase):
    """netsd como en el verificador compilado, con unas huellas_internas de prueba."""
    def poner_huellas(self, **valores):
        for p in (mock.patch.object(netsd, "SOLO_VERIFICACION", True),
                  mock.patch.dict(sys.modules, {"huellas_internas": _huellas(**valores)})):
            p.start()
            self.addCleanup(p.stop)


# ---------------------------------------------------------------------------
# 1) Solo lectura
# ---------------------------------------------------------------------------
class RecorteSoloLectura(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.carpeta = tempfile.mkdtemp()
        cls.bien = fv.preparar(cls.carpeta, avisar=lambda *_: None)
        spec = importlib.util.spec_from_file_location(
            "netsd_recortado", os.path.join(cls.carpeta, "netsd.py"))
        cls.ns = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.ns)
        spec = importlib.util.spec_from_file_location(
            "ml_recortado", os.path.join(cls.carpeta, "movimiento_lateral.py"))
        cls.ml = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.ml)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.carpeta, ignore_errors=True)

    def test_el_recorte_del_proyecto_esta_completo(self):
        self.assertTrue(self.bien, "fuente_verificador.preparar falló: mira QUITAR")
        for n in ("netsd.py", "movimiento_lateral.py", "verificador.py", "huellas_internas.py"):
            self.assertTrue(os.path.isfile(os.path.join(self.carpeta, n)), n)

    def test_no_queda_ninguna_orden_que_cambie_equipos(self):
        for n in ("netsd.py", "movimiento_lateral.py"):
            with open(os.path.join(self.carpeta, n), encoding="utf-8") as f:
                self.assertEqual(fv.ordenes_prohibidas(f.read()), [], n)

    def test_la_comprobacion_detecta_ordenes(self):
        """Que la comprobación de verdad detecte algo (si no, no protege de nada). En este
        repositorio el código ya viene sin esas órdenes: se prueba con un ejemplo."""
        ejemplo = ("def f(s):\n"
                   "    s.post(u, json={'method': 'userManager.deleteUser'})\n"
                   "    s.get(u + '?action=setConfig&x=1')\n"
                   "    s.get(u + '/cgi-bin/magicBox.cgi?action=reboot')\n"
                   "    rpc('ResetPwd')\n")
        malas = " ".join(fv.ordenes_prohibidas(ejemplo))
        for orden in ("deleteUser", "setConfig", "ResetPwd", "reboot"):
            self.assertIn(orden, malas)

    def test_el_codigo_fuente_ya_viene_sin_ordenes(self):
        for n in ("netsd.py", "movimiento_lateral.py"):
            with open(os.path.join(RAIZ, n), encoding="utf-8") as f:
                self.assertEqual(fv.ordenes_prohibidas(f.read()), [], n)

    def test_lo_del_auditor_no_esta(self):
        import ast
        for archivo, nombres in fv.NO_ESTAN.items():
            with open(os.path.join(RAIZ, archivo), encoding="utf-8") as f:
                arbol = ast.parse(f.read())
            definidos = {n.name for n in arbol.body if hasattr(n, "name")}
            for nombre in nombres:
                self.assertNotIn(nombre, definidos, f"{archivo}: {nombre}")

    def test_lo_quitado_da_error(self):
        ns = self.ns
        self.assertTrue(ns.SOLO_LECTURA_COMPILADO)
        with self.assertRaises(PermissionError):
            ns.opcion_reset_clave(None)
        with self.assertRaises(PermissionError):
            ns._OperadorWeb("192.0.2.1", 80, "admin", "x").borrar("otro")
        with self.assertRaises(PermissionError):
            ns._OperadorWeb("192.0.2.1", 80, "admin", "x").cambiar_clave("a", "b", "c")
        with self.assertRaises(PermissionError):
            ns.opcion_hora("x", "admin", "x")
        self.assertEqual(ns.DahuaNetSDKManager._ofrecer_correcciones(None, 0, {}), [])
        self.assertIsNone(ns.revisar_aislamiento("192.168.1.10"))

    def test_lo_de_mirar_sigue(self):
        self.assertTrue(callable(self.ns.opcion_reporte_rapido))
        self.assertEqual(self.ns._objetivo_reporte("192.168.1.108:37778"),
                         ("ip", "192.168.1.108", 37778))

    def test_movimiento_lateral_sin_explorar(self):
        ml = self.ml
        self.assertFalse(ml.EXPLORAR_DISPONIBLE)
        red = ipaddress.ip_network("192.168.1.0/24")
        aut = ml.pedir_autorizacion(red, None, "T", lambda _p: "AUTORIZO")
        with self.assertRaises(ml.SinAutorizacion):
            ml.explorar_red(red, aut)
        self.assertIsNone(ml.ruta_nmap())
        # Lo que solo usa lo ya leído del grabador sigue.
        self.assertTrue(callable(ml.analizar))

    def test_si_falta_una_funcion_avisa(self):
        codigo, faltan = fv.recortar("def a():\n    return 1\n", {"a": None, "b": None})
        self.assertEqual(faltan, ["b"])
        self.assertIn("raise PermissionError(MENSAJE_VERIFICADOR)", codigo)

    def test_huellas_internas(self):
        texto = fv.texto_huellas("ab", None, "PEM", recuperacion="REC")
        datos = {}
        exec(texto, datos)
        self.assertEqual((datos["CVE_SHA256"], datos["DHFWD_SHA256"],
                          datos["CLAVE_PUBLICA_INFORMES"], datos["CLAVE_RECUPERACION_INFORMES"]),
                         ("ab", None, "PEM", "REC"))


class VerificadorSinRecorte(unittest.TestCase):
    def test_el_exe_sin_recorte_no_abre(self):
        with mock.patch.object(netsd, "SOLO_VERIFICACION", netsd.SOLO_VERIFICACION), \
                mock.patch.object(netsd, "_endurecer_carga_dll"):
            import verificador
        with mock.patch.object(sys, "frozen", True, create=True), \
                mock.patch.object(netsd, "arrancar_verificador") as arr:
            self.assertFalse(verificador.compilado_solo_lectura())
            self.assertEqual(verificador.main([]), 1)
            arr.assert_not_called()
            with mock.patch.object(netsd, "SOLO_LECTURA_COMPILADO", True, create=True):
                self.assertTrue(verificador.compilado_solo_lectura())


class MovimientoLateralEnElVerificador(unittest.TestCase):
    def test_no_pide_autorizacion_ni_explora(self):
        import movimiento_lateral as ml
        red = ipaddress.ip_network("192.168.1.0/24")
        visto = {}

        def analizar(dev, equipos, autorizacion, motivo, ip_auditor=None):
            visto.update(equipos=equipos, autorizacion=autorizacion, motivo=motivo)
            return {"resumen": "r"}
        pedir = mock.Mock()
        explorar = mock.Mock()
        with mock.patch.object(ml, "EXPLORAR_DISPONIBLE", False), \
                mock.patch.object(ml, "puertas_de_entrada", return_value=["P2P"]), \
                mock.patch.object(ml, "red_a_revisar", return_value=(red, "192.168.1.108", None)), \
                mock.patch.object(ml, "pedir_autorizacion", pedir), \
                mock.patch.object(ml, "analizar", analizar), \
                mock.patch.object(ml, "resumen_csv", return_value=""), \
                mock.patch.object(netsd, "_leer_config_usuario", return_value={}):
            netsd._movimiento_lateral_interactivo([{"alertas": ["x"], "serial": "S"}],
                                                  preguntar=lambda _p: "AUTORIZO",
                                                  ip_local_hacia=lambda _ip: "192.168.1.5",
                                                  explorar=explorar)
        pedir.assert_not_called()
        explorar.assert_not_called()
        self.assertIn("Verificador", visto["motivo"])
        self.assertEqual(visto["equipos"], [])


# ---------------------------------------------------------------------------
# 3) Lista de CVE y dh-fwd.exe de confianza
# ---------------------------------------------------------------------------
class ListaCveDeConfianza(_ConHuellas):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.usb = os.path.join(self.dir, "usb")
        self.prog = os.path.join(self.dir, "prog")
        os.makedirs(self.usb)
        os.makedirs(self.prog)
        self.buena = self._lista(self.prog, "2026-12-01", "CVE-BUENA")
        for p in (mock.patch.object(netsd, "_carpeta_programa", return_value=self.prog),
                  mock.patch.object(netsd, "_carpeta_datos_portable", return_value=self.usb),
                  mock.patch.object(netsd, "_BASE_CVE", None),
                  mock.patch.object(netsd, "_CVE_EN_USO", {}),
                  mock.patch.object(netsd, "_CVE_DE_ESTA_SESION", set())):
            p.start()
            self.addCleanup(p.stop)
        self.poner_huellas(cve=netsd._sha256_archivo(self.buena))

    def _lista(self, carpeta, fecha, cve):
        ruta = os.path.join(carpeta, "cve_dahua.json")
        with open(ruta, "w", encoding="utf-8") as f:
            json.dump({"generado": fecha, "vulnerabilidades": [{"cve": cve, "productos": []}]}, f)
        return ruta

    def _cargada(self):
        netsd._BASE_CVE = None
        return [v["cve"] for v in netsd._cargar_base_cve()]

    def test_lista_cambiada_en_el_usb_se_descarta(self):
        self._lista(self.usb, "2026-12-03", "CVE-FALSA")
        with mock.patch("builtins.print"):
            self.assertEqual(self._cargada(), ["CVE-BUENA"])
            self.assertEqual(netsd.fecha_base_cve(), "2026-12-01")

    def test_la_misma_lista_en_el_usb_vale(self):
        shutil.copy(self.buena, os.path.join(self.usb, "cve_dahua.json"))
        self.assertEqual(self._cargada(), ["CVE-BUENA"])
        self.assertTrue(netsd._CVE_EN_USO["ruta"].startswith(self.usb))

    def test_la_bajada_en_esta_sesion_vale(self):
        nueva = self._lista(self.usb, "2026-12-04", "CVE-NUEVA")
        netsd._CVE_DE_ESTA_SESION.add(netsd._sha256_archivo(nueva))
        self.assertEqual(self._cargada(), ["CVE-NUEVA"])
        self.assertEqual(netsd.fecha_base_cve(), "2026-12-04")

    def test_fuera_del_verificador_como_antes(self):
        self._lista(self.usb, "2026-12-03", "CVE-USB")
        with mock.patch.object(netsd, "SOLO_VERIFICACION", False), \
                mock.patch.object(netsd, "_modo_portable", return_value=True):
            self.assertEqual(self._cargada(), ["CVE-USB"])


class DhfwdDeConfianza(_ConHuellas):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        p = mock.patch.object(netsd, "_dhfwd_verificado", {})
        p.start()
        self.addCleanup(p.stop)

    def _exe(self, ruta, contenido):
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "wb") as f:
            f.write(contenido)
        return ruta

    def test_solo_el_de_la_huella_y_sin_guardar_nada_en_el_pc(self):
        bueno = self._exe(os.path.join(self.dir, "a", "dh-fwd.exe"), b"bueno")
        malo = self._exe(os.path.join(self.dir, "b", "dh-fwd.exe"), b"malo")
        self.poner_huellas(dhfwd=netsd._sha256_archivo(bueno))
        with mock.patch.object(netsd, "_guardar_config_usuario") as guardar, \
                mock.patch.object(netsd, "_leer_config_usuario", return_value={}), \
                mock.patch("builtins.print"):
            self.assertTrue(netsd._dhfwd_confiable(bueno))
            self.assertFalse(netsd._dhfwd_confiable(malo))
        guardar.assert_not_called()

    def test_sin_huella_interna_no_se_usa_ninguno(self):
        exe = self._exe(os.path.join(self.dir, "dh-fwd.exe"), b"x")
        self.poner_huellas(dhfwd=None)
        with mock.patch("builtins.print"):
            self.assertFalse(netsd._dhfwd_confiable(exe))

    def test_si_el_de_fuera_no_vale_usa_el_interno(self):
        meipass = os.path.join(self.dir, "_internal")
        self._exe(os.path.join(meipass, "bin", "dh-fwd.exe"), b"cambiado")
        interno = self._exe(os.path.join(meipass, "dh-fwd.exe"), b"bueno")
        self.poner_huellas(dhfwd=netsd._sha256_archivo(interno))
        with mock.patch.object(sys, "_MEIPASS", meipass, create=True), \
                mock.patch("builtins.print"):
            self.assertEqual(netsd._ruta_dhfwd(), interno)


# ---------------------------------------------------------------------------
# 4) Nada en el PC del cliente
# ---------------------------------------------------------------------------
class DatosSoloEnElPortable(unittest.TestCase):
    def test_config_y_temporales_al_usb(self):
        usb = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, usb, True)
        os.makedirs(os.path.join(usb, "tmp"))
        with open(os.path.join(usb, "tmp", "dh_fwd_viejo.log"), "w") as f:
            f.write("SERIE")
        antes = tempfile.tempdir
        try:
            with mock.patch.dict(os.environ, {}), \
                    mock.patch.object(netsd, "_carpeta_datos_portable", return_value=usb), \
                    mock.patch("atexit.register") as al_salir:
                config, temporal = netsd._datos_solo_en_portable()
                self.assertEqual(os.environ["LOCALAPPDATA"], config)
                self.assertEqual(os.environ["TEMP"], temporal)
                self.assertEqual(os.environ["TMP"], temporal)
                self.assertEqual(tempfile.gettempdir(), temporal)
                self.assertTrue(temporal.startswith(usb) and config.startswith(usb))
                # Lo de una vez que se cortó: fuera de la temporal, pero su registro de
                # dh-fwd guardado en logs\\dh-fwd; al salir, lo mismo (11/12/2026).
                self.assertEqual(os.listdir(temporal), [])
                guardados = os.listdir(os.path.join(usb, "logs", "dh-fwd"))
                self.assertEqual(len(guardados), 1)
                self.assertTrue(guardados[0].endswith("_dh_fwd_viejo.log"))
                al_salir.assert_called_once_with(netsd._guardar_logs_dhfwd, temporal,
                                                 os.path.join(usb, "logs", "dh-fwd"))
        finally:
            tempfile.tempdir = antes


# ---------------------------------------------------------------------------
# 5) Informes cifrados
# ---------------------------------------------------------------------------
@unittest.skipUnless(CRYPTO, "falta cryptography")
class InformesCifrados(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.privada, cls.publica = ci.generar_claves("secreta", bits=2048)

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def _escribir(self, rel, texto="x", hace=0):
        ruta = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        with open(ruta, "w", encoding="utf-8") as f:
            f.write(texto)
        if hace:
            t = time.time() - hace
            os.utime(ruta, (t, t))
        return ruta

    def test_ida_y_vuelta(self):
        blob = ci.cifrar_bytes(b"mapa de equipos", self.publica)
        self.assertNotIn(b"mapa", blob)
        self.assertEqual(ci.descifrar_bytes(blob, self.privada, "secreta"), b"mapa de equipos")

    def test_contrasena_mala_y_archivo_tocado(self):
        blob = ci.cifrar_bytes(b"datos", self.publica)
        with self.assertRaises(ci.ErrorCifrado):
            ci.descifrar_bytes(blob, self.privada, "otra")
        tocado = blob[:-1] + bytes([blob[-1] ^ 1])
        with self.assertRaises(ci.ErrorCifrado):
            ci.descifrar_bytes(tocado, self.privada, "secreta")

    def test_otra_clave(self):
        privada2, _publica2 = ci.generar_claves("otra", bits=2048)
        blob = ci.cifrar_bytes(b"datos", self.publica)
        with self.assertRaises(ci.ErrorCifrado) as e:
            ci.descifrar_bytes(blob, privada2, "otra")
        self.assertIn("otra clave", str(e.exception))

    def test_sesion_cifra_lo_nuevo_y_deja_lo_viejo(self):
        viejo = self._escribir("ACIDESA_viejo/informe.docx", "viejo", hace=3600)
        ci.iniciar_sesion(self.dir, self.publica)
        nuevo1 = self._escribir("PRUEBA_192.168.1.108/informe.pdf", "nuevo")
        nuevo2 = self._escribir("verificacion_red.csv", "ip;serie")
        ruta = ci.cerrar_sesion(self.dir, self.publica)
        self.assertTrue(ruta.endswith(ci.EXTENSION))
        self.assertFalse(os.path.exists(nuevo1) or os.path.exists(nuevo2))
        self.assertFalse(os.path.exists(os.path.dirname(nuevo1)))   # carpeta vacía, fuera
        self.assertTrue(os.path.exists(viejo))
        self.assertFalse(os.path.exists(os.path.join(self.dir, ci.MARCA_SESION)))
        destino = os.path.join(self.dir, "abiertos")
        nombres = ci.abrir(ruta, self.privada, "secreta", destino)
        self.assertEqual(sorted(n.replace("\\", "/") for n in nombres),
                         ["PRUEBA_192.168.1.108/informe.pdf", "verificacion_red.csv"])
        with open(os.path.join(destino, "verificacion_red.csv"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "ip;serie")

    def test_sesion_cortada_se_cifra_al_volver_a_abrir(self):
        ci.iniciar_sesion(self.dir, self.publica)
        suelto = self._escribir("informe.docx")
        # se cortó: no hubo cerrar_sesion
        pendiente = ci.iniciar_sesion(self.dir, self.publica)
        self.assertTrue(pendiente and os.path.exists(pendiente))
        self.assertFalse(os.path.exists(suelto))
        self.assertTrue(os.path.exists(os.path.join(self.dir, ci.MARCA_SESION)))

    def test_sin_nada_nuevo_no_crea_archivo(self):
        ci.iniciar_sesion(self.dir, self.publica)
        self.assertIsNone(ci.cerrar_sesion(self.dir, self.publica))
        self.assertEqual(os.listdir(self.dir), [])

    def test_si_no_se_escribe_bien_no_borra(self):
        ci.iniciar_sesion(self.dir, self.publica)
        informe = self._escribir("informe.docx")
        real = ci._partes
        with mock.patch.object(ci, "_partes", side_effect=lambda b: real(b[:-1] + b"\0")):
            with self.assertRaises(ci.ErrorCifrado):
                ci.cerrar_sesion(self.dir, self.publica)
        self.assertTrue(os.path.exists(informe))

    def test_zip_slip(self):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("../fuera.txt", "x")
        ruta = os.path.join(self.dir, "malo.dhcif")
        with open(ruta, "wb") as f:
            f.write(ci.cifrar_bytes(buf.getvalue(), self.publica))
        with self.assertRaises(ci.ErrorCifrado):
            ci.abrir(ruta, self.privada, "secreta", os.path.join(self.dir, "d"))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "fuera.txt")))


@unittest.skipUnless(CRYPTO, "falta cryptography")
class ClaveDeRecuperacion(unittest.TestCase):
    """Por si se olvida la contraseña o se pierde la clave privada: una segunda clave
    en papel (pedido 04/12/2026)."""
    @classmethod
    def setUpClass(cls):
        cls.privada, cls.publica = ci.generar_claves("secreta", bits=2048)
        cls.codigo, cls.rec = ci.generar_recuperacion()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_se_abre_con_cualquiera_de_las_dos(self):
        blob = ci.cifrar_bytes(b"informe", self.publica, self.rec)
        self.assertEqual(ci.descifrar_bytes(blob, self.privada, "secreta"), b"informe")
        self.assertEqual(ci.descifrar_con_recuperacion(blob, self.codigo), b"informe")

    def test_el_codigo_se_puede_escribir_a_mano(self):
        blob = ci.cifrar_bytes(b"x", self.publica, self.rec)
        a_mano = " ".join(self.codigo.lower().split("-"))
        self.assertEqual(ci.descifrar_con_recuperacion(blob, a_mano), b"x")
        self.assertEqual(ci.recuperacion_de_codigo(a_mano), self.rec)
        self.assertEqual(len(self.codigo.replace("-", "")), 55)

    def test_codigo_con_un_error(self):
        blob = ci.cifrar_bytes(b"x", self.publica, self.rec)
        limpio = self.codigo.replace("-", "")
        malo = limpio[:10] + ("A" if limpio[10] != "A" else "B") + limpio[11:]
        with self.assertRaises(ci.ErrorCifrado) as e:
            ci.descifrar_con_recuperacion(blob, malo)
        self.assertIn("no es correcto", str(e.exception))

    def test_otra_hoja_o_informe_de_antes(self):
        otro, _rec2 = ci.generar_recuperacion()
        with self.assertRaises(ci.ErrorCifrado):
            ci.descifrar_con_recuperacion(ci.cifrar_bytes(b"x", self.publica, self.rec), otro)
        with self.assertRaises(ci.ErrorCifrado):   # cifrado sin clave de recuperación
            ci.descifrar_con_recuperacion(ci.cifrar_bytes(b"x", self.publica), self.codigo)

    def test_no_se_puede_quitar_ni_cambiar_un_destinatario(self):
        blob = bytearray(ci.cifrar_bytes(b"x", self.publica, self.rec))
        blob[len(ci.MAGIA2) + 5] ^= 1   # dentro de la huella de la clave principal
        with self.assertRaises(ci.ErrorCifrado):
            ci.descifrar_con_recuperacion(bytes(blob), self.codigo)

    def test_se_siguen_abriendo_los_de_la_version_1(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        publica, huella = ci._cargar_publica(self.publica)
        clave, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
        env = publica.encrypt(clave, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                                                  algorithm=hashes.SHA256(), label=None))
        aad = ci.MAGIA + huella
        blob = aad + len(env).to_bytes(2, "big") + env + nonce + \
            AESGCM(clave).encrypt(nonce, b"viejo", aad)
        self.assertEqual(ci.descifrar_bytes(blob, self.privada, "secreta"), b"viejo")

    def test_sesion_y_apertura_con_la_hoja(self):
        ci.iniciar_sesion(self.dir, self.publica, recuperacion=self.rec)
        with open(os.path.join(self.dir, "informe.csv"), "w") as f:
            f.write("ip;serie")
        ruta = ci.cerrar_sesion(self.dir, self.publica, recuperacion=self.rec)
        nombres = ci.abrir_con_recuperacion(ruta, self.codigo, os.path.join(self.dir, "a"))
        self.assertEqual(nombres, ["informe.csv"])

    def test_hoja_para_imprimir(self):
        hoja = ci.hoja_recuperacion_html(self.codigo, self.rec)
        self.assertIn(self.codigo, hoja)
        self.assertIn("ES la llave", hoja)
        self.assertIn("<svg", hoja)   # el QR (segno)

    def test_generar_recuperacion_comprueba_la_hoja_y_la_borra(self):
        ruta_pub = os.path.join(self.dir, ci.ARCHIVO_RECUPERACION)
        hojas = []

        def abrir_navegador(url):
            hojas.append(url[len("file:///"):])
            self.assertTrue(os.path.exists(hojas[0]))
        respuestas = iter(["ABCDE", self.codigo])
        with mock.patch.object(ci, "_ruta_recuperacion", return_value=ruta_pub), \
                mock.patch.object(ci, "generar_recuperacion",
                                  return_value=(self.codigo, self.rec)), \
                mock.patch("webbrowser.open", abrir_navegador), \
                mock.patch("builtins.print"):
            self.assertEqual(ci._generar_recuperacion(lambda _p: next(respuestas)), 0)
            # Ya existe: no se pisa.
            self.assertEqual(ci._generar_recuperacion(lambda _p: self.codigo), 1)
        with open(ruta_pub, encoding="ascii") as f:
            self.assertEqual(f.read().strip(), self.rec)
        self.assertFalse(os.path.exists(hojas[0]))

    def test_cancelar_no_crea_nada(self):
        ruta_pub = os.path.join(self.dir, ci.ARCHIVO_RECUPERACION)
        with mock.patch.object(ci, "_ruta_recuperacion", return_value=ruta_pub), \
                mock.patch("webbrowser.open"), mock.patch("builtins.print"):
            self.assertEqual(ci._generar_recuperacion(lambda _p: "cancelar"), 1)
        self.assertFalse(os.path.exists(ruta_pub))


@unittest.skipUnless(CRYPTO, "falta cryptography")
class ArranqueConCifrado(_ConHuellas):
    def test_al_cerrar_se_cifra_aunque_falle(self):
        privada, publica = ci.generar_claves("s", bits=2048)
        codigo, rec = ci.generar_recuperacion()
        self.poner_huellas(clave=publica.decode("ascii"), recuperacion=rec)
        reportes = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, reportes, True)

        def ventana():
            with open(os.path.join(reportes, "informe.docx"), "w") as f:
                f.write("x")
            raise RuntimeError("se colgó")
        falso = types.ModuleType("ventana_portable")
        falso.main = ventana
        with mock.patch.dict(sys.modules, {"ventana_portable": falso}), \
                mock.patch.object(netsd, "_carpeta_reportes", return_value=reportes), \
                mock.patch.object(netsd, "_limpiar_tuneles_huerfanos"), \
                mock.patch.object(netsd, "_esconder_consola_propia"), \
                mock.patch.object(netsd, "_datos_solo_en_portable"), \
                mock.patch("builtins.print"):
            with self.assertRaises(RuntimeError):
                netsd.arrancar_verificador([])
        archivos = os.listdir(reportes)
        self.assertEqual(len(archivos), 1)
        self.assertTrue(archivos[0].endswith(ci.EXTENSION))
        nombres = ci.abrir(os.path.join(reportes, archivos[0]), privada, "s",
                           os.path.join(reportes, "x"))
        self.assertEqual(nombres, ["informe.docx"])
        # y con la hoja de recuperación
        nombres = ci.abrir_con_recuperacion(os.path.join(reportes, archivos[0]), codigo,
                                            os.path.join(reportes, "y"))
        self.assertEqual(nombres, ["informe.docx"])


if __name__ == "__main__":
    unittest.main()


class CifrarONoAlGenerar(unittest.TestCase):
    def setUp(self):
        import portable
        self.portable = portable
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def test_la_marca_de_build(self):
        os.makedirs(os.path.join(self.dir, "verificador"))
        self.assertFalse(self.portable.verificador_cifra(self.dir))
        with open(os.path.join(self.dir, "verificador", self.portable.MARCA_CIFRA), "w") as f:
            f.write("x")
        self.assertTrue(self.portable.verificador_cifra(self.dir))

    def test_fuente_verificador_deja_la_marca_si_hay_clave(self):
        app = os.path.join(self.dir, "app")
        os.makedirs(os.path.join(app, "DahuaAuditor"))
        salida = os.path.join(self.dir, "src")
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": app}), \
                mock.patch.object(fv, "buscar_clave", return_value=None):
            fv.preparar(salida, avisar=lambda *_: None)
        self.assertFalse(os.path.exists(os.path.join(salida, fv.MARCA_CIFRA)))
        with open(os.path.join(app, "DahuaAuditor", "clave_publica_informes.pem"), "w") as f:
            f.write("PEM")
        with mock.patch.dict(os.environ, {"LOCALAPPDATA": app}):
            self.assertEqual(fv.buscar_clave("clave_publica_informes.pem", raiz=self.dir),
                             os.path.join(app, "DahuaAuditor", "clave_publica_informes.pem"))
            with mock.patch.object(fv, "buscar_clave", side_effect=lambda n, r=None: (
                    os.path.join(app, "DahuaAuditor", n) if n.endswith(".pem") else None)):
                fv.preparar(salida, avisar=lambda *_: None)
        self.assertTrue(os.path.exists(os.path.join(salida, fv.MARCA_CIFRA)))

    def _opcion24(self, cifra, respuestas):
        p = self.portable
        cola = list(respuestas)
        with mock.patch.object(p, "faltan_en_origen", return_value=[]), \
                mock.patch.object(p, "verificador_cifra", return_value=cifra), \
                mock.patch.object(p, "generar_exe",
                                  side_effect=lambda o, d, **k: (d, 1048576)) as exe, \
                mock.patch.object(p, "leer_huella", return_value="abc"), \
                mock.patch("builtins.print"):
            p.opcion_generar_portable(preguntar=lambda _p: cola.pop(0),
                                      elegir_carpeta=lambda _t: self.dir)
        return exe.call_args.kwargs.get("cifrar")

    def test_se_elige_al_generar(self):
        self.assertTrue(self._opcion24(True, ["1", ""]))       # por defecto, sí
        self.assertFalse(self._opcion24(True, ["1", "n"]))
        self.assertFalse(self._opcion24(False, ["1"]))         # sin clave: ni se pregunta

    def test_queda_en_portable_json(self):
        origen = os.path.join(self.dir, "origen")
        for r in ("verificador/VerificadorDahua.exe", "verificador/_internal/a.pyd",
                  "verificador/dll/x.dll"):
            os.makedirs(os.path.dirname(os.path.join(origen, r)), exist_ok=True)
            with open(os.path.join(origen, r), "w") as f:
                f.write("x")
        for cifrar in (True, False):
            destino = os.path.join(self.dir, f"usb_{cifrar}")
            self.portable.generar_portable(origen, destino, avisar=lambda *_: None,
                                           cifrar=cifrar)
            with open(os.path.join(destino, netsd.ARCHIVO_PORTABLE), encoding="utf-8") as f:
                self.assertIs(json.load(f)["cifrar_informes"], cifrar)


class VerificadorRespetaLaEleccion(_ConHuellas):
    def test_sin_cifrar_si_asi_se_genero(self):
        self.poner_huellas(clave="PEM")
        with mock.patch.object(netsd, "_info_portable", return_value={"cifrar_informes": False}):
            self.assertIsNone(netsd._abrir_sesion_informes())
        with mock.patch.object(netsd, "_info_portable", return_value={}), \
                mock.patch.object(netsd, "_carpeta_reportes", return_value=tempfile.mkdtemp()), \
                mock.patch("cifrado_informes.iniciar_sesion", return_value=None) as ini:
            self.assertEqual(netsd._abrir_sesion_informes(), ("PEM", None))
        ini.assert_called_once()


class ClavesCreadasAntesPorConsola(unittest.TestCase):
    def test_usa_la_clave_de_la_carpeta_actual_si_no_esta_en_localappdata(self):
        import tempfile
        import cifrado_informes as ci
        with tempfile.TemporaryDirectory() as local, tempfile.TemporaryDirectory() as actual:
            antigua = os.path.join(actual, ci.ARCHIVO_PUBLICA)
            with open(antigua, "w") as f:
                f.write("x")
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": local}), \
                    mock.patch.object(ci, "_carpetas_antiguas", return_value=(actual,)):
                self.assertEqual(ci._ruta_publica(), antigua)
                self.assertEqual(ci._ruta_privada(),
                                 os.path.join(local, "DahuaAuditor", ci.ARCHIVO_PRIVADA))

    def test_la_de_localappdata_manda(self):
        import tempfile
        import cifrado_informes as ci
        with tempfile.TemporaryDirectory() as local, tempfile.TemporaryDirectory() as actual:
            for base in (actual, os.path.join(local, "DahuaAuditor")):
                os.makedirs(base, exist_ok=True)
                with open(os.path.join(base, ci.ARCHIVO_PUBLICA), "w") as f:
                    f.write("x")
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": local}), \
                    mock.patch.object(ci, "_carpetas_antiguas", return_value=(actual,)):
                self.assertEqual(ci._ruta_publica(),
                                 os.path.join(local, "DahuaAuditor", ci.ARCHIVO_PUBLICA))
