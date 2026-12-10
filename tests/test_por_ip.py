"""«Por IP» del verificador (pedido 10/12/2026): una IP pública, una de la red local o un
dominio, sin contraseña y con AUTORIZO. Todo con IPs de documentación (RFC 5737) o
privadas y la red simulada: no se conecta a nada."""
import csv
import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402
import portable  # noqa: E402
import ventana_portable as vp  # noqa: E402

AHORA = datetime(2026, 12, 10, 10, 0, 0)
PUBLICA = "203.0.113.10"   # documentación: en las pruebas se hace pasar por pública


def silencio(funcion, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return funcion(*args, **kwargs)


def autorizacion(*hosts, tipicos=False):
    return portable.autorizar_ips(list(hosts), "CLIENTE", "PEDRO", "AUTORIZO", AHORA,
                                  tipicos=tipicos)


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        for objetivo, atributo, kw in (
                (netsd, "_carpeta_reportes",
                 {"side_effect": lambda *s: os.path.join(self.dir, *s)}),
                # la autorización caduca: el reloj, en la hora de AHORA
                (portable.time, "time", {"return_value": AHORA.timestamp() + 60})):
            p = mock.patch.object(objetivo, atributo, **kw)
            p.start()
            self.addCleanup(p.stop)

    def red_simulada(self, abiertos, interceptados=(), web=None):
        """netsd._probar_puertos_ip_publica de verdad, con las conexiones simuladas:
        'abiertos' {ip: puertos}; 'interceptados', los que «responden» también en la IP
        de control (un proxy de esta red); 'web' {puerto: lo que dice la portada}."""
        web = web or {}

        def abre(ip, puerto, _t):
            if ip == netsd._IP_CONTROL:
                return puerto in interceptados
            return puerto in abiertos.get(ip, ()) or puerto in interceptados
        for atributo, kw in (("_abre_tcp", {"side_effect": abre}),
                             ("_identificar_servicio_web",
                              {"side_effect": lambda ip, p: web.get(p)}),
                             ("_identificar_servicio_binario", {"return_value": None})):
            p = mock.patch.object(netsd, atributo, **kw)
            p.start()
            self.addCleanup(p.stop)


class Objetivos(unittest.TestCase):
    def test_ip_puerto_y_dominio(self):
        objetivos, malos = portable.objetivos_ip_de_texto(
            "203.0.113.10:5004, 192.168.1.108\nCamaras.Ejemplo.org:8000 ; 203.0.113.10:5004")
        self.assertEqual(objetivos, [("203.0.113.10", 5004), ("192.168.1.108", None),
                                     ("camaras.ejemplo.org", 8000)])
        self.assertEqual(malos, [])

    def test_lo_que_no_se_entiende(self):
        objetivos, malos = portable.objetivos_ip_de_texto(
            "AB12CD34EF56 300.1.1.1 192.0.2.1:70000 0.0.0.0 224.0.0.1 255.255.255.255 x")
        self.assertEqual(objetivos, [])
        self.assertEqual(len(malos), 7)

    def test_tope(self):
        texto = " ".join(f"10.0.0.{i}" for i in range(1, 60))
        self.assertEqual(len(portable.objetivos_ip_de_texto(texto)[0]), portable.MAX_IPS)

    def test_publica_o_privada(self):
        self.assertTrue(portable.es_ip_publica("8.8.8.8"))
        for ip in ("192.168.1.20", "10.1.2.3", "172.16.0.1", "127.0.0.1", "203.0.113.10"):
            self.assertFalse(portable.es_ip_publica(ip), ip)


class Autorizacion(Base):
    def test_sin_autorizo_no_prueba_nada(self):
        for respuestas in (["192.0.2.50", "PEDRO", "", "", ""],          # Enter
                           ["192.0.2.50", "PEDRO", "", "s", "autorizo"],  # minúsculas
                           ["192.0.2.50", "", "", "", "AUTORIZO"]):      # sin técnico
            r = iter(respuestas)
            self.assertIsNone(silencio(
                portable.verificar_por_ip, lambda p: next(r),
                probar=lambda *a: self.fail("probó sin permiso")))
        self.assertEqual(os.listdir(self.dir), [])

    def test_cubre_solo_esas_ips(self):
        aut = autorizacion("192.0.2.50")
        with self.assertRaises(PermissionError):
            portable.revisar_ips([("192.0.2.50", None), ("192.0.2.51", None)], aut,
                                 probar=lambda *a: self.fail("sin permiso"))
        with self.assertRaises(PermissionError):
            portable.revisar_ip("192.0.2.50", None, None,
                                probar=lambda *a: self.fail("sin permiso"))

    def test_caduca(self):
        aut = autorizacion("192.0.2.50")
        with mock.patch.object(portable.time, "time",
                               return_value=AHORA.timestamp() + 5 * 3600):
            with self.assertRaises(PermissionError):
                portable.revisar_ip("192.0.2.50", None, aut,
                                    probar=lambda *a: self.fail("caducada"))


class IpPublica(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(portable, "es_ip_publica", side_effect=lambda ip: ip == PUBLICA)
        p.start()
        self.addCleanup(p.stop)

    def test_login_abierto_en_internet_video_telnet_y_p2p(self):
        self.red_simulada({PUBLICA: (80, 554, 23, 37777, 5004)},
                          web={80: "parece el grabador Dahua; título 'WEB'"})
        sondeos, pedidos = [], []

        def sondear(ip, puerto):
            sondeos.append((ip, puerto))
            return {"realm": "Login to AB12CD34EF56", "web": "401", "serial": "AB12CD34EF56",
                    "veredicto": "Dahua"}

        def nube(seriales):
            pedidos.append(seriales)
            return [{"sn": "AB12CD34EF56", "estado": "en_linea", "nube": "easy4ip",
                     "p2pwn": "VULNERABLE", "rtsp_sin_clave": "no", "telnet": "cerrado"}]
        r = iter([f"{PUBLICA}:5004", "PEDRO", "CLIENTE X", "s", "AUTORIZO", ""])
        filas, ruta = silencio(
            portable.verificar_por_ip, lambda p: next(r), ahora=AHORA, sondear=sondear,
            nube=nube, rtsp=lambda ip: "RTSP RESPONDE SIN PEDIR CREDENCIALES (200 OK)")
        (f,) = filas
        # El 5004 escrito se probó y, porque se pidió, los típicos de la IP pública.
        self.assertIn("5004", f["puertos"])
        self.assertTrue(f["puertos_tipicos"])
        self.assertIn("los otros", f["puertos"])
        self.assertTrue(f["puertos"].startswith("ABIERTOS DESDE INTERNET"))
        self.assertEqual(sorted(f["puertos_abiertos"]), [23, 80, 554, 5004, 37777])
        self.assertEqual(sondeos, [(PUBLICA, 5004)])   # el escrito, primero
        self.assertEqual(pedidos, [["AB12CD34EF56"]])
        self.assertEqual((f["serial"], f["p2pwn"], f["rtsp_sin_clave"], f["telnet"]),
                         ("AB12CD34EF56", "VULNERABLE", "SÍ", "ABIERTO"))
        self.assertTrue(f["alerta_internet"].startswith("LOGIN DEL EQUIPO ABIERTO EN INTERNET"))
        self.assertEqual(portable.nivel(f), portable.CRITICO)
        texto = "\n".join(portable.hallazgos(f))
        for buscado in ("LOGIN DEL EQUIPO ABIERTO", "P2P SIN CONTRASEÑA", "VIDEO SIN",
                        "TELNET"):
            self.assertIn(buscado, texto)
        self.assertEqual(vp.objetivo_de_fila(f), ("ip", PUBLICA, 37777))
        with open(ruta, encoding="utf-8-sig") as fh:
            fila = list(csv.DictReader(fh, delimiter=";"))[0]
        self.assertEqual((fila["ip"], fila["tipo_ip"], fila["numero_serie"], fila["p2pwn"]),
                         (PUBLICA, "pública", "AB12CD34EF56", "VULNERABLE"))
        self.assertEqual((fila["autorizado_por"], fila["cliente"], fila["fecha_autorizacion"]),
                         ("PEDRO", "CLIENTE X", "2026-12-10 10:00:00"))
        self.assertIn("LOGIN DEL EQUIPO ABIERTO", fila["hallazgos"])

    def test_web_solo_en_https_serie_del_certificado(self):
        """Visto real 10/12/2026: web solo en el 443, sin serie en el 401 y la serie en
        el certificado de fábrica. Antes: «Probable Dahua», sin P2P y la lista entera de
        los ~100 puertos sin respuesta."""
        self.red_simulada({PUBLICA: (443, 554, 37777)}, web={
            443: "parece el grabador Dahua; título 'WEB', servidor 'web Dahua', "
                 "certificado 'None, ZZ0A000PAJ00001'"})
        sondeos, pedidos = [], []

        def nube(seriales):
            pedidos.append(seriales)
            return []
        f = silencio(portable.revisar_ip, PUBLICA, None, autorizacion(PUBLICA, tipicos=True),
                     sondear=lambda ip, p: sondeos.append(p), nube=nube,
                     rtsp=lambda ip: "RTSP exige autenticación (401), como corresponde")
        self.assertEqual(sondeos, [443])   # también por HTTPS
        self.assertEqual(f["serial"], "ZZ0A000PAJ00001")
        self.assertEqual(f["es_dahua"], "Dahua (su web)")
        self.assertEqual(pedidos, [["ZZ0A000PAJ00001"]])
        self.assertIn("sin respuesta: los otros", f["puertos"])
        self.assertEqual(f["rtsp_sin_clave"], "no")

    def test_sondeo_por_https_en_el_443(self):
        urls = []

        def get(url, **k):
            urls.append(url)
            return mock.Mock(status_code=401, headers={
                "WWW-Authenticate": 'Digest realm="Login to ZZ0A000PAJ00001"'})
        with mock.patch.object(netsd.requests, "get", side_effect=get), \
                mock.patch.object(netsd, "_puerto_abierto", return_value=False):
            r = netsd.sondear_dahua_sin_clave(PUBLICA, 443)
        self.assertTrue(urls[0].startswith(f"https://{PUBLICA}:443/"))
        self.assertEqual(r["serial"], "ZZ0A000PAJ00001")

    def test_por_defecto_solo_los_puertos_del_equipo(self):
        """Decisión 10/12/2026: detrás del router puede haber otros aparatos del cliente; sin
        permiso para toda la IP no se prueban los ~100 típicos."""
        probados = []

        def probar(ip, puertos):
            probados.append(set(puertos))
            return f"Ningún puerto responde desde internet en {ip}"
        f = silencio(portable.revisar_ip, PUBLICA, 5004, autorizacion(PUBLICA), probar=probar,
                     sondear=lambda *a: None, nube=lambda s: [])
        self.assertEqual(probados, [set(portable.PUERTOS_POR_IP) | {5004}])
        self.assertFalse(f["puertos_tipicos"])
        self.assertIn(netsd.NOTA_SIN_TIPICOS, f["puertos"])
        # Con permiso para toda la IP, sí.
        silencio(portable.revisar_ip, PUBLICA, None, autorizacion(PUBLICA, tipicos=True),
                 probar=probar, sondear=lambda *a: None, nube=lambda s: [])
        self.assertTrue(set(netsd._PUERTOS_TIPICOS) <= probados[1])

    def test_ip_local_nunca_los_tipicos(self):
        probados = []

        def probar(ip, puertos):
            probados.append(set(puertos))
            return f"Ningún puerto responde desde internet en {ip}"
        f = silencio(portable.revisar_ip, "192.168.1.20", None,
                     autorizacion("192.168.1.20", tipicos=True), probar=probar,
                     sondear=lambda *a: None, nube=lambda s: [])
        self.assertEqual(probados, [set(portable.PUERTOS_POR_IP)])
        self.assertNotIn(netsd.NOTA_SIN_TIPICOS, f["puertos"])

    def test_el_aviso_dice_que_el_permiso_es_para_toda_la_ip(self):
        self.assertNotIn("toda esa IP", portable.aviso_ip())
        self.assertIn("toda esa IP", portable.aviso_ip(True))
        self.assertIn("puertos típicos", autorizacion(PUBLICA, tipicos=True)["texto"])
        self.assertFalse(autorizacion(PUBLICA)["tipicos"])

    def test_netsdk_en_otro_puerto(self):
        """Visto real 31/10/2026: NetSDK y web en el mismo 5004 publicado."""
        self.red_simulada({PUBLICA: (5004,)})
        f = silencio(portable.revisar_ip, PUBLICA, 5004, autorizacion(PUBLICA),
                     sondear=lambda ip, p: None, nube=lambda s: self.fail("sin serie"))
        self.assertEqual(f["puerto_netsdk"], 5004)
        self.assertEqual(vp.objetivo_de_fila(f), ("ip", PUBLICA, 5004))

    def test_proxy_de_esta_red_no_concluyente(self):
        """Visto real: Zscaler contesta en el 443 de cualquier IP."""
        self.red_simulada({}, interceptados=(443,), web={443: "Zscaler"})
        f = silencio(portable.revisar_ip, PUBLICA, None, autorizacion(PUBLICA),
                     sondear=lambda *a: self.fail("no hay web"), nube=lambda s: [])
        self.assertEqual(f["puertos_abiertos"], {})
        self.assertTrue(f["no_concluyente"])
        self.assertEqual(f["alerta_internet"], "")
        self.assertEqual(portable.nivel(f), portable.AVISO)
        self.assertIn("proxy", "\n".join(portable.hallazgos(f)))

    def test_no_responde(self):
        self.red_simulada({})
        f = silencio(portable.revisar_ip, PUBLICA, None, autorizacion(PUBLICA),
                     sondear=lambda *a: self.fail("nada abierto"), nube=lambda s: [])
        self.assertFalse(f["responde"])
        self.assertEqual(portable.nivel(f), portable.SIN_DATOS)
        self.assertIn("No responde", portable.hallazgos(f)[0])


class IpLocal(Base):
    IP = "192.168.1.20"

    def test_broadcast_da_firmware_y_cve(self):
        self.red_simulada({self.IP: (80, 37777)})
        cves = [{"cve": "CVE-2021-33044", "cvss": 9.8, "kev": True, "estado": "afectado"}]
        buscados = []

        def buscar():
            buscados.append(1)
            return [("AB12CD34EF56", {"ip_lan": self.IP, "modelo": "DH-XVR5108HS",
                                      "firmware": "4.001.0000000.0.R, Build Date: 2020-01-01",
                                      "estado_init": "Inicializado"})]
        with mock.patch.object(netsd, "vulnerabilidades_de", return_value=cves) as vul:
            filas = silencio(portable.revisar_ips, [(self.IP, None), ("192.168.1.21", None)],
                             autorizacion(self.IP, "192.168.1.21"), comprobar_nube=False,
                             buscar=buscar, sondear=lambda ip, p: None)
        self.assertEqual(buscados, [1])   # un solo broadcast para las dos
        vul.assert_called_once_with("DH-XVR5108HS", "4.001.0000000.0.R, Build Date: 2020-01-01")
        f = filas[0]
        self.assertFalse(f["ip_publica"])
        self.assertTrue(f["puertos"].startswith("Abiertos en"), f["puertos"])
        self.assertNotIn("INTERNET", f["puertos"])
        self.assertEqual(f["alerta_internet"], "")   # en la red local, lo normal
        self.assertEqual((f["serial"], f["modelo"]), ("AB12CD34EF56", "DH-XVR5108HS"))
        self.assertEqual(portable.nivel(f), portable.CRITICO)   # CVE explotada (KEV)
        self.assertEqual(vp.texto_cve(f), "1 (1 KEV)")
        self.assertEqual(portable.nivel(filas[1]), portable.SIN_DATOS)

    def test_limpio_es_verde(self):
        self.red_simulada({self.IP: (80, 37777)}, web={80: "parece el grabador Dahua"})
        f = silencio(portable.revisar_ip, self.IP, None, autorizacion(self.IP),
                     sondear=lambda ip, p: {"serial": "", "veredicto": "Dahua",
                                            "realm": "Login to x"},
                     nube=lambda s: self.fail("sin serie"))
        self.assertEqual(portable.hallazgos(f), [])
        self.assertEqual(portable.nivel(f), portable.BIEN)
        lineas = "\n".join(t for t, _e in vp.texto_detalle(f))
        self.assertIn("IP de red local", lineas)
        self.assertIn("no se ve el firmware", lineas)


class Dominio(Base):
    def test_ddns(self):
        self.red_simulada({"192.168.50.7": (37777,)})
        with mock.patch.object(portable.socket, "gethostbyname", return_value="192.168.50.7"):
            f = silencio(portable.revisar_ip, "camaras.ejemplo.org", None,
                         autorizacion("camaras.ejemplo.org"), sondear=lambda *a: None,
                         nube=lambda s: [])
        self.assertEqual((f["host"], f["ip"]), ("camaras.ejemplo.org", "192.168.50.7"))
        self.assertIn("Probable Dahua", f["es_dahua"])
        # Para la auditoría completa, el dominio (la IP de un DDNS cambia).
        self.assertEqual(vp.objetivo_de_fila(f), ("ip", "camaras.ejemplo.org", 37777))

    def test_no_se_resuelve(self):
        with mock.patch.object(portable.socket, "gethostbyname", side_effect=OSError("x")):
            (f,) = silencio(portable.revisar_ips, [("no-existe.ejemplo.org", None)],
                            autorizacion("no-existe.ejemplo.org"),
                            probar=lambda *a: self.fail("no hay IP"))
        self.assertEqual(portable.nivel(f), portable.SIN_DATOS)
        self.assertIn("no se pudo resolver", portable.hallazgos(f)[0])
        self.assertEqual(vp.valores_fila(f)[1], "no-existe.ejemplo.org")


class CsvSinFormulas(Base):
    def test_lo_que_contesta_el_equipo_no_es_formula(self):
        self.red_simulada({"192.168.1.30": (80,)})
        aut = portable.autorizar_ips(["192.168.1.30"], "=CLIENTE", "PEDRO", "AUTORIZO", AHORA)
        filas = silencio(portable.revisar_ips, [("192.168.1.30", None)], aut,
                         sondear=lambda ip, p: {"realm": '=HYPERLINK("http://x")',
                                                "veredicto": "Dahua", "serial": ""})
        ruta = silencio(portable.guardar_csv_ip, filas, aut, AHORA)
        with open(ruta, encoding="utf-8-sig") as fh:
            fila = list(csv.DictReader(fh, delimiter=";"))[0]
        self.assertEqual(fila["cliente"], "'=CLIENTE")
        for valor in fila.values():
            self.assertNotIn(valor[:1], ("=", "@"), valor)


class AuditoriaCompleta(unittest.TestCase):
    """La misma regla en la auditoría completa (decisión 10/12/2026)."""
    def _probados(self, tipicos):
        vistos = []

        def probar(ip, puertos, max_hilos=8):
            vistos.append(set(puertos))
            return f"Ningún puerto responde desde internet en {ip}"
        with mock.patch.object(netsd, "_probar_puertos_ip_publica", side_effect=probar):
            texto = silencio(netsd._probar_exposicion_publica, PUBLICA,
                             {37777: "NetSDK", 80: "HTTP"}, tipicos)
        return vistos[0], texto

    def test_sin_pedirlo_solo_los_del_equipo(self):
        puertos, texto = self._probados(False)
        self.assertEqual(puertos, {37777, 80})
        self.assertIn(netsd.NOTA_SIN_TIPICOS, texto)

    def test_pedido_con_los_tipicos(self):
        puertos, texto = self._probados(True)
        self.assertTrue(set(netsd._PUERTOS_TIPICOS) <= puertos)
        self.assertNotIn(netsd.NOTA_SIN_TIPICOS, texto)

    def test_la_nota_no_cambia_la_alerta(self):
        texto = ("ABIERTOS DESDE INTERNET en 203.0.113.10: 37777 (NetSDK) | "
                 + netsd.NOTA_SIN_TIPICOS)
        self.assertTrue(netsd._evaluar_puertos_abiertos_internet(texto).startswith(
            "LOGIN DEL EQUIPO ABIERTO EN INTERNET: 37777 (NetSDK);"))


class Menu(unittest.TestCase):
    def test_opcion_2_es_por_ip(self):
        gestor = mock.Mock()
        gestor.cargar_sdks.return_value = False
        gestor.inicializar_netclient.return_value = True
        llamadas = []
        r = iter(["2", "5", "4", "0"])
        with mock.patch.object(netsd, "DahuaNetSDKManager", return_value=gestor), \
                mock.patch.object(netsd, "_configurar_log", return_value=False), \
                mock.patch.object(portable, "verificar_por_ip",
                                  side_effect=lambda *a, **k: llamadas.append("ip")), \
                mock.patch.object(portable, "_actualizar_cve",
                                  side_effect=lambda: llamadas.append("cve")), \
                mock.patch.object(netsd, "opcion_reporte_rapido",
                                  side_effect=lambda *a: llamadas.append("completa")):
            salida = io.StringIO()
            with redirect_stdout(salida):
                portable.menu_verificacion(lambda p: next(r))
        self.assertEqual(llamadas, ["ip", "cve", "completa"])
        self.assertIn("2. Por IP o dominio", salida.getvalue())
        self.assertIn("4. Auditoría completa", salida.getvalue())


class Ventana(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(netsd.DahuaNetSDKManager, "_obtener_ip_local",
                              return_value="192.168.1.5")
        p.start()
        self.addCleanup(p.stop)
        try:
            self.v = vp.VentanaPortable(iniciar_sdk=False)
        except Exception as e:   # sin pantalla
            self.skipTest(f"Tk no disponible: {e}")
        self.v.withdraw()
        self.addCleanup(self.v.destroy)

    def test_tres_modos(self):
        for modo, marco, boton in (("ip", self.v.marco_ip, self.v.btn_ip),
                                   ("serie", self.v.marco_serie, self.v.btn_serie),
                                   ("red", self.v.marco_red, self.v.btn_red)):
            self.v.var_modo.set(modo)
            self.v._cambio_modo()
            # (la ventana está oculta: se mira si está colocado, no si se ve)
            self.assertEqual((marco.winfo_manager(), boton.winfo_manager()), ("pack", "pack"))
            otros = {self.v.marco_ip, self.v.marco_serie, self.v.marco_red} - {marco}
            self.assertEqual([m.winfo_manager() for m in otros], ["", ""], modo)

    def test_sin_autorizo_no_comprueba(self):
        self.v.txt_ips.insert("1.0", "192.0.2.50")
        self.v.var_tecnico.set("PEDRO")
        with mock.patch.object(portable, "revisar_ips",
                               side_effect=lambda *a, **k: self.fail("sin permiso")), \
                mock.patch.object(vp.messagebox, "showwarning") as aviso:
            self.v.comprobar_ip()
        self.assertEqual(aviso.call_args[0][0], "Autorización")

    def test_con_autorizo(self):
        self.v.txt_ips.insert("1.0", "192.0.2.50:8000, camaras.ejemplo.org")
        self.v.var_tecnico.set("PEDRO")
        self.v.var_autorizo.set("AUTORIZO")
        self.v.var_nube_ip.set(False)
        vistos = {}

        def revisar(objetivos, aut, comprobar_nube=True, sdk_manager=None):
            vistos.update(objetivos=objetivos, aut=aut, nube=comprobar_nube)
            self.assertFalse(aut["tipicos"])   # la casilla, desmarcada por defecto
            return [{"ip": "192.0.2.50", "origen": "ip", "responde": True, "es_dahua": "Dahua",
                     "cve_afectado": [], "cve_posible": []}]

        def trabajar(_desc, tarea, al_terminar=None):
            al_terminar(tarea())
            return True
        with mock.patch.object(portable, "revisar_ips", side_effect=revisar), \
                mock.patch.object(self.v, "_trabajar", side_effect=trabajar):
            self.v.comprobar_ip()
        self.assertEqual(vistos["objetivos"], [("192.0.2.50", 8000),
                                               ("camaras.ejemplo.org", None)])
        self.assertEqual(vistos["aut"]["objetivos"], ["192.0.2.50", "camaras.ejemplo.org"])
        self.assertFalse(vistos["nube"])
        self.assertEqual(self.v.var_autorizo.get(), "")   # la próxima, otra vez AUTORIZO
        self.assertEqual(len(self.v.filas), 1)
        self.assertTrue(self.v.ultima_ruta.endswith(".csv"))


if __name__ == "__main__":
    unittest.main()
