"""La IP pública de la red desde la que se comprueba (pedido 11/12/2026): desde la red
local, «🌐 Revisar su IP pública» probaba la del propio router desde dentro, y el router
contesta él mismo (NAT loopback): no es lo que ve Internet. Se avisa antes y el resultado
sale como no fiable. IPs de documentación (RFC 5737), nada real."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402
import portable  # noqa: E402
import ventana_portable as vp  # noqa: E402

PROPIA, OTRA, LOCAL = "198.51.100.40", "203.0.113.10", "192.168.1.108"
SERIAL = "9Z00000PAZ00005"


def es_publica(ip):
    return not ip.startswith("192.168.")


class Deteccion(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(portable, "es_ip_publica", side_effect=es_publica),
                  mock.patch.object(portable, "resolver_host", side_effect=lambda h: h)):
            p.start()
            self.addCleanup(p.stop)

    def test_solo_la_de_esta_red(self):
        with mock.patch.object(portable, "ip_publica_de_esta_red", return_value=PROPIA):
            self.assertEqual(portable.ips_de_esta_red([PROPIA, OTRA, LOCAL]), [PROPIA])

    def test_con_solo_ips_locales_no_pregunta_la_del_pc(self):
        with mock.patch.object(portable, "ip_publica_de_esta_red") as propia:
            self.assertEqual(portable.ips_de_esta_red([LOCAL]), [])
        propia.assert_not_called()

    def test_sin_saber_la_del_pc_no_avisa(self):
        with mock.patch.object(portable, "ip_publica_de_esta_red", return_value=None):
            self.assertEqual(portable.ips_de_esta_red([PROPIA]), [])

    def test_el_texto(self):
        t = portable.texto_ip_de_esta_red([PROPIA])
        self.assertTrue(t.startswith(PROPIA))
        self.assertIn("otra conexión", t)


class EnElResultado(unittest.TestCase):
    def _revisar(self, propia):
        aut = {"objetivos": [PROPIA], "tecnico": "T", "fecha": "x", "tipicos": False}
        with mock.patch.object(portable, "es_ip_publica", return_value=True), \
                mock.patch.object(portable, "resolver_host", side_effect=lambda h: h), \
                mock.patch.object(portable, "comprobar_autorizacion_ip"), \
                mock.patch.object(portable, "ip_publica_de_esta_red", return_value=propia), \
                mock.patch("builtins.print"):
            return portable.revisar_ip(PROPIA, None, aut, comprobar_nube=False,
                                       probar=lambda ip, puertos: "", sondear=lambda ip, p: None)

    def test_marca_no_fiable(self):
        fila = self._revisar(PROPIA)
        self.assertTrue(fila["ip_de_esta_red"])
        h = portable.hallazgos(fila)
        self.assertTrue(h[0].startswith("Resultado NO FIABLE (no es un fallo del equipo)"))
        self.assertIn("desde dentro de casa", h[0])      # el porqué, en palabras llanas
        detalle = [t for t, _e in vp.texto_detalle(fila)]
        self.assertTrue(detalle[1].startswith("IP pública de la red de este PC: desde aquí NO"))
        fila["responde"] = True
        self.assertEqual(portable.nivel(fila), portable.AVISO)

    def test_otra_ip_como_siempre(self):
        fila = self._revisar(OTRA)
        self.assertFalse(fila["ip_de_esta_red"])
        self.assertFalse(any("NO FIABLE" in h for h in portable.hallazgos(fila)))

    def test_consola_pregunta_antes(self):
        respuestas = iter([PROPIA, "n"])
        with mock.patch.object(portable, "ips_de_esta_red", return_value=[PROPIA]), \
                mock.patch.object(portable, "revisar_ips") as revisar, \
                mock.patch("builtins.print"):
            self.assertIsNone(portable.verificar_por_ip(lambda _t: next(respuestas)))
        revisar.assert_not_called()


class EnLaVentana(unittest.TestCase):
    def setUp(self):
        with mock.patch.object(netsd.DahuaNetSDKManager, "_obtener_ip_local",
                               return_value="192.168.1.5"):
            try:
                self.v = vp.VentanaPortable(iniciar_sdk=False)
            except Exception as e:   # sin pantalla
                self.skipTest(f"Tk no disponible: {e}")
        self.v.withdraw()
        self.addCleanup(self.v.destroy)
        fila = portable.fila_de_serial({"sn": SERIAL, "estado": "en_linea", "nube": "easy4ip",
                                        "p2pwn": "no vulnerable", "ip_publica": PROPIA})
        self.v.mostrar_filas([fila], "x.csv")
        self.v.tabla.selection_set(self.v.tabla.get_children()[0])
        self.v._mostrar_detalle()

    def test_boton_con_su_nombre(self):
        self.assertIn("IP pública", str(self.v.btn_revisar_ip.cget("text")))

    def test_ip_de_esta_red_avisa(self):
        with mock.patch.object(portable, "ips_de_esta_red", return_value=[PROPIA]), \
                mock.patch.object(vp.messagebox, "showwarning") as aviso, \
                mock.patch.object(vp.messagebox, "showinfo") as info:
            self.v.revisar_ip_de_fila()
        aviso.assert_called_once()
        self.assertIn("otra conexión", aviso.call_args.args[1])
        info.assert_not_called()
        self.assertEqual(self.v.txt_ips.get("1.0", "end").strip(), PROPIA)

    def test_otra_ip_informa(self):
        with mock.patch.object(portable, "ips_de_esta_red", return_value=[]), \
                mock.patch.object(vp.messagebox, "showwarning") as aviso, \
                mock.patch.object(vp.messagebox, "showinfo") as info:
            self.v.revisar_ip_de_fila()
        aviso.assert_not_called()
        self.assertIn("no su IP de la red local", info.call_args.args[1])

    def test_por_ip_pregunta_y_no_sigue(self):
        self.v.var_modo.set("ip")
        self.v._cambio_modo()
        self.v.txt_ips.insert("1.0", PROPIA)
        self.v.var_tecnico.set("TECNICO")
        with mock.patch.object(portable, "ips_de_esta_red", return_value=[PROPIA]), \
                mock.patch.object(vp.messagebox, "askyesno", return_value=False) as pregunta, \
                mock.patch.object(portable, "autorizar_ips") as autorizar:
            self.v.comprobar_ip()
        pregunta.assert_called_once()
        autorizar.assert_not_called()


if __name__ == "__main__":
    unittest.main()
