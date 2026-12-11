"""Por número de serie, la IP pública del equipo (pedido 11/12/2026): dh-fwd -d la
escribe en el dh-fwd.log de su carpeta de trabajo ('(PubAddr' o 'locked
deviceRemote endpoint'); cada túnel usa su propia carpeta para no mezclar equipos.
En la ventana, «🌐 Revisar esta IP» la pasa a «Por IP» pidiendo AUTORIZO otra vez.
IPs de documentación (RFC 5737), nada real."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402
import portable  # noqa: E402
import ventana_portable as vp  # noqa: E402

SERIAL = "9Z00000PAZ00002"
LOG_DHFWD = ("[phase 5] NAT punch\n"
             ":63057 >>> 192.168.7.20:52208 (LocalAddr)\n"
             ":63057 >>> 198.51.100.23:52208 (PubAddr, peerValueT=0)\n")


class Proceso:
    """Un dh-fwd falso: escribe su dh-fwd.log en la carpeta de trabajo y 'escucha'."""
    lanzados = []

    def __init__(self, cmd, stdin=None, stdout=None, stderr=None, env=None, creationflags=0,
                 cwd=None):
        Proceso.lanzados.append((cmd, cwd))
        with open(os.path.join(cwd, "dh-fwd.log"), "w") as f:
            f.write(LOG_DHFWD)
        stdout.write("Listening on 127.0.0.1\n")
        stdout.flush()

    def poll(self):
        return None


class EnElTunel(unittest.TestCase):
    def setUp(self):
        Proceso.lanzados = []
        self.trabajo = os.path.join(os.environ.get("TEMP", "."), f"prueba_ip_{os.getpid()}")
        os.makedirs(self.trabajo, exist_ok=True)
        self.addCleanup(lambda: __import__("shutil").rmtree(self.trabajo, True))
        for p in (mock.patch.object(netsd.subprocess, "Popen", Proceso),
                  mock.patch.object(netsd, "_matar"),
                  mock.patch.object(netsd, "_carpeta_trabajo_dhfwd", return_value=self.trabajo),
                  # las IP de documentación no son «globales»: aquí se toman por públicas
                  mock.patch.object(netsd, "_ip_es_publica", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def test_lee_la_ip_de_su_propia_carpeta_y_la_borra(self):
        ip = {}
        r = netsd._por_tunel_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 80, lambda p: "ok",
                                       espera=5, ip_publica=ip)
        self.assertEqual(r, "ok")
        self.assertEqual(ip, {"ip": "198.51.100.23", "confirmada": False})
        cmd, cwd = Proceso.lanzados[0]
        self.assertIn("-d", cmd)
        self.assertNotEqual(os.path.normcase(cwd), os.path.normcase(self.trabajo))
        self.assertFalse(os.path.exists(cwd))     # la carpeta propia se borra al acabar

    def test_sin_pedir_ip_no_depura_ni_cambia_de_carpeta(self):
        netsd._por_tunel_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 80, lambda p: "ok", espera=5)
        cmd, cwd = Proceso.lanzados[0]
        self.assertNotIn("-d", cmd)
        self.assertEqual(cwd, self.trabajo)


class EnLaFilaYLaVentana(unittest.TestCase):
    def _fila(self):
        return portable.fila_de_serial({"sn": SERIAL, "estado": "en_linea", "nube": "easy4ip",
                                        "p2pwn": "VULNERABLE", "ip_publica": "198.51.100.23"})

    def test_fila_columna_y_detalle(self):
        f = self._fila()
        self.assertEqual(f["ip_publica_p2p"], "198.51.100.23")
        self.assertEqual(f["ip"], "")                 # la auditoría completa sigue por serie
        self.assertEqual(vp.valores_fila(f)[1], "198.51.100.23")
        self.assertIn("198.51.100.23", " ".join(t for t, _e in vp.texto_detalle(f)))
        self.assertEqual(vp.ip_para_revisar(f), "198.51.100.23")
        self.assertIsNone(vp.ip_para_revisar(dict(f, origen="ip")))
        self.assertIsNone(vp.ip_para_revisar(None))

    def test_boton_pasa_la_ip_a_por_ip_sin_autorizo(self):
        with mock.patch.object(netsd.DahuaNetSDKManager, "_obtener_ip_local",
                               return_value="192.168.1.5"):
            try:
                v = vp.VentanaPortable(iniciar_sdk=False)
            except Exception as e:   # sin pantalla
                self.skipTest(f"Tk no disponible: {e}")
        v.withdraw()
        self.addCleanup(v.destroy)
        v.var_autorizo.set("AUTORIZO")
        v.mostrar_filas([self._fila()], "x.csv")
        v.tabla.selection_set(v.tabla.get_children()[0])
        v._mostrar_detalle()
        self.assertEqual(str(v.btn_revisar_ip.cget("state")), "normal")
        with mock.patch.object(vp.messagebox, "showinfo") as aviso:
            v.revisar_ip_de_fila()
        aviso.assert_called_once()
        self.assertEqual(v.var_modo.get(), "ip")
        self.assertEqual(v.txt_ips.get("1.0", "end").strip(), "198.51.100.23")
        self.assertEqual(v.var_autorizo.get(), "")     # AUTORIZO otra vez, para esa IP


if __name__ == "__main__":
    unittest.main()
