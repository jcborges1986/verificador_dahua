"""p2pwn: «Listening on» de dh-fwd no basta para dar VULNERABLE (visto real
11/12/2026: si el equipo no contesta al p2p-channel, dh-fwd sigue igual por
relay). Solo es VULNERABLE si por el túnel sin contraseña contesta su web o su
RTSP; si no contesta nada, sin veredicto (None)."""
import os
import socket
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

SERIAL = "ABC0000000TEST"   # inventado
PUERTOS = {"httpport": 80, "rtspport": 554, "privport": 37777}


class _ProcesoFalso:
    """Hace de dh-fwd: escribe 'salida' en el log que le pasan como stdout."""
    def __init__(self, cmd, stdout=None, **_kw):
        self.cmd = cmd
        stdout.write(_ProcesoFalso.salida)
        stdout.flush()

    def poll(self):
        return None


def _probar(salida, contesta):
    _ProcesoFalso.salida = salida
    with mock.patch.object(netsd.subprocess, "Popen", _ProcesoFalso), \
            mock.patch.object(netsd, "_matar"), \
            mock.patch.object(netsd, "_carpeta_trabajo_dhfwd", return_value=None), \
            mock.patch.object(netsd, "_ESPERA_DATOS_TUNEL", 0.5), \
            mock.patch.object(netsd, "_PAUSA_REINTENTO_P2P", 0), \
            mock.patch.object(netsd.time, "sleep"), \
            mock.patch.object(netsd, "_contesta_por_tunel", side_effect=contesta) as c, \
            mock.patch.object(netsd, "_puertos_web_nube") as nube:
        res = netsd._p2p_acepta_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 37777,
                                          espera=0.5, puertos=PUERTOS)
    nube.assert_not_called()
    return res, c


class Veredicto(unittest.TestCase):
    def test_escucha_y_contesta_la_web_es_vulnerable(self):
        res, _c = _probar("Listening on :50001\n", lambda pl, proto: proto == "http")
        self.assertTrue(res.startswith("SÍ"), res)
        self.assertIn("su web", res)

    def test_contesta_solo_el_rtsp_tambien_es_vulnerable(self):
        res, _c = _probar("Listening on :50001\n", lambda pl, proto: proto == "rtsp")
        self.assertTrue(res.startswith("SÍ"), res)
        self.assertIn("RTSP", res)

    def test_escucha_pero_no_pasan_datos_es_sin_veredicto(self):
        res, c = _probar("STUN punch failed! Using relay path\nListening on :50001\n",
                         lambda pl, proto: False)
        self.assertIsNone(res)
        self.assertTrue(c.called)

    def test_rechazo_403(self):
        res, c = _probar("Tunnel failed: device authentication failed: check credentials "
                         "or salt (code=403 Forbidden)\n", lambda pl, proto: True)
        self.assertTrue(res.startswith("No"), res)
        c.assert_not_called()

    def test_403_dentro_de_un_puerto_no_es_rechazo(self):
        res, _c = _probar("Connecting to ABC0000000TEST:40312\nListening on :54030\n",
                          lambda pl, proto: proto == "http")
        self.assertTrue(res.startswith("SÍ"), res)

    def test_reenvia_los_tres_puertos(self):
        capturado = {}

        class P(_ProcesoFalso):
            def __init__(self, cmd, **kw):
                capturado["cmd"] = cmd
                super().__init__(cmd, **kw)
        _ProcesoFalso.salida = "Listening on :1\n"
        with mock.patch.object(netsd.subprocess, "Popen", P), \
                mock.patch.object(netsd, "_matar"), \
                mock.patch.object(netsd, "_carpeta_trabajo_dhfwd", return_value=None), \
                mock.patch.object(netsd.time, "sleep"), \
                mock.patch.object(netsd, "_contesta_por_tunel", return_value=True):
            netsd._p2p_acepta_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 37777,
                                        espera=0.5, puertos={"httpport": 8080, "rtspport": 554})
        cmd = capturado["cmd"]
        self.assertIn("--type", cmd)
        self.assertEqual(cmd[cmd.index("--type") + 1], "0")
        remotos = cmd[cmd.index("--port") + 1].split(":")[1]
        self.assertEqual(remotos, "37777,8080,554")


class Reintento(unittest.TestCase):
    """Sin veredicto se repite una vez (pedido 11/12/2026); SÍ o No, no."""
    def _con(self, resultados):
        llamadas = []

        def una_vez(*a, **k):
            llamadas.append(a)
            return resultados[len(llamadas) - 1]
        with mock.patch.object(netsd, "_p2p_acepta_sin_clave_una_vez", side_effect=una_vez), \
                mock.patch.object(netsd.time, "sleep") as pausa, \
                mock.patch.object(netsd, "_puertos_web_nube", return_value=PUERTOS) as nube:
            r = netsd._p2p_acepta_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 37777)
        nube.assert_called_once_with(SERIAL)   # los puertos se piden una vez, no por intento
        return r, len(llamadas), pausa

    def test_sin_veredicto_y_luego_si(self):
        r, n, pausa = self._con([None, "SÍ: contestó su web"])
        self.assertEqual((r, n), ("SÍ: contestó su web", 2))
        pausa.assert_called_once_with(netsd._PAUSA_REINTENTO_P2P)

    def test_dos_veces_sin_veredicto(self):
        r, n, _p = self._con([None, None])
        self.assertEqual((r, n), (None, 2))

    def test_si_o_no_no_se_repiten(self):
        for primero in ("SÍ: x", "No: el equipo exige su contraseña"):
            r, n, pausa = self._con([primero])
            self.assertEqual((r, n), (primero, 1))
            pausa.assert_not_called()


class Contesta(unittest.TestCase):
    """_contesta_por_tunel contra un servidor local."""
    def _servidor(self, respuesta):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def atender():
            con, _ = srv.accept()
            with con:
                con.recv(256)
                if respuesta:
                    con.sendall(respuesta)
        threading.Thread(target=atender, daemon=True).start()
        self.addCleanup(srv.close)
        return srv.getsockname()[1]

    def test_http(self):
        p = self._servidor(b"HTTP/1.1 200 OK\r\n\r\n")
        self.assertTrue(netsd._contesta_por_tunel(p, "http", espera=2))

    def test_rtsp_401(self):
        p = self._servidor(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n\r\n")
        self.assertTrue(netsd._contesta_por_tunel(p, "rtsp", espera=2))

    def test_cierra_sin_datos(self):
        p = self._servidor(b"")
        self.assertFalse(netsd._contesta_por_tunel(p, "http", espera=2))

    def test_nadie_escucha(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        self.assertFalse(netsd._contesta_por_tunel(p, "http", espera=1))


if __name__ == "__main__":
    unittest.main()
