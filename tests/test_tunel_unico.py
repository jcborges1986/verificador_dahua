"""Un solo túnel por equipo y el historial de la prueba P2P (pedido 11/12/2026).

Visto real: con unas diez pruebas seguidas (4-6 túneles por equipo cada una), cuatro
equipos de dos redes contestaron «exige contraseña» (403) en el mismo segundo, dos de
ellos VULNERABLES con datos toda la tarde. Ahora:
- el video, el Telnet, la web y la IP pública van por el mismo túnel de la prueba P2P;
- un equipo que dio VULNERABLE hace poco y ahora da 403 sigue VULNERABLE con aviso;
- se avisa antes de probar otra vez lo que ya se probó varias veces hace poco.
Números de serie inventados e IPs de documentación (RFC 5737)."""
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402
import portable  # noqa: E402

SERIAL = "9Z00000PAZ00003"
OTRO = "9Z00000PAZ00004"
PIDE = "pide credenciales (401)"
LOG_DHFWD = ":63057 >>> 198.51.100.23:52208 (PubAddr, peerValueT=0)\n"
AHORA = 1_800_000_000.0


class Proceso:
    """dh-fwd falso: escribe su dh-fwd.log y 'escucha'."""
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


class TunelUnico(unittest.TestCase):
    def setUp(self):
        Proceso.lanzados = []
        self.trabajo = tempfile.mkdtemp(prefix="prueba_tunel_")
        self.addCleanup(shutil.rmtree, self.trabajo, True)
        for p in (mock.patch.object(netsd.subprocess, "Popen", Proceso),
                  mock.patch.object(netsd, "_matar"),
                  mock.patch.object(netsd, "_carpeta_trabajo_dhfwd", return_value=self.trabajo),
                  mock.patch.object(netsd, "_ip_es_publica", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    def _probar(self, extra):
        puertos = {"httpport": 8081, "rtspport": 554}
        hechas = []

        def en_tunel(serial, local_de, puertos_, extra_):
            hechas.append(sorted(local_de))
            extra_.update(rtsp=PIDE, telnet="cerrado", web={"modelo": "IPC-X"})
        with mock.patch.object(netsd, "_contesta_por_tunel", return_value=True), \
                mock.patch.object(netsd, "_pruebas_en_el_tunel", side_effect=en_tunel):
            v = netsd._p2p_acepta_sin_clave_una_vez("dh-fwd.exe", SERIAL, "smartpss", 37777,
                                                    espera=5, puertos=puertos, extra=extra)
        return v, hechas

    def test_con_extra_un_solo_tunel_con_todos_los_puertos(self):
        extra = {}
        v, hechas = self._probar(extra)
        self.assertTrue(v.startswith("SÍ"))
        self.assertEqual(len(Proceso.lanzados), 1)
        cmd, cwd = Proceso.lanzados[0]
        remotos = cmd[cmd.index("--port") + 1].split(":")[1].split(",")
        self.assertEqual(remotos, ["37777", "8081", "554", "23"])
        self.assertIn("-d", cmd)
        self.assertEqual(hechas, [[23, 554, 8081, 37777]])
        self.assertEqual(extra["ip_publica"], "198.51.100.23")
        self.assertEqual((extra["rtsp"], extra["telnet"]), (PIDE, "cerrado"))
        self.assertFalse(os.path.exists(cwd))  # su carpeta propia se borra

    def test_sin_extra_como_antes(self):
        v, hechas = self._probar(None)
        self.assertTrue(v.startswith("SÍ"))
        cmd, cwd = Proceso.lanzados[0]
        self.assertEqual(cmd[cmd.index("--port") + 1].split(":")[1], "37777,8081,554")
        self.assertNotIn("-d", cmd)
        self.assertEqual((hechas, cwd), ([], self.trabajo))


class PruebasEnElTunel(unittest.TestCase):
    def test_repite_una_vez_lo_que_no_contesta(self):
        local_de = {554: 50001, 8081: 50002, 23: 50003}
        rtsp = mock.Mock(side_effect=[None, PIDE])
        telnet = mock.Mock(side_effect=[None, "ABIERTO"])
        web = mock.Mock(return_value={"modelo": "IPC-X"})
        extra = {}
        with mock.patch.object(netsd, "_verificar_rtsp_sin_auth", rtsp), \
                mock.patch.object(netsd, "_telnet_responde", telnet), \
                mock.patch.object(netsd, "_datos_web_sin_clave", web), \
                mock.patch.object(netsd.time, "sleep"):
            netsd._pruebas_en_el_tunel(SERIAL, local_de, {"httpport": 8081, "rtspport": 554},
                                       extra)
        self.assertEqual(extra, {"rtsp": PIDE, "telnet": "ABIERTO", "web": {"modelo": "IPC-X"}})
        self.assertEqual(rtsp.call_args_list[0].args[:2], ("127.0.0.1", 50001))
        telnet.assert_called_with(50003)
        web.assert_called_once_with(50002)


class EnLaComprobacion(unittest.TestCase):
    def test_lo_saca_todo_del_tunel_de_la_prueba(self):
        nube = {"sn": SERIAL, "estado": "en_linea", "detalle": "", "version": "",
                "puertos": {"httpport": 8081, "rtspport": 554, "privport": 37777}}

        def prueba(exe, serial, perfil, puerto, puertos=None, extra=None, **kw):
            extra.update(rtsp=PIDE, telnet="cerrado", ip_publica="198.51.100.23",
                         web={"modelo": "IPC-X", "firmware": "1.0"})
            return "SÍ: web"
        with mock.patch.object(netsd, "estado_nube_p2p", return_value=dict(nube)), \
                mock.patch.object(netsd, "_ruta_dhfwd", return_value="dh-fwd.exe"), \
                mock.patch.object(netsd, "_p2p_acepta_sin_clave", side_effect=prueba), \
                mock.patch.object(netsd, "_servicios_sin_clave") as servicios, \
                mock.patch.object(netsd, "_por_tunel_sin_clave") as otro_tunel, \
                mock.patch("builtins.print"):
            r = netsd.comprobar_seriales_nube([SERIAL])[0]
        servicios.assert_not_called()
        otro_tunel.assert_not_called()
        self.assertEqual((r["p2pwn"], r["rtsp_sin_clave"], r["telnet"], r["ip_publica"],
                          r["modelo"], r["firmware"]),
                         ("VULNERABLE", "no", "cerrado", "198.51.100.23", "IPC-X", "1.0"))


class Historial(unittest.TestCase):
    def _aplicar(self, veredicto, ahora, seguidas=None, sn=SERIAL):
        r = {"sn": sn, "p2pwn": veredicto}
        netsd._aplicar_historial_p2p([r], seguidas, ahora=ahora)
        return r

    def test_403_tras_vulnerable_sigue_vulnerable_con_aviso(self):
        self._aplicar("VULNERABLE", AHORA)
        r = self._aplicar("no vulnerable", AHORA + 600)
        self.assertEqual(r["p2pwn"], "VULNERABLE")
        self.assertIn("exige contraseña", r["p2pwn_aviso"])
        self.assertIn("repetir más tarde", r["p2pwn_aviso"])

    def test_pasada_una_semana_vale_el_no(self):
        self._aplicar("VULNERABLE", AHORA)
        r = self._aplicar("no vulnerable", AHORA + 8 * 86400)
        self.assertEqual(r["p2pwn"], "no vulnerable")
        self.assertNotIn("p2pwn_aviso", r)

    def test_sin_veredicto_recuerda_que_lo_fue(self):
        self._aplicar("VULNERABLE", AHORA)
        r = self._aplicar("sin veredicto", AHORA + 60)
        self.assertEqual(r["p2pwn"], "sin veredicto")
        self.assertIn("VULNERABLE", r["p2pwn_aviso"])

    def test_nunca_vulnerable_no_cambia(self):
        for n in range(3):
            r = self._aplicar("no vulnerable", AHORA + n)
        self.assertEqual(r["p2pwn"], "no vulnerable")
        self.assertNotIn("p2pwn_aviso", r)

    def test_no_tras_pruebas_seguidas_avisa(self):
        r = self._aplicar("no vulnerable", AHORA, seguidas={SERIAL: 3})
        self.assertEqual(r["p2pwn"], "no vulnerable")
        self.assertIn("Probado 3 veces", r["p2pwn_aviso"])

    def test_cuenta_las_pruebas_recientes(self):
        for n in range(3):
            self._aplicar("no vulnerable", AHORA + n * 60)
        self._aplicar("no vulnerable", AHORA - 3600, sn=OTRO)
        self.assertEqual(netsd.pruebas_p2p_recientes([SERIAL, OTRO], ahora=AHORA + 300),
                         {SERIAL: 3})

    def test_olvida_lo_viejo(self):
        self._aplicar("no vulnerable", AHORA, sn=OTRO)
        self._aplicar("VULNERABLE", AHORA + 2 * 86400)
        with open(netsd._ruta_historial_p2p(), encoding="utf-8") as f:
            self.assertEqual(list(json.load(f)), [SERIAL])

    def test_historial_roto_no_falla(self):
        with open(netsd._ruta_historial_p2p(), "w", encoding="utf-8") as f:
            f.write("{roto")
        self.assertEqual(self._aplicar("no vulnerable", AHORA)["p2pwn"], "no vulnerable")


class EnElPortable(unittest.TestCase):
    def test_aviso_antes_de_probar(self):
        with mock.patch.object(netsd, "pruebas_p2p_recientes", return_value={SERIAL: 2}):
            self.assertIn(f"{SERIAL} (2 veces)", portable.aviso_pruebas_seguidas([SERIAL]))
        with mock.patch.object(netsd, "pruebas_p2p_recientes", return_value={SERIAL: 1}):
            self.assertEqual(portable.aviso_pruebas_seguidas([SERIAL]), "")

    def test_el_aviso_va_a_los_hallazgos(self):
        fila = portable.fila_de_serial({"sn": SERIAL, "estado": "en_linea",
                                        "p2pwn": "VULNERABLE", "p2pwn_aviso": "AVISO X"})
        self.assertIn("AVISO X", portable.hallazgos(fila))

    def test_consola_pregunta_antes_de_repetir(self):
        respuestas = iter([SERIAL, "TECNICO", "", "AUTORIZO", "n"])
        with mock.patch.object(portable, "aviso_pruebas_seguidas", return_value="ya probado"), \
                mock.patch.object(portable, "comprobar_seriales_autorizados") as comprobar, \
                mock.patch("builtins.print"):
            self.assertIsNone(portable.verificar_seriales(lambda _t: next(respuestas)))
        comprobar.assert_not_called()


if __name__ == "__main__":
    unittest.main()
