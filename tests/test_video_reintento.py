"""Video sin contraseña por el túnel P2P: si no contesta (ni video ni 401) se repite
una vez (pedido 11/12/2026: visto real, el túnel abrió pero el RTSP no contestó en
10 s; por la mañana el mismo equipo dio 401). Datos inventados."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

SERIAL = "9Z00000PAZ00003"
VIDEO = "RTSP RESPONDE SIN PEDIR CREDENCIALES (puerto 554)"
PIDE = "RTSP pide usuario y contraseña (401)"


class Reintento(unittest.TestCase):
    def _con(self, rtsp):
        llamadas = []

        def por_tunel(exe, serial, perfil, puerto, accion, espera=30.0, **kw):
            llamadas.append(puerto)
            if puerto == 23:
                return "cerrado"
            return rtsp[sum(1 for p in llamadas if p != 23) - 1]
        with mock.patch.object(netsd, "_por_tunel_sin_clave", side_effect=por_tunel), \
                mock.patch.object(netsd.time, "sleep") as pausa:
            r = netsd._servicios_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 554)
        return r, [p for p in llamadas if p != 23], pausa

    def test_sin_respuesta_y_luego_401(self):
        r, rtsp, pausa = self._con([None, PIDE])
        self.assertEqual((r["rtsp"], rtsp), (PIDE, [554, 554]))
        pausa.assert_called_once_with(netsd._PAUSA_REINTENTO_P2P)

    def test_dos_veces_sin_respuesta(self):
        r, rtsp, _p = self._con(["RTSP: timed out", None])
        self.assertEqual((r["rtsp"], len(rtsp)), (None, 2))

    def test_video_o_401_no_se_repiten(self):
        for texto in (VIDEO, PIDE):
            r, rtsp, pausa = self._con([texto])
            self.assertEqual((r["rtsp"], len(rtsp)), (texto, 1))
            pausa.assert_not_called()

    def test_telnet_sin_respuesta_se_repite_una_vez(self):
        respuestas = {23: [None, "ABIERTO"]}
        llamadas = []

        def por_tunel(exe, serial, perfil, puerto, accion, espera=30.0, **kw):
            llamadas.append(puerto)
            return respuestas[23].pop(0) if puerto == 23 else PIDE
        with mock.patch.object(netsd, "_por_tunel_sin_clave", side_effect=por_tunel), \
                mock.patch.object(netsd.time, "sleep") as pausa:
            r = netsd._servicios_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 554)
        self.assertEqual((r["telnet"], llamadas), ("ABIERTO", [554, 23, 23]))
        pausa.assert_called_once_with(netsd._PAUSA_REINTENTO_P2P)

    def test_telnet_cerrado_no_se_repite(self):
        llamadas = []

        def por_tunel(exe, serial, perfil, puerto, accion, espera=30.0, **kw):
            llamadas.append(puerto)
            return "cerrado" if puerto == 23 else PIDE
        with mock.patch.object(netsd, "_por_tunel_sin_clave", side_effect=por_tunel), \
                mock.patch.object(netsd.time, "sleep") as pausa:
            r = netsd._servicios_sin_clave("dh-fwd.exe", SERIAL, "smartpss", 554)
        self.assertEqual((r["telnet"], llamadas), ("cerrado", [554, 23]))
        pausa.assert_not_called()

    def test_veredicto(self):
        self.assertTrue(netsd._rtsp_con_veredicto(VIDEO))
        self.assertTrue(netsd._rtsp_con_veredicto(PIDE))
        self.assertFalse(netsd._rtsp_con_veredicto(None))
        self.assertFalse(netsd._rtsp_con_veredicto("Error: timed out"))


if __name__ == "__main__":
    unittest.main()
