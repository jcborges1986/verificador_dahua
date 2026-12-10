"""Los ~100 puertos típicos de la IP pública (decisiones 10/12/2026): en la auditoría
completa, sí por defecto; sin ellos, en la IP pública solo los puertos del propio equipo."""
import io
import os
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

PUBLICA = "203.0.113.10"   # documentación (RFC 5737)


def silencio(funcion, *args, **kwargs):
    with redirect_stdout(io.StringIO()):
        return funcion(*args, **kwargs)


class Exposicion(unittest.TestCase):
    def _probados(self, tipicos):
        vistos = []

        def probar(ip, puertos, max_hilos=8):
            vistos.append(set(puertos))
            return f"Ningún puerto responde desde internet en {ip}"
        with mock.patch.object(netsd, "_probar_puertos_ip_publica", side_effect=probar):
            texto = silencio(netsd._probar_exposicion_publica, PUBLICA,
                             {37777: "NetSDK", 80: "HTTP"}, tipicos)
        return vistos[0], texto

    def test_por_defecto_solo_los_del_equipo(self):
        vistos = []
        with mock.patch.object(netsd, "_probar_puertos_ip_publica",
                               side_effect=lambda ip, p, max_hilos=8: vistos.append(set(p))
                               or "Ningún puerto responde desde internet en x"):
            texto = silencio(netsd._probar_exposicion_publica, PUBLICA, {37777: "NetSDK"})
        self.assertEqual(vistos, [{37777}])
        self.assertIn(netsd.NOTA_SIN_TIPICOS, texto)

    def test_pedido_con_los_tipicos(self):
        puertos, texto = self._probados(True)
        self.assertTrue(set(netsd._PUERTOS_TIPICOS) <= puertos)
        self.assertNotIn(netsd.NOTA_SIN_TIPICOS, texto)

    def test_la_nota_no_cambia_la_alerta(self):
        texto = f"ABIERTOS DESDE INTERNET en {PUBLICA}: 37777 (NetSDK) | {netsd.NOTA_SIN_TIPICOS}"
        self.assertTrue(netsd._evaluar_puertos_abiertos_internet(texto).startswith(
            "LOGIN DEL EQUIPO ABIERTO EN INTERNET: 37777 (NetSDK);"))


class RevisionSoloDelEquipo(unittest.TestCase):
    """Sin los típicos, en la IP pública solo los puertos que son del propio Dahua."""
    def test_riesgo_solo_los_del_equipo(self):
        vistos = []
        def conectar(destino, timeout=None):
            vistos.append(destino[1])
            raise OSError("cerrado")
        with mock.patch.object(netsd.socket, "create_connection", side_effect=conectar):
            silencio(netsd._escanear_puertos_riesgo, PUBLICA,
                     solo=netsd._PUERTOS_DE_RIESGO_DEL_EQUIPO)
        self.assertTrue(vistos)
        self.assertTrue(set(vistos) <= set(netsd._PUERTOS_DE_RIESGO_DEL_EQUIPO))

    def test_web_solo_los_del_equipo(self):
        vistos = []
        with mock.patch.object(netsd, "_abre_tcp",
                               side_effect=lambda ip, p, t=1.5: vistos.append(p) or False):
            netsd._detectar_web_local(PUBLICA, puertos=netsd._PUERTOS_WEB_DEL_EQUIPO)
        self.assertEqual(sorted(vistos), sorted(netsd._PUERTOS_WEB_DEL_EQUIPO))


class VentanaAlFrente(unittest.TestCase):
    """Al abrir: maximizada y delante (se abría detrás y pequeña, 10/12/2026)."""
    def test_maximizada_delante_y_sin_quedarse_encima(self):
        import ventana_portable
        v = mock.Mock()
        ventana_portable.al_frente(v)
        v.state.assert_called_with("zoomed")
        v.lift.assert_called()
        v.attributes.assert_called_with("-topmost", True)
        quitar = v.after.call_args[0][1]
        quitar()
        v.attributes.assert_called_with("-topmost", False)


if __name__ == "__main__":
    unittest.main()
