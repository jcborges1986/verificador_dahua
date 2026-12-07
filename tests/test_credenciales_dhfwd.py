"""Contraseña rechazada por dh-fwd (visto real 07/12/2026): «Tunnel failed: device
authentication failed: check credentials or salt (code=403 Forbidden)». Antes no se
reconocía y se seguía con la otra nube, el túnel heredado directo/relay y el login
antiguo: casi un minuto para acabar en «No conectó». Ahora se corta en el acto, con un
motivo que dice que es la contraseña, y la ventana del verificador la vuelve a pedir."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

SERIAL = "ABC0000000TEST"   # inventado
ERROR_403 = ("Tunnel failed: device authentication failed: check credentials or salt "
             "(code=403 Forbidden)")


class Deteccion(unittest.TestCase):
    def test_rechazo_de_credenciales(self):
        for texto in (
                ERROR_403,
                ERROR_403.upper(),
                "device authentication failed (403)",
                "check credentials or salt (code=403)",
                "Device Authentication Failed: Forbidden",
                "[dh-fwd] 12:00:01 waiting...\n" + ERROR_403 + "\n"):
            self.assertTrue(netsd.es_error_credenciales_dhfwd(texto), texto)

    def test_fallos_de_red_no_son_credenciales(self):
        for texto in (
                None, "",
                "autosalt: randsalt: Info field absent, giving up after 3 attempts",
                "randsalt failed",
                "read device response: i/o timeout",
                "dial udp 203.0.113.5:8800: i/o timeout",
                "context deadline exceeded (Client.Timeout exceeded)",
                "code=404 Not Found",
                "device not found",
                "connect: connection refused",
                "device offline",
                "403 Forbidden",                                # 403 sin autenticación
                "code=403 Forbidden: rate limited",
                "device authentication failed",                 # sin 403/Forbidden
                "check credentials (code=404 Not Found)",
                "STUN punch failed and no relay agent available - no data path",
                "error 4031: something else"):
            self.assertFalse(netsd.es_error_credenciales_dhfwd(texto), texto)

    def test_motivo_distinguible(self):
        self.assertTrue(netsd.es_motivo_credenciales(netsd.MOTIVO_CREDENCIALES))
        for motivo in (None, "", "No conectó", "No conectó por P2P (DMSS: sin detalle)"):
            self.assertFalse(netsd.es_motivo_credenciales(motivo), motivo)


class IntentoDhfwd(unittest.TestCase):
    """_intentar_dhfwd_una_vez lee el log de dh-fwd y devuelve «cred» con el 403."""

    def _intento(self, texto_log, proc_ya_salio=True):
        def lanzar(exe, serial, usuario, password, puerto_local, perfil, log_path, *a, **k):
            with open(log_path, "w", encoding="utf-8") as f:
                f.write(texto_log)
            proc = mock.Mock()
            proc.poll.return_value = 1 if proc_ya_salio else None
            return proc, mock.Mock()
        sdk = mock.Mock()
        with mock.patch.object(netsd, "_lanzar_dhfwd", side_effect=lanzar), \
                mock.patch.object(netsd, "_matar"), \
                mock.patch.object(netsd, "_marca_log_dhfwd", return_value=None), \
                mock.patch.object(netsd.time, "sleep"):
            estado, res = netsd._intentar_dhfwd_una_vez(sdk, "dh-fwd.exe", SERIAL, "admin",
                                                        "mala", "smartpss", 5)
        sdk.conectar_y_extraer_configuracion.assert_not_called()
        return estado, res

    def test_403_de_autenticacion_es_cred(self):
        self.assertEqual(self._intento("Connecting...\n" + ERROR_403 + "\n"), ("cred", None))

    def test_info_field_absent_no_es_cred(self):
        estado, _res = self._intento(
            "autosalt: randsalt: Info field absent, giving up after 3 attempts\n")
        self.assertEqual(estado, "fail")


class CadenaSeCorta(unittest.TestCase):
    """Tras el 403 no se prueba Dolink, ni el túnel heredado, ni el login por TCP."""

    def test_403_corta_sin_probar_mas(self):
        sdk = mock.Mock()
        intento = mock.Mock(return_value=("cred", None))
        with mock.patch.object(netsd, "_ruta_dhfwd", return_value="dh-fwd.exe"), \
                mock.patch.object(netsd, "_aviso_fallos_login", return_value=None), \
                mock.patch.object(netsd, "aviso_programas_p2p", return_value=None), \
                mock.patch.object(netsd, "_nube_del_serial", return_value=("smartpss", "dmss")), \
                mock.patch.object(netsd, "_puerto_netsdk_nube", return_value=37777), \
                mock.patch.object(netsd, "_sdk_mudo", return_value=None), \
                mock.patch.object(netsd, "_intentar_dhfwd_una_vez", intento), \
                mock.patch.object(netsd, "_registrar_login") as registrar, \
                mock.patch.object(netsd, "_en_linea_easy4ip") as en_linea, \
                mock.patch.object(netsd, "_conectar_p2p_tunel_python") as heredado, \
                mock.patch.object(netsd, "_intentar_tunel_una_vez") as tunel_viejo, \
                mock.patch("builtins.print") as imprimir:
            res, motivo = netsd.conectar_p2p_por_tunel(sdk, SERIAL, "admin", "mala")
        self.assertIsNone(res)
        self.assertTrue(netsd.es_motivo_credenciales(motivo))
        # Solo la primera nube (easy4ip): Dolink no se prueba.
        self.assertEqual(intento.call_count, 1)
        self.assertEqual(intento.call_args[0][5], "smartpss")
        heredado.assert_not_called()
        tunel_viejo.assert_not_called()
        en_linea.assert_not_called()
        sdk.conectar_p2p.assert_not_called()
        sdk.conectar_y_extraer_configuracion.assert_not_called()
        registrar.assert_called_once_with(SERIAL, ok=False)
        salida = " ".join(str(c.args[0]) for c in imprimir.call_args_list if c.args)
        self.assertIn("rechazó el usuario o la contraseña (403 de la nube easy4ip", salida)
        self.assertIn("Revisa la contraseña y vuelve a intentarlo.", salida)

    def test_fallo_de_red_sigue_con_la_otra_nube(self):
        """Contraste: un fallo de red sí deja probar Dolink."""
        sdk = mock.Mock()
        intento = mock.Mock(side_effect=[("fail", "404 not found"), ("fail", "i/o timeout")])
        with mock.patch.object(netsd, "_ruta_dhfwd", return_value="dh-fwd.exe"), \
                mock.patch.object(netsd, "_aviso_fallos_login", return_value=None), \
                mock.patch.object(netsd, "aviso_programas_p2p", return_value=None), \
                mock.patch.object(netsd, "_nube_del_serial", return_value=("smartpss", "dmss")), \
                mock.patch.object(netsd, "_puerto_netsdk_nube", return_value=37777), \
                mock.patch.object(netsd, "_sdk_mudo", return_value=None), \
                mock.patch.object(netsd, "_intentar_dhfwd_una_vez", intento), \
                mock.patch.object(netsd, "_en_linea_easy4ip", return_value=None), \
                mock.patch.object(netsd, "_conectar_p2p_tunel_python",
                                  return_value=(None, "No conectó")) as heredado, \
                mock.patch("builtins.print"):
            netsd.conectar_p2p_por_tunel(sdk, SERIAL, "admin", "x")
        self.assertEqual(intento.call_count, 2)
        heredado.assert_called_once()


class MotivoDelReporte(unittest.TestCase):
    def test_reporte_guarda_el_motivo_credenciales(self):
        with mock.patch.object(netsd, "_auditar_objetivo_rapido",
                               return_value=(None, netsd.MOTIVO_CREDENCIALES)), \
                mock.patch.object(netsd, "_guardar_reporte_rapido") as guardar:
            hubo = netsd._auditar_y_guardar_reporte(mock.Mock(), ("serie", SERIAL, None),
                                                    "admin", "mala", True)
        self.assertFalse(hubo)
        guardar.assert_not_called()
        self.assertTrue(netsd.es_motivo_credenciales(netsd.ultimo_motivo_reporte()))

    def test_reporte_bueno_limpia_el_motivo(self):
        netsd._ULTIMO_MOTIVO_REPORTE["motivo"] = netsd.MOTIVO_CREDENCIALES
        with mock.patch.object(netsd, "_auditar_objetivo_rapido",
                               return_value=({"metodo": "NetSDK"}, None)), \
                mock.patch.object(netsd, "_guardar_reporte_rapido"):
            self.assertTrue(netsd._auditar_y_guardar_reporte(
                mock.Mock(), ("serie", SERIAL, None), "admin", "buena", True))
        self.assertIsNone(netsd.ultimo_motivo_reporte())


if __name__ == "__main__":
    unittest.main()
