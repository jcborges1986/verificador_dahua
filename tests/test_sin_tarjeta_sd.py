"""Cámara sin tarjeta SD (visto real 12/12/2026, IPC con firmware de 2016): el NetSDK no
da almacenamiento, storage.getDeviceAllInfo falla con «Unknown error» y la búsqueda de
grabaciones con el código 21, pero storage.getDeviceNames responde {"list": null}. El
informe debe decir que no tiene SD y que grabación y días guardados no aplican, en vez
de «No se pudo leer» / «No disponible». Datos inventados."""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

# Usa las estructuras ctypes del NetSDK de Dahua (NET_TIME, NET_A_QUERY_DEVICE_LOG_PARAM...),
# que no van en el repositorio: en GitHub Actions no están y estas pruebas se saltan.
CON_NETSDK = hasattr(netsd, "NET_TIME")
SIN_NETSDK = "NetSDK de Dahua no instalado (sus estructuras ctypes hacen falta)"

ERROR_ALLINFO = ('el equipo rechazó storage.getDeviceAllInfo: {"code": 268959743, '
                 '"message": "Unknown error! error code was not set in service!"}')


def _gestor(nombres):
    g = netsd.DahuaNetSDKManager.__new__(netsd.DahuaNetSDKManager)

    def rpc(login_id, metodo, params=None, objeto=None, tam_buffer=0):
        if metodo == "storage.getDeviceNames":
            return nombres
        if metodo == "storage.factory.instance":
            return {"result": 77}, None
        return None, ERROR_ALLINFO
    g._rpc_web = rpc
    g.netclient = mock.Mock()
    g.netclient.GetLastError.return_value = 21
    g.netclient.GetLastErrorMessage.return_value = "Error occurs when verify returned data."
    g.netclient.QueryRecordFile.return_value = (0, 0, None)
    g.timeout_consulta = 5000
    g._enlace_perdido = lambda: False
    g._registrar_respuesta = lambda ok: None
    return g


class SinTarjetaSD(unittest.TestCase):
    def test_lista_vacia_es_sin_sd(self):
        g = _gestor(({"list": None}, None))
        self.assertEqual(g._leer_almacenamiento_via_rpc(1, "no soportado"),
                         "Sin tarjeta SD/disco instalado")

    def test_sin_respuesta_sigue_siendo_no_se_pudo_leer(self):
        g = _gestor((None, "The device does not support current operation."))
        self.assertTrue(g._leer_almacenamiento_via_rpc(1, "no soportado").startswith("No se pudo leer"))

    def test_con_nombres_no_se_da_por_vacia(self):
        g = _gestor(({"list": ["/dev/mmc0"]}, None))
        self.assertTrue(g._leer_almacenamiento_via_rpc(1, "no soportado").startswith("No se pudo leer"))

    @unittest.skipUnless(CON_NETSDK, SIN_NETSDK)
    def test_grabacion_y_dias_no_aplican_sin_sd(self):
        g = _gestor(({"list": None}, None))
        g._almacenamiento_leido = "Sin tarjeta SD/disco instalado"
        g._leer_modo_grabacion = lambda lid: (None, None)
        g._leer_sobrescritura = lambda lid: "no informada por el equipo"
        estado = "Canal 1: CONNECTED"
        grab = g._leer_estado_grabacion(1, 1, estado, "2026-01-02 10:00:00")
        self.assertEqual(grab, netsd._NO_APLICA_SIN_ALMACENAMIENTO)
        self.assertEqual(g._leer_retencion(1, 1, estado, "2026-01-02 10:00:00"),
                         netsd._NO_APLICA_SIN_ALMACENAMIENTO)

    def test_con_sd_el_fallo_sigue_siendo_no_disponible(self):
        g = _gestor(({"list": ["/dev/mmc0"]}, None))
        g._almacenamiento_leido = "No se pudo leer (puede tener tarjeta SD/disco; x)"
        g._leer_modo_grabacion = lambda lid: (None, None)
        g._leer_sobrescritura = lambda lid: "no informada por el equipo"
        grab = g._leer_estado_grabacion(1, 1, "Canal 1: CONNECTED", "2026-01-02 10:00:00")
        self.assertTrue(grab.startswith("No disponible"))
        self.assertTrue(g._leer_retencion(1, 1, "Canal 1: CONNECTED", "2026-01-02 10:00:00")
                        .startswith("No disponible"))


if __name__ == "__main__":
    unittest.main()
