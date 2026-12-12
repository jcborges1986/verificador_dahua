"""Último acceso de cada usuario sacado del registro del equipo (visto real 12/12/2026):
un ITC413 con firmware en castellano anota «Iniciar sesión» / «Cerrar sesión», que no se
reconocían, y el informe decía «administrador sin accesos en 7 días» de la misma cuenta
con la que se acababa de entrar. Si el registro no trae ningún inicio de sesión
reconocible no se puede saber quién entró, y el informe tiene que decirlo en vez de
afirmar que nadie entró. IPs de documentación, datos inventados."""
import ctypes
import os
import sys
import unittest
from datetime import datetime
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

# Usa las estructuras ctypes del NetSDK de Dahua (NET_TIME, NET_A_QUERY_DEVICE_LOG_PARAM...),
# que no van en el repositorio: en GitHub Actions no están y estas pruebas se saltan.
CON_NETSDK = hasattr(netsd, "NET_TIME")
SIN_NETSDK = "NetSDK de Dahua no instalado (sus estructuras ctypes hacen falta)"

AHORA = "2026-12-12 20:39:20"
ADMIN = [{"nombre": "admin", "grupo": "admin", "permisos": "gestionar usuarios"}]


def _devtime(dt):
    return ((dt.year - 2000) << 26) | (dt.month << 22) | (dt.day << 17) | (dt.hour << 12) \
        | (dt.minute << 6) | dt.second


def _gestor(eventos):
    """eventos: (fecha, operador, operación, detalle). El equipo los da todos en la
    primera consulta del primer día y nada más después."""
    g = netsd.DahuaNetSDKManager.__new__(netsd.DahuaNetSDKManager)
    llamadas = []

    def query(login_id, param, ptr, tam, _r, _t):
        llamadas.append(param.nStartNum)
        if len(llamadas) > 1:
            return True
        n = tam // ctypes.sizeof(netsd.NET_A_DEVICE_LOG_ITEM_EX)
        items = (netsd.NET_A_DEVICE_LOG_ITEM_EX * n)()
        for it, (fecha, operador, operacion, detalle) in zip(items, eventos):
            it.stuOperateTime.date = _devtime(fecha)
            it.szOperator = operador.encode("utf-8")
            it.szOperation = operacion.encode("utf-8")
            it.szLogContext = fecha.strftime("%Y/%m/%d/%H/%M/%S").encode()
            it.szDetailContext = detalle.encode("utf-8")
        ctypes.memmove(ctypes.cast(ptr, ctypes.c_void_p).value, items, ctypes.sizeof(items))
        return True
    g.netclient = mock.Mock()
    g.netclient.QueryDeviceLog.side_effect = query
    g.timeout_consulta = 5000
    g._enlace_perdido = lambda: False
    g._ultimos_logins, g._log_completo = None, False
    return g


def _leer(eventos):
    g = _gestor(eventos)
    texto, con_login = g._leer_log_eventos(1, AHORA)
    filas = netsd._auditar_usuarios(ADMIN, g._ultimos_logins, g._log_completo)
    return texto, con_login, filas[0]


@unittest.skipUnless(CON_NETSDK, SIN_NETSDK)
class AccesosDelRegistro(unittest.TestCase):
    def test_firmware_en_castellano(self):
        texto, con_login, fila = _leer([
            (datetime(2026, 12, 12, 20, 39, 16), "admin", "Iniciar sesión", "Dirección:203.0.113.7"),
            (datetime(2026, 12, 12, 9, 0, 29), "admin", "Cerrar sesión", "Dirección:127.0.0.1"),
            (datetime(2026, 12, 12, 8, 34, 29), "admin", "Iniciar sesión", "Dirección:127.0.0.1"),
        ])
        self.assertIn("logins correctos: 2", texto)
        self.assertEqual(con_login, {"admin"})
        self.assertEqual(fila["ultimo"], "12/12 20:39 desde 203.0.113.7")
        self.assertNotIn("sin accesos", fila["obs"])

    def test_firmware_en_ingles_sigue_igual(self):
        _, _, fila = _leer([
            (datetime(2026, 12, 12, 20, 34, 28), "admin", "Logout", "Address:192.0.2.37"),
            (datetime(2026, 12, 12, 20, 34, 27), "admin", "Login", "Address:192.0.2.37"),
        ])
        self.assertEqual(fila["ultimo"], "12/12 20:34 desde 192.0.2.37")

    def test_registro_sin_inicios_de_sesion_no_afirma_nada(self):
        texto, con_login, fila = _leer([
            (datetime(2026, 12, 11, 2, 0, 1), "System", "Reiniciar sistema", "Motivo:Mantenimiento"),
            (datetime(2026, 12, 10, 20, 13, 32), "admin", "Buscar", "Canal:1"),
        ])
        self.assertIn("no se puede saber quién entró", texto)
        self.assertIsNone(con_login)
        self.assertEqual(fila["ultimo"], "no se pudo determinar")
        self.assertNotIn("sin accesos", fila["obs"])

    def test_registro_vacio_no_afirma_nada(self):
        texto, con_login, fila = _leer([])
        self.assertTrue(texto.startswith("Sin eventos"))
        self.assertIsNone(con_login)
        self.assertNotIn("sin accesos", fila["obs"])

    def test_otro_usuario_sin_accesos_si_se_sabe(self):
        g = _gestor([(datetime(2026, 12, 12, 20, 0, 0), "admin", "Login", "Address:192.0.2.5")])
        g._leer_log_eventos(1, AHORA)
        filas = netsd._auditar_usuarios(
            ADMIN + [{"nombre": "pepe", "grupo": "user", "permisos": "ver"}],
            g._ultimos_logins, g._log_completo)
        self.assertEqual(filas[1]["ultimo"], "—")
        self.assertIn("sin accesos en 7 días", filas[1]["obs"])


if __name__ == "__main__":
    unittest.main()
