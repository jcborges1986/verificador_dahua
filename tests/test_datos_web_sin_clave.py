"""Por número de serie, a los equipos que abren el P2P sin contraseña se les pide
por el túnel lo que su web entrega sin contraseña (pedido 11/12/2026; visto real en
una cámara de 2016: modelo, firmware con su fecha, serie, IP interna, MAC y la hora
por ONVIF). Datos inventados."""
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402
import portable  # noqa: E402

SERIAL = "9Z00000PAZ00001"
ONVIF = (b'<?xml version="1.0"?><s:Envelope><s:Body><tds:GetSystemDateAndTimeResponse>'
         b'<tds:SystemDateAndTime><tt:UTCDateTime><tt:Time><tt:Hour>10</tt:Hour>'
         b'<tt:Minute>15</tt:Minute><tt:Second>0</tt:Second></tt:Time><tt:Date>'
         b'<tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>11</tt:Day></tt:Date>'
         b'</tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>'
         b'</s:Body></s:Envelope>')


def web_vieja(puerto, ruta, datos=None, cabeceras=None, timeout=10.0, intentos=2):
    """Respuestas como las de una cámara de firmware antiguo."""
    respuestas = {
        "/cgi-bin/magicBox.cgi?action=getDeviceType": b"type=IPC-HFW0000E-Z\r\n",
        "/cgi-bin/magicBox.cgi?action=getSoftwareVersion":
            b"version=2.400.0000.1.R,build:2016-01-02\r\n",
        "/cgi-bin/magicBox.cgi?action=getSerialNo": f"sn={SERIAL}\r\n".encode(),
        "/cgi-bin/magicBox.cgi?action=getVendor": b"vendor=Dahua\r\n",
        "/web_caps/webCapsConfig": json.dumps({
            "deviceClass": "IPC", "deviceType": "IPC-HFW0000E-Z",
            "eth0": {"IPAddress": "10.20.30.40"},
            "HttpPort": {"InnerPort": 80, "OuterPort": 8080}}).encode(),
        "/RPC2_Login": json.dumps({"error": {"code": 268632079}, "params": {
            "mac": "a1b2c3d4e5f6", "realm": f"Login to {SERIAL}"}}).encode(),
        "/onvif/device_service": ONVIF,
    }
    return (200, respuestas[ruta]) if ruta in respuestas else (404, b"")


def web_nueva(puerto, ruta, datos=None, cabeceras=None, timeout=10.0, intentos=2):
    """Un firmware nuevo: todo pide contraseña."""
    return 401, b""


class Lectura(unittest.TestCase):
    def test_firmware_antiguo_lo_da_todo(self):
        with mock.patch.object(netsd, "_http_por_tunel", side_effect=web_vieja), \
                mock.patch.object(netsd, "datetime", wraps=datetime) as dt:
            dt.now.return_value = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
            d = netsd._datos_web_sin_clave(50000)
        self.assertEqual(d["modelo"], "IPC-HFW0000E-Z")
        self.assertEqual(d["firmware"], "2.400.0000.1.R (build 2016-01-02)")
        self.assertEqual(netsd._fecha_build(d["firmware"]).isoformat(), "2016-01-02")
        self.assertEqual((d["serie_web"], d["fabricante"], d["clase"]), (SERIAL, "Dahua", "IPC"))
        self.assertEqual((d["ip_interna"], d["mac"]), ("10.20.30.40", "A1:B2:C3:D4:E5:F6"))
        self.assertEqual(d["puerto_web_externo"], 8080)
        self.assertEqual(d["desfase_hora"], 15 * 60)
        self.assertTrue(d["info_sin_clave"])

    def test_firmware_nuevo_no_da_nada(self):
        with mock.patch.object(netsd, "_http_por_tunel", side_effect=web_nueva):
            self.assertEqual(netsd._datos_web_sin_clave(50000), {})

    def test_formatos_de_version(self):
        self.assertEqual(netsd._firmware_de_version("2.800.0000000.5.R, Build Date: 2021-7-9"),
                         "2.800.0000000.5.R (build 2021-07-09)")
        self.assertEqual(netsd._firmware_de_version("4.001.0000000.1"), "4.001.0000000.1")

    def test_onvif_raro_no_da_hora(self):
        self.assertIsNone(netsd._desfase_onvif(b"<x>sin hora</x>"))


class EnLaFila(unittest.TestCase):
    def _resultado(self, **web):
        datos = {"modelo": "IPC-HFW0000E-Z", "firmware": "2.400.0000.1.R (build 2016-01-02)",
                 "ip_interna": "10.20.30.40", "mac": "A1:B2:C3:D4:E5:F6",
                 "info_sin_clave": True, "desfase_hora": 0}
        datos.update(web)
        return {"sn": SERIAL, "estado": "en_linea", "nube": "easy4ip", "p2pwn": "VULNERABLE",
                "rtsp_sin_clave": "no", "telnet": "cerrado", "datos_web": datos}

    def test_fila_con_modelo_firmware_y_cve(self):
        cve = [{"cve": "CVE-2000-0001", "estado": "afectado", "kev": False, "cvss": 9.8}]
        with mock.patch.object(netsd, "vulnerabilidades_de", return_value=cve) as v:
            f = portable.fila_de_serial(self._resultado())
        v.assert_called_once_with("IPC-HFW0000E-Z", "2.400.0000.1.R (build 2016-01-02)")
        self.assertEqual((f["modelo"], f["ip_interna"], f["mac"]),
                         ("IPC-HFW0000E-Z", "10.20.30.40", "A1:B2:C3:D4:E5:F6"))
        self.assertEqual(f["cve_afectado"], cve)
        h = portable.hallazgos(f)
        self.assertTrue(any("SIN CONTRASEÑA su modelo" in x for x in h))
        self.assertFalse(any("Reloj" in x for x in h))

    def test_reloj_desfasado(self):
        with mock.patch.object(netsd, "vulnerabilidades_de", return_value=[]):
            f = portable.fila_de_serial(self._resultado(desfase_hora=-3 * 3600))
        self.assertIn("Reloj del equipo 3.0 h atrasado", " ".join(portable.hallazgos(f)))

    def test_no_pisa_lo_del_broadcast(self):
        fila = {"modelo": "NVR-DEL-BROADCAST", "firmware": "1.0 (build 2020-01-01)",
                "mac": "", "cve_afectado": [{"cve": "X"}], "cve_posible": []}
        with mock.patch.object(netsd, "vulnerabilidades_de") as v:
            portable.sumar_datos_web(fila, self._resultado())
        v.assert_not_called()
        self.assertEqual((fila["modelo"], fila["mac"]), ("NVR-DEL-BROADCAST", "A1:B2:C3:D4:E5:F6"))

    def test_sin_datos_web_la_fila_queda_igual(self):
        r = self._resultado()
        del r["datos_web"]
        f = portable.fila_de_serial(r)
        self.assertEqual((f["modelo"], f["firmware"]), ("", ""))
        self.assertNotIn("info_sin_clave", f)


class EnLaComprobacion(unittest.TestCase):
    def test_vulnerable_lee_la_web_por_su_puerto(self):
        nube = {"sn": SERIAL, "estado": "en_linea", "detalle": "", "version": "",
                "puertos": {"httpport": 8081, "rtspport": 554, "privport": 37777}}
        puertos_pedidos = []

        def por_tunel(exe, serial, perfil, puerto, accion, espera=30.0, **kw):
            puertos_pedidos.append(puerto)
            return {"modelo": "IPC-X", "firmware": "1.0"}
        with mock.patch.object(netsd, "estado_nube_p2p", return_value=dict(nube)), \
                mock.patch.object(netsd, "_ruta_dhfwd", return_value="dh-fwd.exe"), \
                mock.patch.object(netsd, "_p2p_acepta_sin_clave", return_value="SÍ: web"), \
                mock.patch.object(netsd, "_servicios_sin_clave",
                                  return_value={"rtsp": "401", "telnet": "cerrado"}), \
                mock.patch.object(netsd, "_por_tunel_sin_clave", side_effect=por_tunel), \
                mock.patch("builtins.print"):
            r = netsd.comprobar_seriales_nube([SERIAL])[0]
        self.assertEqual(puertos_pedidos, [8081])
        self.assertEqual((r["modelo"], r["firmware"]), ("IPC-X", "1.0"))


if __name__ == "__main__":
    unittest.main()
