"""Pruebas del cruce de modelo y firmware con la lista de CVE (sin red)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

BASE = [
    {"cve": "CVE-2021-33045", "publicado": "2021-09-15", "cvss": 9.8, "kev": True,
     "productos": [{"modelo": "xvr-5x16", "version": None,
                    "hasta_excl": "4.001.0000003.1.r.210710", "hasta_incl": None, "desde": None}]},
    {"cve": "CVE-2021-33046", "publicado": "2021-09-15", "cvss": 9.8, "kev": False,
     "productos": [{"modelo": "xvr5xxx", "version": None, "hasta_excl": None,
                    "hasta_incl": "2021-7", "desde": "2017-7"}]},
    {"cve": "CVE-2019-9681", "publicado": "2019-10-01", "cvss": 6.5, "kev": False,
     "productos": [{"modelo": "ipc-hdw1x2x", "version": None, "hasta_excl": "2019-08-18",
                    "hasta_incl": None, "desde": None}]},
    {"cve": "CVE-2017-7925", "publicado": "2017-05-06", "cvss": 9.8, "kev": False,
     "productos": [{"modelo": "dh-ipc-hdw1xxx", "version": None, "hasta_excl": None,
                    "hasta_incl": None, "desde": None}]},
]


class Patrones(unittest.TestCase):
    def test_comodines(self):
        self.assertTrue(netsd._patron_modelo("xvr5x16").match(netsd._normalizar_modelo("DH-XVR5116H-4KL-I3")))
        self.assertTrue(netsd._patron_modelo("xvr-5x16").match(netsd._normalizar_modelo("XVR5216AN")))
        self.assertTrue(netsd._patron_modelo("dh-ipc-hdw1xxx").match(netsd._normalizar_modelo("DH-IPC-HDW1439V-A-IL")))
        self.assertFalse(netsd._patron_modelo("ipc-hdw1x2x").match(netsd._normalizar_modelo("DH-IPC-HDW1439V-A-IL")))
        self.assertFalse(netsd._patron_modelo("xvr5x16").match(netsd._normalizar_modelo("DH-XVR5108H")))

    def test_fechas_de_limite(self):
        from datetime import date
        self.assertEqual(netsd._fecha_de_limite("4.001.0000003.1.r.210710"), date(2021, 7, 10))
        self.assertEqual(netsd._fecha_de_limite("2.420.0006.0.r.20150311"), date(2015, 3, 11))
        self.assertEqual(netsd._fecha_de_limite("2022-04"), date(2022, 4, 1))
        self.assertEqual(netsd._fecha_de_limite("2021-7", incluido=True), date(2021, 7, 28))


class Cruce(unittest.TestCase):
    def test_firmware_viejo_afectado(self):
        h = netsd.vulnerabilidades_de("DH-XVR5116H-4KL-I3", "4.000 (build 2020-05-01)", BASE)
        self.assertEqual([x["cve"] for x in h], ["CVE-2021-33045", "CVE-2021-33046"])
        self.assertTrue(all(x["estado"] == "afectado" for x in h))

    def test_firmware_nuevo_sin_hallazgos(self):
        self.assertEqual(netsd.vulnerabilidades_de("DH-XVR5116H-4KL-I3", "x (build 2025-01-23)", BASE), [])

    def test_sin_fecha_es_posible(self):
        h = netsd.vulnerabilidades_de("DH-XVR5116H-4KL-I3", "Desconocido", BASE)
        self.assertTrue(h and all(x["estado"] == "posible" for x in h))

    def test_todas_las_versiones_solo_si_es_anterior_a_la_publicacion(self):
        self.assertEqual(netsd.vulnerabilidades_de("DH-IPC-HDW1439V-A-IL", "build 2026-02-11", BASE), [])
        h = netsd.vulnerabilidades_de("DH-IPC-HDW1439V-A-IL", "build 2016-01-01", BASE)
        self.assertEqual([(x["cve"], x["estado"]) for x in h], [("CVE-2017-7925", "posible")])


class Alerta(unittest.TestCase):
    def test_confirmada_y_explotada(self):
        txt = netsd._texto_cves(netsd.vulnerabilidades_de("DH-XVR5116H-4KL-I3", "build 2020-05-01", BASE))
        self.assertIn("EXPLOTADA ACTIVAMENTE", txt)
        alerta = netsd._evaluar_vulnerabilidades(f"Equipo X: {txt}")
        self.assertTrue(alerta.startswith("VULNERABILIDADES CONOCIDAS EN EL FIRMWARE: CVE-2021-33045"))
        self.assertEqual(netsd._calcular_nivel_riesgo([alerta]), "Alto")

    def test_solo_posibles(self):
        alerta = netsd._evaluar_vulnerabilidades("Canal 17 (M): CVE-2017-7925 (posible, CVSS 9.8)")
        self.assertTrue(alerta.startswith("POSIBLES VULNERABILIDADES CONOCIDAS"))
        self.assertEqual(netsd._calcular_nivel_riesgo([alerta]), "Medio")

    def test_sin_cves(self):
        self.assertIsNone(netsd._evaluar_vulnerabilidades("Equipo X: ninguna conocida para este firmware"))


class ActualizarLista(unittest.TestCase):
    def test_genera_el_archivo_desde_las_descargas(self):
        import json
        import tempfile
        nvd = {"vulnerabilities": [{"cve": {
            "id": "CVE-2099-0001", "published": "2099-01-01T00:00:00",
            "descriptions": [{"lang": "en", "value": "Prueba"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:o:dahuasecurity:xvr5x16_firmware:*:*:*:*:*:*:*:*",
                 "versionEndExcluding": "2099-02"},
                {"vulnerable": True, "criteria": "cpe:2.3:a:dahuasecurity:dss_pro:8.1:*:*:*:*:*:*:*"}]}]}]}}]}
        kev = {"vulnerabilities": [{"cveID": "CVE-2099-0001"}]}
        originales = (netsd._cve_bajar_json, netsd.time.sleep)
        netsd._cve_bajar_json = lambda url: kev if "cisa" in url else nvd
        netsd.time.sleep = lambda s: None
        try:
            with tempfile.TemporaryDirectory() as carpeta:
                ruta = os.path.join(carpeta, "cve.json")
                self.assertEqual(netsd.actualizar_base_cve(ruta, avisar=lambda t: None), (1, 1))
                datos = json.load(open(ruta, encoding="utf-8"))
        finally:
            netsd._cve_bajar_json, netsd.time.sleep = originales
            netsd._BASE_CVE = None
        v = datos["vulnerabilidades"][0]
        self.assertEqual(v["cvss"], 9.1)
        self.assertTrue(v["kev"])
        self.assertEqual([p["modelo"] for p in v["productos"]], ["xvr5x16"])  # el software se descarta


class SinFirmware(unittest.TestCase):
    def test_camaras_sin_firmware_no_dan_posibles(self):
        # Caso real por relay: la lista de cámaras llegó con "FW —".
        dev = {"modelo": "Dahua Genérico", "firmware": "x (build 2025-01-23)",
               "camaras_ip": "Canal 17 (IPC): IP 1 | Modelo DH-IPC-HDW1439V-A-IL | Serial A | FW — | MAC m"}
        txt = netsd.resumen_vulnerabilidades(dev)
        self.assertIn("1 cámara(s) IP sin comprobar", txt)
        self.assertIsNone(netsd._evaluar_vulnerabilidades(txt))


class BaseReal(unittest.TestCase):
    def test_cve_dahua_json_se_carga(self):
        base = netsd._cargar_base_cve()
        self.assertGreater(len(base), 20)
        self.assertTrue(any(v["kev"] for v in base))


if __name__ == "__main__":
    unittest.main()
