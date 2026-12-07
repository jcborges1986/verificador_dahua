"""Versión de firmware que corrige cada CVE: el plan dice "actualizar a la versión X"
y, si NVD no la da, "consultar con Dahua" (sin inventarla).

    python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402

BASE = [
    {"cve": "CVE-2021-33045", "publicado": "2021-09-15", "cvss": 9.8, "kev": True,
     "productos": [{"modelo": "xvr-5xxx", "hasta_excl": "4.001.0000003.1.r.210710"}]},
    {"cve": "CVE-2021-33046", "publicado": "2021-09-15", "cvss": 9.8, "kev": False,
     "productos": [{"modelo": "xvr-5xxx", "hasta_excl": "2021-08"}]},
    {"cve": "CVE-2020-9999", "publicado": "2020-01-01", "cvss": 7.5, "kev": False,
     "productos": [{"modelo": "xvr-5xxx", "hasta_incl": "4.001.0000000.8.r.200101"}]},
]


class VersionQueCorrige(unittest.TestCase):
    def test_formato_legible_sin_parentesis(self):
        self.assertEqual(netsd._version_que_corrige({"hasta_excl": "4.001.0000003.1.r.210710"}),
                         "4.001.0000003.1.R de 2021-07-10")
        self.assertEqual(netsd._version_que_corrige({"hasta_incl": "4.001.0000000.8.r.200101"}),
                         "posterior a 4.001.0000000.8.R de 2020-01-01")

    def test_sin_version_no_se_inventa(self):
        for p in ({"hasta_excl": "2021-08"}, {}, {"version": None}):
            self.assertIsNone(netsd._version_que_corrige(p), p)

    def test_alerta_y_recomendacion(self):
        hallados = netsd.vulnerabilidades_de("XVR5104H-X1", "x (build 2020-09-18)", BASE)
        txt = "Equipo XVR5104H-X1: " + netsd._texto_cves(hallados)
        self.assertIn("corregido en 4.001.0000003.1.R de 2021-07-10", txt)
        alerta = netsd._evaluar_vulnerabilidades(txt)
        self.assertIn("actualizar a la versión 4.001.0000003.1.R de 2021-07-10 o posterior", alerta)
        self.assertIn("para CVE-2021-33046 consultar con Dahua", alerta)
        rec = netsd._recomendacion_para_alerta(alerta)
        self.assertTrue(rec.startswith("Actualizar el firmware del equipo a la versión "
                                       "4.001.0000003.1.R de 2021-07-10 o posterior"))
        self.assertIn("www.dahuasecurity.com", rec)
        self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2021-33045", rec)

    def test_se_elige_la_version_mas_nueva(self):
        txt = ("Equipo X: CVE-1-1 (CVSS 9, corregido en 4.0.1.R de 2021-01-01), "
               "CVE-2-2 (CVSS 9, corregido en 4.0.2.R de 2022-01-01)")
        self.assertIn("versión 4.0.2.R de 2022-01-01 o posterior",
                      netsd._evaluar_vulnerabilidades(txt))

    def test_solo_camaras(self):
        txt = "Canal 1 (IPC-HFW1230): CVE-1-1 (CVSS 9, corregido en 2.8.R de 2021-01-01)"
        self.assertIn("actualizar las cámaras indicadas", netsd._evaluar_vulnerabilidades(txt))

    def test_posibles_no_cambian(self):
        txt = "Equipo X: CVE-1-1 (posible, CVSS 9)"
        self.assertTrue(netsd._evaluar_vulnerabilidades(txt).startswith("POSIBLES VULNERABILIDADES"))


if __name__ == "__main__":
    unittest.main()
