"""Portable: al cerrar, los registros de dh-fwd de la carpeta temporal pasan a
logs\\dh-fwd en vez de borrarse (visto real 11/12/2026: no se pudo mirar por qué
un túnel no abrió). Lo demás de la temporal se sigue borrando."""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import netsd  # noqa: E402


class GuardarLogs(unittest.TestCase):
    def setUp(self):
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base, True)
        self.temporal = os.path.join(base, "tmp")
        self.destino = os.path.join(base, "logs", "dh-fwd")
        os.makedirs(self.temporal)

    def _escribir(self, nombre, texto="x"):
        with open(os.path.join(self.temporal, nombre), "w") as f:
            f.write(texto)

    def test_pasan_los_de_dhfwd_y_se_borra_la_temporal(self):
        self._escribir("dh_fwd_sinclave_50001.log", "Listening on :50001")
        self._escribir("dh_tunel_50002.log")
        self._escribir("captura.jpg")
        netsd._guardar_logs_dhfwd(self.temporal, self.destino)
        self.assertFalse(os.path.exists(self.temporal))
        guardados = sorted(os.listdir(self.destino))
        self.assertEqual(len(guardados), 2)
        self.assertTrue(any(g.endswith("_dh_fwd_sinclave_50001.log") for g in guardados))
        self.assertFalse(any("captura" in g for g in guardados))

    def test_sin_logs_no_crea_la_carpeta(self):
        self._escribir("otra_cosa.txt")
        netsd._guardar_logs_dhfwd(self.temporal, self.destino)
        self.assertFalse(os.path.exists(self.destino))
        self.assertFalse(os.path.exists(self.temporal))

    def test_se_quedan_los_mas_nuevos(self):
        os.makedirs(self.destino)
        ahora = time.time()
        for i in range(5):
            ruta = os.path.join(self.destino, f"viejo_{i}.log")
            open(ruta, "w").close()
            os.utime(ruta, (ahora - 1000 + i, ahora - 1000 + i))
        self._escribir("dh_fwd_extra_1.log")
        netsd._guardar_logs_dhfwd(self.temporal, self.destino, maximo=3)
        quedan = sorted(os.listdir(self.destino))
        self.assertEqual(len(quedan), 3)
        self.assertNotIn("viejo_0.log", quedan)
        self.assertTrue(any("dh_fwd_extra_1" in q for q in quedan))


if __name__ == "__main__":
    unittest.main()
