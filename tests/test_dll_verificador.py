"""tools/dll_verificador.py: la dll del Verificador Dahua solo con el NetSDK oficial
(sin las DLL de ConfigTool), 25/11/2026."""
import os
import shutil
import sys
import tempfile
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "tools"))

import dll_verificador as dv  # noqa: E402


def escribir(ruta, texto="x"):
    os.makedirs(os.path.dirname(ruta), exist_ok=True)
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(texto)


class Armar(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.sdk = os.path.join(self.dir, "Libs", "win64")
        for n in set(dv.NETCLIENT) | set(dv.RAIZ) | {"IvsDrawer.dll", "StreamConvertor.dll"}:
            escribir(os.path.join(self.sdk, n), n)
        self.runtimes = os.path.join(self.dir, "python")
        for n in dv.RUNTIMES:
            escribir(os.path.join(self.runtimes, n), n)
        self.destino = os.path.join(self.dir, "verificador", "dll")

    def test_solo_lo_del_sdk(self):
        escribir(os.path.join(self.destino, "7z.dll"))   # restos de antes: se borran
        self.assertEqual(dv.armar(self.sdk, self.destino, [self.runtimes],
                                  avisar=lambda *_: None), [])
        hay = sorted(os.listdir(self.destino))
        self.assertEqual(sorted(os.listdir(os.path.join(self.destino, "netclient"))),
                         sorted(dv.NETCLIENT))
        self.assertEqual(set(hay) - {"netclient"}, set(dv.RAIZ) | set(dv.RUNTIMES))
        self.assertNotIn("7z.dll", hay)
        with open(os.path.join(self.destino, "netclient", "dhnetsdk.dll"),
                  encoding="utf-8") as f:
            self.assertEqual(f.read(), "dhnetsdk.dll")   # la del SDK

    def test_sin_sdk_falla(self):
        with self.assertRaises(ValueError):
            dv.armar(None, self.destino, [self.runtimes])
        os.remove(os.path.join(self.sdk, "dhnetsdk.dll"))
        with self.assertRaises(ValueError):
            dv.armar(self.sdk, self.destino, [self.runtimes])

    def test_falta_algo_no_imprescindible(self):
        os.remove(os.path.join(self.sdk, "public.pem"))
        avisos = []
        faltan = dv.armar(self.sdk, self.destino, [os.path.join(self.dir, "no")],
                          avisar=avisos.append)
        self.assertIn("public.pem", faltan)
        self.assertIn("msvcp140.dll", faltan)
        self.assertTrue(avisos)

    def test_paquete_instalado(self):
        """El NetSDK oficial instalado en este PC tiene las DLL imprescindibles. Las
        demás (RAIZ) son opcionales, como en armar(): cambian según la versión del SDK
        (la V3.061 de 13/08/2026 ya no trae p35114_sdk.dll, visto real 04/12/2026)."""
        sdk = dv.carpeta_sdk()
        if not sdk:
            self.skipTest("paquete NetSDK no instalado")
        for n in dv.OBLIGATORIAS:
            self.assertTrue(os.path.isfile(os.path.join(sdk, n)), n)

    def test_build_bat_la_usa(self):
        with open(os.path.join(RAIZ, "build.bat"), encoding="utf-8") as f:
            texto = f.read()
        self.assertIn(r'python tools\dll_verificador.py "dist\VerificadorDahua\verificador\dll"',
                      texto)
        self.assertIn("NetSDK-software-libre.txt", texto)


if __name__ == "__main__":
    unittest.main()
