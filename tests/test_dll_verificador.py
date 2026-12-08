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
        # El módulo de Python, en la carpeta del paquete (la de encima de Libs\win64).
        for n in dv.PAQUETE_PY + ("__init__otro.txt",):
            escribir(os.path.join(self.dir, n), "py " + n)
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
        self.assertEqual(set(hay) - {"netclient", "python"}, set(dv.RAIZ) | set(dv.RUNTIMES))
        self.assertNotIn("7z.dll", hay)
        with open(os.path.join(self.destino, "netclient", "dhnetsdk.dll"),
                  encoding="utf-8") as f:
            self.assertEqual(f.read(), "dhnetsdk.dll")   # la del SDK
        # el módulo de Python del NetSDK, solo sus .py, en python\NetSDK
        self.assertEqual(sorted(os.listdir(os.path.join(self.destino, "python", "NetSDK"))),
                         sorted(dv.PAQUETE_PY))

    def test_sin_modulo_python_avisa(self):
        os.remove(os.path.join(self.dir, "SDK_Enum.py"))
        avisos = []
        faltan = dv.armar(self.sdk, self.destino, [self.runtimes], avisar=avisos.append)
        self.assertEqual(faltan, [os.path.join("python", "NetSDK", "SDK_Enum.py")])
        self.assertTrue(avisos)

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

    def test_lo_que_falta_sale_de_extra(self):
        """El paquete instalado no trae las DLL de soporte P2P: se toman de sdk_extra y
        se dice de dónde. Lo que sí trae el paquete no se cambia por lo de extra."""
        p2p = ("P2PDll.dll", "p35114_sdk.dll", "dslalien.dll", "SIPClient.dll", "public.pem")
        for n in p2p:
            os.remove(os.path.join(self.sdk, n))
        extra = os.path.join(self.dir, "repo", "sdk_extra")
        for n in p2p + ("dhnetsdk.dll", "avnetsdk.dll"):
            escribir(os.path.join(extra, n), "extra " + n)
        avisos = []
        faltan = dv.armar(self.sdk, self.destino, [self.runtimes], avisar=avisos.append,
                          extras=[extra])
        self.assertEqual(faltan, [])
        for n in p2p:
            with open(os.path.join(self.destino, n), encoding="utf-8") as f:
                self.assertEqual(f.read(), "extra " + n)
        for ruta in (os.path.join("netclient", "dhnetsdk.dll"), "avnetsdk.dll"):
            with open(os.path.join(self.destino, ruta), encoding="utf-8") as f:
                self.assertEqual(f.read(), os.path.basename(ruta))   # la del paquete
        texto = "\n".join(avisos)
        for n in p2p:
            self.assertIn(n, texto)
        self.assertIn(extra, texto)
        self.assertNotIn("avnetsdk", texto)

    def test_extra_en_orden_y_obligatorias(self):
        """La primera carpeta extra que la tenga gana; y una imprescindible que falta en el
        paquete también puede salir de extra (se avisa)."""
        os.remove(os.path.join(self.sdk, "P2PDll.dll"))
        os.remove(os.path.join(self.sdk, "Infra.dll"))
        uno, dos = os.path.join(self.dir, "uno"), os.path.join(self.dir, "dos")
        escribir(os.path.join(dos, "P2PDll.dll"), "dos")
        escribir(os.path.join(uno, "P2PDll.dll"), "uno")
        escribir(os.path.join(dos, "Infra.dll"), "dos")
        avisos = []
        dv.armar(self.sdk, self.destino, [self.runtimes], avisar=avisos.append,
                 extras=[uno, dos])
        with open(os.path.join(self.destino, "P2PDll.dll"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "uno")
        with open(os.path.join(self.destino, "netclient", "Infra.dll"),
                  encoding="utf-8") as f:
            self.assertEqual(f.read(), "dos")
        self.assertIn(os.path.join("netclient", "Infra.dll"), "\n".join(avisos))
        # sin extra, sigue fallando como antes
        with self.assertRaises(ValueError):
            dv.armar(self.sdk, self.destino, [self.runtimes], avisar=lambda *_: None)

    def test_sin_extra_no_avisa_de_extra(self):
        avisos = []
        dv.armar(self.sdk, self.destino, [self.runtimes], avisar=avisos.append,
                 extras=[os.path.join(self.dir, "vacia")])
        self.assertEqual(avisos, [])

    def test_carpetas_extra(self):
        repo = os.path.join(self.dir, "repo")
        self.assertEqual(dv.carpetas_extra(repo, {}), [])     # no existe: nada
        os.makedirs(os.path.join(repo, "sdk_extra"))
        otra = os.path.join(self.dir, "otra")
        os.makedirs(otra)
        self.assertEqual(dv.carpetas_extra(repo, {"DAHUA_SDK_EXTRA": otra}),
                         [os.path.join(repo, "sdk_extra"), otra])
        self.assertEqual(dv.carpetas_extra(repo, {"DAHUA_SDK_EXTRA": otra + "_no"}),
                         [os.path.join(repo, "sdk_extra")])

    def test_sdk_extra_no_se_versiona(self):
        with open(os.path.join(RAIZ, ".gitignore"), encoding="utf-8") as f:
            self.assertIn("sdk_extra/", f.read().split())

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
        # El módulo de Python de Dahua no va dentro del .exe: lo carga de dll\python.
        self.assertIn("--exclude-module NetSDK ", texto)


if __name__ == "__main__":
    unittest.main()
