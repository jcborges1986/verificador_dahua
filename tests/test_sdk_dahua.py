"""Pruebas de sdk_dahua.py (descarga del NetSDK oficial de Dahua cuando faltan sus DLL).
Sin red: el .zip oficial se imita con uno hecho aquí y la descarga se sustituye."""
import hashlib
import io
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sdk_dahua  # noqa: E402

DLLS = sorted(set(sdk_dahua.NETCLIENT) | set(sdk_dahua.RAIZ) | {"StreamConvertor.dll"})


def hacer_zip(ruta, dlls=DLLS, extra_whl=None, con_whl=True):
    """Un .zip con la forma del oficial: carpeta/dist/NetSDK-...whl con NetSDK/Libs/win64."""
    whl = io.BytesIO()
    with zipfile.ZipFile(whl, "w") as w:
        for n in dlls:
            w.writestr(f"NetSDK/Libs/win64/{n}", f"contenido {n}")
        w.writestr("NetSDK/NetSDK.py", "# wrapper")
        for nombre, datos in (extra_whl or {}).items():
            w.writestr(nombre, datos)
    with zipfile.ZipFile(ruta, "w") as z:
        if con_whl:
            z.writestr("General_NetSDK/dist/NetSDK-2.0.0.1-py3-none-win_amd64.whl", whl.getvalue())
        z.writestr("General_NetSDK/Doc/Open Source Software Licenses-SDK.txt", "avisos")
        z.writestr("General_NetSDK/Demo/x.py", "demo")
    with open(ruta, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.dll = os.path.join(self.tmp, "programa", "dll")
        self.zip = os.path.join(self.tmp, "sdk.zip")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class TestInstalar(Base):
    def test_faltan_todo_y_nada(self):
        self.assertEqual(sdk_dahua.faltan(self.dll), list(sdk_dahua.NETCLIENT))
        hacer_zip(self.zip)
        sdk_dahua.instalar_zip(self.zip, self.dll)
        self.assertEqual(sdk_dahua.faltan(self.dll), [])

    def test_solo_las_dll_necesarias_en_su_sitio(self):
        hacer_zip(self.zip, extra_whl={"NetSDK/Libs/win64/../../../../malo.dll": "x"})
        sdk_dahua.instalar_zip(self.zip, self.dll)
        for n in sdk_dahua.NETCLIENT:
            with open(os.path.join(self.dll, "netclient", n)) as f:
                self.assertEqual(f.read(), f"contenido {n}")
        for n in sdk_dahua.RAIZ:
            self.assertTrue(os.path.isfile(os.path.join(self.dll, n)), n)
        # Ni lo que no hace falta ni rutas raras del archivo
        self.assertFalse(os.path.exists(os.path.join(self.dll, "StreamConvertor.dll")))
        self.assertFalse(os.path.exists(os.path.join(self.dll, "dhnetsdk.dll")))
        todos = [os.path.join(r, a) for r, _, aa in os.walk(self.tmp) for a in aa]
        self.assertFalse([a for a in todos if a.endswith("malo.dll")])
        self.assertTrue(os.path.isfile(os.path.join(self.dll, sdk_dahua.AVISOS_LIBRES)))
        self.assertTrue(os.path.isfile(os.path.join(self.dll, sdk_dahua.ORIGEN)))
        # Sin restos de la carpeta temporal
        self.assertFalse([d for d in os.listdir(self.dll) if d.startswith(".sdk_")])

    def test_zip_incompleto_no_toca_nada(self):
        hacer_zip(self.zip, dlls=["avnetsdk.dll", "play.dll"])
        with self.assertRaises(ValueError):
            sdk_dahua.instalar_zip(self.zip, self.dll)
        self.assertFalse(os.path.exists(os.path.join(self.dll, "netclient")))

    def test_zip_sin_whl(self):
        hacer_zip(self.zip, con_whl=False)
        with self.assertRaises(ValueError):
            sdk_dahua.instalar_zip(self.zip, self.dll)


class TestObtener(Base):
    def test_huella_correcta(self):
        huella = hacer_zip(self.zip)
        with mock.patch.object(sdk_dahua, "SHA256_SDK", huella):
            ok, _ = sdk_dahua.obtener(self.dll, zip_local=self.zip, con_pip=False)
        self.assertTrue(ok)
        self.assertEqual(sdk_dahua.faltan(self.dll), [])

    def test_huella_distinta_no_instala(self):
        hacer_zip(self.zip)
        ok, motivo = sdk_dahua.obtener(self.dll, zip_local=self.zip, con_pip=False)
        self.assertFalse(ok)
        self.assertIn("SHA-256", motivo)
        self.assertEqual(sdk_dahua.faltan(self.dll), list(sdk_dahua.NETCLIENT))

    def test_sin_verificar_si_instala(self):
        hacer_zip(self.zip)
        ok, _ = sdk_dahua.obtener(self.dll, zip_local=self.zip, verificar=False, con_pip=False)
        self.assertTrue(ok)

    def test_descarga_y_borra_el_temporal(self):
        huella = hacer_zip(self.zip)

        def falsa(destino, progreso):
            shutil.copy(self.zip, destino)
            return huella
        with mock.patch.object(sdk_dahua, "SHA256_SDK", huella):
            ok, _ = sdk_dahua.obtener(self.dll, descargar_fn=falsa, con_pip=False)
        self.assertTrue(ok)
        self.assertFalse([a for a in os.listdir(self.dll) if a.endswith(".part")])

    def test_fallo_de_red(self):
        def falsa(destino, progreso):
            raise OSError("sin conexión")
        ok, motivo = sdk_dahua.obtener(self.dll, descargar_fn=falsa, con_pip=False)
        self.assertFalse(ok)
        self.assertIn("sin conexión", motivo)
        self.assertFalse([a for a in os.listdir(self.dll) if a.endswith(".part")])


class Respuesta(io.BytesIO):
    def __init__(self, datos, tipo):
        super().__init__(datos)
        self.headers = {"Content-Length": str(len(datos)), "Content-Type": tipo}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class TestDescargar(Base):
    def test_pagina_html_en_vez_del_zip(self):
        abrir = lambda req, timeout: Respuesta(b"<html>registro</html>", "text/html")
        with self.assertRaises(ValueError):
            sdk_dahua.descargar(os.path.join(self.tmp, "x"), abrir=abrir)

    def test_huella_de_lo_bajado(self):
        datos = b"PK" + b"x" * 1000
        abrir = lambda req, timeout: Respuesta(datos, "application/zip")
        visto = []
        h = sdk_dahua.descargar(os.path.join(self.tmp, "x"), progreso=lambda b, t: visto.append(b),
                                abrir=abrir)
        self.assertEqual(h, hashlib.sha256(datos).hexdigest())
        self.assertEqual(visto[-1], len(datos))

    def test_url_oficial_de_dahua(self):
        self.assertTrue(sdk_dahua.URL_SDK.startswith("https://materialfile.dahuasecurity.com/"))
        self.assertEqual(len(sdk_dahua.SHA256_SDK), 64)


class TestAsegurar(Base):
    def test_si_estan_no_pregunta(self):
        hacer_zip(self.zip)
        sdk_dahua.instalar_zip(self.zip, self.dll)
        preguntar = mock.Mock()
        with mock.patch.object(sdk_dahua, "paquete_python_instalado", return_value=True):
            self.assertTrue(sdk_dahua.asegurar(self.dll, preguntar=preguntar))
        preguntar.assert_not_called()

    def test_no_acepta_no_descarga(self):
        with mock.patch.object(sdk_dahua, "obtener") as obtener, \
                mock.patch("builtins.print"):
            self.assertFalse(sdk_dahua.asegurar(self.dll, preguntar=lambda p: "n"))
        obtener.assert_not_called()

    def test_acepta_descarga(self):
        with mock.patch.object(sdk_dahua, "obtener", return_value=(True, "ok")) as obtener, \
                mock.patch("builtins.print"):
            self.assertTrue(sdk_dahua.asegurar(self.dll, preguntar=lambda p: "S"))
        obtener.assert_called_once()

    def test_variable_para_no_descargar(self):
        with mock.patch.dict(os.environ, {"DAHUA_SIN_DESCARGA_SDK": "1"}):
            self.assertFalse(sdk_dahua.asegurar(self.dll, preguntar=mock.Mock()))

    def test_al_arrancar_nunca_rompe(self):
        with mock.patch.object(sdk_dahua, "asegurar", side_effect=RuntimeError("x")), \
                mock.patch("builtins.print"):
            sdk_dahua.al_arrancar(self.dll, False, True)   # no lanza

    def test_relanza_una_sola_vez(self):
        with mock.patch.object(sdk_dahua, "paquete_python_instalado", return_value=True), \
                mock.patch.object(sdk_dahua.subprocess, "call", return_value=0) as call, \
                mock.patch.dict(os.environ, {"DAHUA_RELANZADO_SDK": "1"}):
            sdk_dahua.relanzar_si_hace_falta(True)
        call.assert_not_called()

    def test_instalar_sdk_desde_argumentos(self):
        with mock.patch.object(sdk_dahua, "main", return_value=0) as main:
            sdk_dahua.desde_argumentos(["--instalar-sdk", "C:\\x.zip"])
            main.assert_called_with(["--zip", "C:\\x.zip"])
            sdk_dahua.desde_argumentos(["--instalar-sdk"])
            main.assert_called_with([])


if __name__ == "__main__":
    unittest.main()
