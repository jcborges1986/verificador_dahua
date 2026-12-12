"""tools/publicar_release.py: la Release solo se publica tras pasar VirusTotal (pedido
11/12/2026). Sin red: VirusTotal, git y gh van simulados."""
import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "tools"))

import publicar_release as pr  # noqa: E402

NOMBRE = "VerificadorDahua_20990101"
CLAVE = "a" * 64
NOTAS = """Primera versión.

```
""" + "0" * 64 + """  VerificadorDahua_20990100.exe
""" + "1" * 64 + """  VerificadorDahua_20990100.zip
```

En PowerShell: `Get-FileHash VerificadorDahua_20990100.exe`

> Algunos antivirus marcan el `.exe` (en VirusTotal, 11 de 66: A, B y C; Microsoft Defender no lo marca). **Usa el `.zip`** (en VirusTotal, 2 de 65 avisos genéricos: Tamiza y Zillya).

## English

SHA-256 hashes are listed above (and in the `.sha256` files). In PowerShell: `Get-FileHash x`

> Some flag the `.exe` (on VirusTotal, 11 of 66: A, B and C; Microsoft Defender does not flag it). **Use the `.zip`** (on VirusTotal, 2 of 65 generic detections: Tamiza and Zillya).
"""


def resultados(detectan, microsoft=False, total=60):
    r = {f"Motor{i:02d}": {"category": "malicious", "result": "Gen.ML"} for i in range(detectan)}
    for i in range(detectan, total):
        r[f"Motor{i:02d}"] = {"category": "undetected", "result": None}
    r["Otro"] = {"category": "type-unsupported", "result": None}
    if microsoft:
        r["Microsoft"] = {"category": "malicious", "result": "Trojan:Win32/Wacatac.B!ml"}
    return {"last_analysis_results": r, "last_analysis_date": 4102444800}


class ConCarpeta(unittest.TestCase):
    def setUp(self):
        self.dist = tempfile.mkdtemp(prefix="prueba_release_")
        self.addCleanup(shutil.rmtree, self.dist, True)
        self.carpeta = os.path.join(self.dist, "Release")
        os.makedirs(self.carpeta)
        self.sha = {}
        for ext, contenido in (("exe", b"exe de prueba"), ("zip", b"zip de prueba")):
            ruta = os.path.join(self.carpeta, f"{NOMBRE}.{ext}")
            with open(ruta, "wb") as f:
                f.write(contenido)
            self.sha[ext] = hashlib.sha256(contenido).hexdigest()
            with open(ruta + ".sha256", "w") as f:
                f.write(f"{self.sha[ext]} *{NOMBRE}.{ext}\n")
        os.makedirs(os.path.join(self.dist, "VerificadorDahua"))
        with open(os.path.join(self.dist, "VerificadorDahua", "version.txt"), "w") as f:
            f.write("abc1234 2099-01-01 10:00 (compilado 2099-01-01 10:01)\n")


class Archivos(ConCarpeta):
    def test_los_cuatro_archivos(self):
        d = pr.archivos_release(self.carpeta)
        self.assertEqual((d["nombre"], d["sha_exe"], d["sha_zip"]),
                         (NOMBRE, self.sha["exe"], self.sha["zip"]))

    def test_algo_de_mas_no_se_publica(self):
        open(os.path.join(self.carpeta, "historial_p2p.json"), "w").close()
        with self.assertRaisesRegex(pr.Error, "historial_p2p.json"):
            pr.archivos_release(self.carpeta)

    def test_falta_uno(self):
        os.remove(os.path.join(self.carpeta, f"{NOMBRE}.zip.sha256"))
        with self.assertRaises(pr.Error):
            pr.archivos_release(self.carpeta)

    def test_huella_distinta(self):
        with open(os.path.join(self.carpeta, f"{NOMBRE}.exe"), "ab") as f:
            f.write(b"cambiado")
        with self.assertRaisesRegex(pr.Error, "no coincide"):
            pr.archivos_release(self.carpeta)


class Veredicto(unittest.TestCase):
    def test_resumen_cuenta_como_la_web(self):
        r = pr.resumen(resultados(3, total=60))
        self.assertEqual((r["detectan"], r["total"], r["microsoft"]), (3, 60, None))

    def test_defender_bloquea(self):
        exe = pr.resumen(resultados(2, microsoft=True))
        motivos = pr.veredicto(exe, pr.resumen(resultados(0)))
        self.assertTrue(any("Microsoft Defender" in m for m in motivos))

    def test_limites(self):
        self.assertEqual(pr.veredicto(pr.resumen(resultados(15)), pr.resumen(resultados(5))), [])
        motivos = pr.veredicto(pr.resumen(resultados(16)), pr.resumen(resultados(6)))
        self.assertEqual(len(motivos), 2)


class VirusTotal(ConCarpeta):
    def test_si_ya_estaba_no_sube(self):
        llamadas = []

        def peticion(metodo, url, clave, datos=None, cab=None):
            llamadas.append((metodo, url))
            return 200, {"data": {"attributes": resultados(1)}}
        a = pr.analizar_archivo(os.path.join(self.carpeta, f"{NOMBRE}.exe"), self.sha["exe"],
                                CLAVE, peticion, lambda s: None, lambda *_: None)
        self.assertEqual(len(llamadas), 1)
        self.assertIn("last_analysis_results", a)

    def test_sube_y_espera(self):
        llamadas = []
        estados = iter(["queued", "in-progress", "completed"])
        respuestas = {"files/" + self.sha["exe"]: [(404, {}), (200, {"data": {
            "attributes": resultados(4)}})]}

        def peticion(metodo, url, clave, datos=None, cab=None):
            llamadas.append(metodo + " " + url.rsplit("/v3/", 1)[-1])
            self.assertEqual(clave, CLAVE)
            if url.endswith("upload_url"):
                return 200, {"data": "https://subida.invalid/x"}
            if metodo == "POST":
                self.assertIn(b"exe de prueba", datos)
                self.assertIn("multipart/form-data", cab["Content-Type"])
                return 200, {"data": {"id": "ANALISIS"}}
            if "/analyses/" in url:
                return 200, {"data": {"attributes": {"status": next(estados)}}}
            return respuestas["files/" + self.sha["exe"]].pop(0)
        pausas = []
        a = pr.analizar_archivo(os.path.join(self.carpeta, f"{NOMBRE}.exe"), self.sha["exe"],
                                CLAVE, peticion, pausas.append, lambda *_: None)
        self.assertEqual(pr.resumen(a)["detectan"], 4)
        self.assertEqual(llamadas[2], "POST https://subida.invalid/x")
        self.assertTrue(all(p == pr.PAUSA for p in pausas))

    def test_clave_mala(self):
        with self.assertRaisesRegex(pr.Error, "rechaza la clave"):
            pr.analizar_archivo(os.path.join(self.carpeta, f"{NOMBRE}.exe"), self.sha["exe"],
                                CLAVE, lambda *a, **k: (401, {}), lambda s: None,
                                lambda *_: None)


class Notas(unittest.TestCase):
    def test_actualiza_nombres_huellas_y_virustotal(self):
        datos = {"nombre": NOMBRE, "sha_exe": "e" * 64, "sha_zip": "f" * 64}
        exe = pr.resumen(resultados(2, total=70))
        zip_ = pr.resumen(resultados(0, total=64))
        t = pr.notas_actualizadas(NOTAS, datos, exe, zip_)
        self.assertNotIn("20990100", t)
        self.assertIn("e" * 64 + "  " + NOMBRE + ".exe", t)
        self.assertIn("(en VirusTotal, 2 de 70: Motor00 y Motor01; Microsoft Defender no lo "
                      "marca)", t)
        self.assertIn("(on VirusTotal, 2 of 70: Motor00 and Motor01; Microsoft Defender does "
                      "not flag it)", t)
        self.assertIn("(en VirusTotal, 0 de 64 avisos genéricos)", t)
        self.assertIn("Análisis de VirusTotal: [.exe](https://www.virustotal.com/gui/file/"
                      + "e" * 64 + ")", t)
        self.assertIn("VirusTotal analysis: [.exe]", t)
        # otra vez sobre el resultado: no duplica las líneas de enlaces
        t2 = pr.notas_actualizadas(t, datos, exe, zip_)
        self.assertEqual(t2.count("Análisis de VirusTotal:"), 1)

    def test_con_defender_no_hay_notas(self):
        with self.assertRaisesRegex(pr.Error, "Microsoft Defender"):
            pr.notas_actualizadas(NOTAS, {"nombre": NOMBRE, "sha_exe": "e" * 64,
                                          "sha_zip": "f" * 64},
                                  pr.resumen(resultados(1, microsoft=True)),
                                  pr.resumen(resultados(0)))

    def test_forma_inesperada(self):
        with self.assertRaisesRegex(pr.Error, "revísalas a mano"):
            pr.notas_actualizadas("otra cosa", {"nombre": NOMBRE, "sha_exe": "e" * 64,
                                                "sha_zip": "f" * 64},
                                  pr.resumen(resultados(0)), pr.resumen(resultados(0)))


class Ejecutar:
    """git y gh falsos: apunta las órdenes y contesta lo que haga falta."""

    def __init__(self, release_existe=True, en_main=True, publicados=None):
        self.ordenes = []
        self.release_existe, self.en_main = release_existe, en_main
        self.publicados = publicados

    def __call__(self, cmd, **kw):
        self.ordenes.append(cmd)
        sale = SimpleNamespace(returncode=0, stdout="", stderr="")
        if cmd[:2] == ["git", "rev-parse"]:
            sale.stdout = "abc1234" + "0" * 33 + "\n"
        elif cmd[:2] == ["git", "merge-base"]:
            sale.returncode = 0 if self.en_main else 1
        elif cmd[1:3] == ["release", "view"] and "[.assets[].name]" in cmd:
            sale.returncode = 0 if self.release_existe else 1
            sale.stdout = json.dumps(["VerificadorDahua_20990100.exe"])
        elif cmd[1:3] == ["release", "view"]:
            sale.stdout = json.dumps(self.publicados)
        return sale


class Publicar(ConCarpeta):
    def _informe(self, ok=True, sha_exe=None):
        with open(pr.ruta_informe(NOMBRE, self.dist), "w") as f:
            json.dump({"sha_exe": sha_exe or self.sha["exe"], "sha_zip": self.sha["zip"],
                       "ok": ok, "motivos": [] if ok else ["Microsoft Defender detecta"]}, f)
        with open(os.path.join(self.dist, "notas_release.md"), "w") as f:
            f.write("notas")

    def _args(self):
        return argparse.Namespace(carpeta=self.carpeta, etiqueta="v1.0.0")

    def _publicados(self):
        return [{"name": n, "size": os.path.getsize(os.path.join(self.carpeta, n))}
                for n in os.listdir(self.carpeta)]

    def test_sin_analisis_no_publica(self):
        e = Ejecutar()
        with self.assertRaisesRegex(pr.Error, "Primero «analizar»"):
            pr.paso_publicar(self._args(), gh="gh", ejecutar=e)
        self.assertEqual(e.ordenes, [])

    def test_analisis_que_no_paso_no_publica(self):
        self._informe(ok=False)
        with self.assertRaisesRegex(pr.Error, "no pasó"):
            pr.paso_publicar(self._args(), gh="gh", ejecutar=Ejecutar())

    def test_archivos_cambiados_no_publica(self):
        self._informe(sha_exe="9" * 64)
        with self.assertRaisesRegex(pr.Error, "cambiaron"):
            pr.paso_publicar(self._args(), gh="gh", ejecutar=Ejecutar())

    def test_commit_sin_subir_no_publica(self):
        self._informe()
        e = Ejecutar(en_main=False)
        with self.assertRaisesRegex(pr.Error, "sube main"):
            pr.paso_publicar(self._args(), gh="gh", ejecutar=e)
        self.assertFalse(any(c[0] == "gh" for c in e.ordenes))

    def test_sobreescribe_la_release(self):
        self._informe()
        e = Ejecutar(publicados=self._publicados())
        self.assertEqual(pr.paso_publicar(self._args(), gh="gh", ejecutar=e), 0)
        textos = [" ".join(os.path.basename(x) for x in c) for c in e.ordenes]
        self.assertIn("git tag -f v1.0.0 abc1234" + "0" * 33, textos)
        self.assertIn(["git", "push", "-f", "origin", "refs/tags/v1.0.0"], e.ordenes)
        self.assertTrue(any(t.startswith("gh release upload v1.0.0") and "--clobber" in t
                            for t in textos))
        self.assertIn("gh release delete-asset v1.0.0 VerificadorDahua_20990100.exe -y", textos)
        self.assertTrue(any(t.startswith("gh release edit v1.0.0 --notes-file") for t in textos))

    def test_crea_si_no_existe(self):
        self._informe()
        e = Ejecutar(release_existe=False, publicados=self._publicados())
        pr.paso_publicar(self._args(), gh="gh", ejecutar=e)
        crear = [c for c in e.ordenes if c[1:3] == ["release", "create"]]
        self.assertEqual(len(crear), 1)
        self.assertIn("--target", crear[0])
        self.assertFalse(any(c[:2] == ["git", "tag"] for c in e.ordenes))

    def test_comprueba_lo_publicado(self):
        self._informe()
        with self.assertRaisesRegex(pr.Error, "distinta"):
            pr.paso_publicar(self._args(), gh="gh", ejecutar=Ejecutar(publicados=[]))


class Clave(unittest.TestCase):
    def test_sin_clave(self):
        vacio = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, vacio, True)
        with mock.patch.dict(os.environ, {"VT_API_KEY": "", "LOCALAPPDATA": vacio}):
            with self.assertRaisesRegex(pr.Error, "Falta la clave"):
                pr.clave_api()

    def test_por_variable(self):
        with mock.patch.dict(os.environ, {"VT_API_KEY": CLAVE}):
            self.assertEqual(pr.clave_api(), CLAVE)


class Etiqueta(unittest.TestCase):
    def test_sale_de_version_info(self):
        import version_info
        esperada = "v" + ".".join(map(str, version_info.VERSION[:3]))
        self.assertEqual(pr.etiqueta_por_defecto(), esperada)



class Apartar(ConCarpeta):
    def test_mueve_todo_sin_borrar(self):
        anteriores = os.path.join(self.dist, "Release_anteriores")
        os.makedirs(anteriores)
        with open(os.path.join(anteriores, f"{NOMBRE}.exe"), "wb") as f:
            f.write(b"de antes")
        self.assertEqual(pr.apartar_anteriores(self.carpeta, escribir=lambda *_: None), 4)
        self.assertEqual(os.listdir(self.carpeta), [])
        self.assertEqual(sorted(os.listdir(anteriores)),
                         sorted([f"{NOMBRE}.exe", f"{NOMBRE}_2.exe", f"{NOMBRE}.exe.sha256",
                                 f"{NOMBRE}.zip", f"{NOMBRE}.zip.sha256"]))
        with open(os.path.join(anteriores, f"{NOMBRE}.exe"), "rb") as f:
            self.assertEqual(f.read(), b"de antes")

    def test_sin_carpeta(self):
        self.assertEqual(pr.apartar_anteriores(os.path.join(self.dist, "no"), print), 0)


class Comprobar(ConCarpeta):
    def _args(self):
        return argparse.Namespace(carpeta=self.carpeta)

    def test_todo_bien(self):
        with mock.patch.dict(os.environ, {"VT_API_KEY": CLAVE}):
            self.assertEqual(pr.paso_comprobar(self._args(), gh="gh", ejecutar=Ejecutar()), 0)

    def test_falta_subir_main(self):
        with mock.patch.dict(os.environ, {"VT_API_KEY": CLAVE}):
            self.assertEqual(pr.paso_comprobar(self._args(), gh="gh",
                                               ejecutar=Ejecutar(en_main=False)), 3)

    def test_gh_sin_sesion_y_sin_clave(self):
        e = Ejecutar()
        normal = e.__call__

        def sin_sesion(cmd, **kw):
            sale = normal(cmd, **kw)
            if cmd[1:3] == ["auth", "status"]:
                sale.returncode = 1
            return sale
        vacio = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, vacio, True)
        with mock.patch.dict(os.environ, {"VT_API_KEY": "", "LOCALAPPDATA": vacio}):
            with self.assertRaisesRegex(pr.Error, "gh auth login.*clave de VirusTotal"):
                pr.paso_comprobar(self._args(), gh="gh", ejecutar=sin_sesion)

    def test_publicar_toma_la_etiqueta_por_defecto(self):
        with open(pr.ruta_informe(NOMBRE, self.dist), "w") as f:
            json.dump({"sha_exe": self.sha["exe"], "sha_zip": self.sha["zip"], "ok": True}, f)
        with open(os.path.join(self.dist, "notas_release.md"), "w") as f:
            f.write("notas")
        publicados = [{"name": n, "size": os.path.getsize(os.path.join(self.carpeta, n))}
                      for n in os.listdir(self.carpeta)]
        e = Ejecutar(release_existe=False, publicados=publicados)
        pr.paso_publicar(argparse.Namespace(carpeta=self.carpeta, etiqueta=None), gh="gh",
                         ejecutar=e)
        crear = [c for c in e.ordenes if c[1:3] == ["release", "create"]][0]
        self.assertEqual(crear[3], pr.etiqueta_por_defecto())


if __name__ == "__main__":
    unittest.main()
