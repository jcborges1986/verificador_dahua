"""Publicar la Release de GitHub solo después de pasarla por VirusTotal (pedido 11/12/2026).

Dos pasos, para que nada se publique sin mirar el resultado:

    python tools\\publicar_release.py analizar
        Comprueba dist\\Release (el .exe, el .zip y sus .sha256, nada más), sube el .exe y el
        .zip a VirusTotal (si ya estaban, usa su análisis), espera el resultado y decide si se
        puede publicar. Deja en dist\\ (fuera de Release):
          virustotal_<nombre>.json   el resultado (lo que mira «publicar»)
          notas_release.md           las notas de la Release, con huellas y VirusTotal al día
        No publica nada.

    python tools\\publicar_release.py publicar [--etiqueta v1.0.0]
        Solo si «analizar» dio OK para ESOS MISMOS archivos (mismas huellas) y si el commit
        con el que se compiló (dist\\VerificadorDahua\\version.txt) ya está en origin/main.
        Si la etiqueta ya tiene Release, la sobreescribe (mueve la etiqueta a ese commit,
        cambia los archivos y las notas); si no, crea la Release. Sin --etiqueta, la de
        la versión de tools\\version_info.py (VERSION = (1, 0, 0, 0) -> v1.0.0).

Y para build.bat (al final pregunta si subir a GitHub y, si sí, hace todo esto):

    python tools\\publicar_release.py comprobar   ¿gh con sesión, clave de VirusTotal y el
                                                 commit compilado en origin/main? (3 = falta
                                                 subir main)
    python tools\\publicar_release.py apartar     mueve lo que haya en dist\\Release a
                                                 dist\\Release_anteriores (no borra nada)
    python tools\\publicar_release.py etiqueta    escribe la etiqueta por defecto (v1.0.0)

Se bloquea si Microsoft Defender lo detecta (es el antivirus que verán casi todos los que
lo descarguen) o si lo detectan más antivirus que el límite (--max-exe, --max-zip; la
v1.0.0 dio 11/66 el .exe y 2/65 el .zip, falsos positivos del lanzador).

La clave de la API de VirusTotal se lee de %LOCALAPPDATA%\\DahuaAuditor\\vt_api_key.txt (o de
la variable VT_API_KEY); nunca se muestra. Lo que se sube a VirusTotal queda allí y lo ven
sus clientes: por eso solo se suben los dos archivos de la Release, que van a ser públicos.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(RAIZ, "dist")
RELEASE = os.path.join(DIST, "Release")
NOTAS = os.path.join(DIST, "notas_release.md")
API = "https://www.virustotal.com/api/v3"
MAX_EXE, MAX_ZIP = 15, 5
MOTOR_BLOQUEA = "Microsoft"
PAUSA = 30          # la API gratuita deja 4 peticiones por minuto
ESPERA_MAX = 30 * 60
_RE_NOMBRE = re.compile(r"^(VerificadorDahua_\d{8})\.(exe|zip)(\.sha256)?$")


class Error(Exception):
    pass


# ---------------------------------------------------------------- archivos

def sha256_de(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def archivos_release(carpeta=RELEASE):
    """{'nombre': 'VerificadorDahua_AAAAMMDD', 'exe': ruta, 'zip': ruta, 'sha_exe', 'sha_zip'}.
    Error si en la carpeta hay algo más (informes, registros, un historial...) o si una
    huella no coincide con su .sha256."""
    if not os.path.isdir(carpeta):
        raise Error(f"No existe {carpeta}: compila antes con build.bat.")
    nombres = sorted(os.listdir(carpeta))
    raros = [n for n in nombres if not _RE_NOMBRE.match(n)]
    if raros:
        raise Error(f"En {carpeta} hay archivos que no son de la Release: {', '.join(raros)}. "
                    "Quítalos antes (no deben publicarse).")
    raices = {_RE_NOMBRE.match(n).group(1) for n in nombres}
    esperados = {f"{r}.{e}{s}" for r in raices for e in ("exe", "zip") for s in ("", ".sha256")}
    if len(raices) != 1 or set(nombres) != esperados:
        raise Error(f"En {carpeta} tiene que haber un .exe, un .zip y sus dos .sha256 de la "
                    f"misma fecha; hay: {', '.join(nombres) or 'nada'}.")
    raiz = raices.pop()
    datos = {"nombre": raiz}
    for ext in ("exe", "zip"):
        ruta = os.path.join(carpeta, f"{raiz}.{ext}")
        huella = sha256_de(ruta)
        with open(ruta + ".sha256", encoding="utf-8") as f:
            partes = f.read().split()
        anotada = partes[0].lower() if partes else ""
        if anotada != huella:
            raise Error(f"La huella de {raiz}.{ext} no coincide con su .sha256.")
        datos[ext], datos["sha_" + ext] = ruta, huella
    return datos


# ---------------------------------------------------------------- VirusTotal

def clave_api():
    clave = os.environ.get("VT_API_KEY", "").strip()
    if not clave:
        ruta = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"),
                            "DahuaAuditor", "vt_api_key.txt")
        try:
            with open(ruta, encoding="ascii", errors="ignore") as f:
                clave = f.read().strip()
        except OSError:
            pass
    if not re.fullmatch(r"[0-9a-fA-F]{64}", clave or ""):
        raise Error("Falta la clave de VirusTotal: guárdala en "
                    "%LOCALAPPDATA%\\DahuaAuditor\\vt_api_key.txt (o en VT_API_KEY).")
    return clave


def _peticion(metodo, url, clave, datos=None, cabeceras=None):
    """(código HTTP, JSON). Aparte para poder simularla en las pruebas."""
    cab = {"x-apikey": clave, "accept": "application/json"}
    cab.update(cabeceras or {})
    req = urllib.request.Request(url, data=datos, headers=cab, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        cuerpo = e.read()
        try:
            return e.code, json.loads(cuerpo or b"{}")
        except ValueError:
            return e.code, {}


def _multipart(ruta):
    limite = uuid.uuid4().hex
    with open(ruta, "rb") as f:
        contenido = f.read()
    cuerpo = (f"--{limite}\r\nContent-Disposition: form-data; name=\"file\"; "
              f"filename=\"{os.path.basename(ruta)}\"\r\n"
              f"Content-Type: application/octet-stream\r\n\r\n").encode() + contenido + \
        f"\r\n--{limite}--\r\n".encode()
    return cuerpo, {"Content-Type": f"multipart/form-data; boundary={limite}"}


def _esperar(segundos, dormir):
    dormir(segundos)


def analizar_archivo(ruta, huella, clave, peticion=_peticion, dormir=time.sleep,
                     escribir=print):
    """El último análisis de VirusTotal del archivo (sus 'attributes'); si no estaba, lo sube
    y espera a que terminen todos los antivirus."""
    nombre = os.path.basename(ruta)
    codigo, datos = peticion("GET", f"{API}/files/{huella}", clave)
    if codigo == 401 or codigo == 403:
        raise Error("VirusTotal rechaza la clave (¿bien copiada?).")
    if codigo == 200 and (datos.get("data") or {}).get("attributes", {}).get(
            "last_analysis_results"):
        escribir(f"[i] {nombre}: ya estaba en VirusTotal; uso su último análisis.")
        return datos["data"]["attributes"]
    if codigo not in (200, 404):
        raise Error(f"VirusTotal contestó {codigo} al consultar {nombre}.")
    escribir(f"[i] {nombre}: subiendo a VirusTotal ({os.path.getsize(ruta) // 1048576} MB)...")
    _esperar(PAUSA, dormir)
    codigo, datos = peticion("GET", f"{API}/files/upload_url", clave)
    if codigo != 200 or not datos.get("data"):
        raise Error(f"VirusTotal no dio dirección de subida ({codigo}).")
    cuerpo, cab = _multipart(ruta)
    codigo, datos = peticion("POST", datos["data"], clave, cuerpo, cab)
    analisis = (datos.get("data") or {}).get("id")
    if codigo != 200 or not analisis:
        raise Error(f"VirusTotal no aceptó {nombre} ({codigo}).")
    inicio = time.monotonic()
    while True:
        _esperar(PAUSA, dormir)
        codigo, datos = peticion("GET", f"{API}/analyses/{analisis}", clave)
        estado = ((datos.get("data") or {}).get("attributes") or {}).get("status")
        if estado == "completed":
            break
        if time.monotonic() - inicio > ESPERA_MAX:
            raise Error(f"VirusTotal no terminó de analizar {nombre} en "
                        f"{ESPERA_MAX // 60} min; repite «analizar» más tarde.")
        escribir(f"    {nombre}: {estado or 'esperando'}...")
    _esperar(PAUSA, dormir)
    codigo, datos = peticion("GET", f"{API}/files/{huella}", clave)
    if codigo != 200:
        raise Error(f"VirusTotal no da el resultado de {nombre} ({codigo}).")
    return datos["data"]["attributes"]


def resumen(atributos):
    """{'detectan': n, 'total': n, 'motores': {motor: nombre}, 'sospechosos': {...},
    'microsoft': nombre|None}. Total = antivirus que dieron resultado (como «11/66» en la
    web); los que no admiten el tipo o no contestaron no cuentan."""
    resultados = atributos.get("last_analysis_results") or {}
    motores, sospechosos, total = {}, {}, 0
    for motor, r in resultados.items():
        categoria = r.get("category")
        if categoria in ("malicious", "suspicious", "undetected", "harmless"):
            total += 1
        if categoria == "malicious":
            motores[motor] = r.get("result") or "?"
        elif categoria == "suspicious":
            sospechosos[motor] = r.get("result") or "?"
    microsoft = next((n for m, n in {**motores, **sospechosos}.items()
                      if m.lower().startswith(MOTOR_BLOQUEA.lower())), None)
    return {"detectan": len(motores), "total": total, "motores": dict(sorted(motores.items())),
            "sospechosos": dict(sorted(sospechosos.items())), "microsoft": microsoft,
            "fecha": atributos.get("last_analysis_date")}


def veredicto(res_exe, res_zip, max_exe=MAX_EXE, max_zip=MAX_ZIP):
    """Lista de motivos para NO publicar (vacía = se puede)."""
    motivos = []
    for nombre, res, maximo in ((".exe", res_exe, max_exe), (".zip", res_zip, max_zip)):
        if res["microsoft"]:
            motivos.append(f"Microsoft Defender detecta el {nombre} ({res['microsoft']})")
        if res["detectan"] > maximo:
            motivos.append(f"el {nombre} lo detectan {res['detectan']} antivirus "
                           f"(límite {maximo})")
    return motivos


# ---------------------------------------------------------------- notas

def _y(lista, conjuncion):
    lista = list(lista)
    if len(lista) <= 1:
        return "".join(lista)
    return ", ".join(lista[:-1]) + f" {conjuncion} " + lista[-1]


def enlace(huella):
    return f"https://www.virustotal.com/gui/file/{huella}"


def notas_actualizadas(texto, datos, res_exe, res_zip):
    """Las notas de la Release anterior con los nombres, las huellas y VirusTotal al día.
    Error si el texto no tiene la forma esperada (para no publicar notas a medias)."""
    raiz = datos["nombre"]
    if res_exe.get("microsoft") or res_zip.get("microsoft"):
        # Las notas dicen que Microsoft Defender no lo marca: no se pueden dejar así.
        raise Error("Microsoft Defender lo detecta: las notas dirían lo contrario.")

    def una(patron, nuevo, flags=0):
        nonlocal texto
        texto, n = re.subn(patron, lambda _m: nuevo, texto, flags=flags)
        if n != 1:
            raise Error(f"Las notas no tienen la forma esperada ({patron[:50]}...): "
                        "revísalas a mano.")

    texto = re.sub(r"VerificadorDahua_\d{8}", raiz, texto)
    for ext in ("exe", "zip"):
        una(rf"^[0-9a-f]{{64}}  {re.escape(raiz)}\.{ext}$",
            f"{datos['sha_' + ext]}  {raiz}.{ext}", re.M)
    me, mz = res_exe["motores"], res_zip["motores"]
    lista_es = (": " + _y(me, "y")) if me else ""
    lista_en = (": " + _y(me, "and")) if me else ""
    zip_es = (": " + _y(mz, "y")) if mz else ""
    zip_en = (": " + _y(mz, "and")) if mz else ""
    una(r"\(en VirusTotal, \d+ de \d+[^;()]*; Microsoft Defender no lo marca\)",
        f"(en VirusTotal, {res_exe['detectan']} de {res_exe['total']}{lista_es}; "
        f"Microsoft Defender no lo marca)")
    una(r"\(on VirusTotal, \d+ of \d+[^;()]*; Microsoft Defender does not flag it\)",
        f"(on VirusTotal, {res_exe['detectan']} of {res_exe['total']}{lista_en}; "
        f"Microsoft Defender does not flag it)")
    una(r"\(en VirusTotal, \d+ de \d+ avisos genéricos[^()]*\)",
        f"(en VirusTotal, {res_zip['detectan']} de {res_zip['total']} avisos genéricos{zip_es})")
    una(r"\(on VirusTotal, \d+ of \d+ generic detections[^()]*\)",
        f"(on VirusTotal, {res_zip['detectan']} of {res_zip['total']} generic "
        f"detections{zip_en})")
    exe, zip_ = enlace(datos["sha_exe"]), enlace(datos["sha_zip"])
    linea_es = f"Análisis de VirusTotal: [.exe]({exe}) · [.zip]({zip_})"
    linea_en = f"VirusTotal analysis: [.exe]({exe}) · [.zip]({zip_})"
    for patron, linea, ancla in (
            (r"^Análisis de VirusTotal: .*$", linea_es, r"^En PowerShell: .*$"),
            (r"^VirusTotal analysis: .*$", linea_en, r"^SHA-256 hashes are listed above.*$")):
        if re.search(patron, texto, re.M):
            una(patron, linea, re.M)
        else:
            texto, n = re.subn(ancla, lambda m: m.group(0) + "\n\n" + linea, texto, count=1,
                               flags=re.M)
            if n != 1:
                raise Error("Las notas no tienen la forma esperada: revísalas a mano.")
    return texto.rstrip() + "\n"


# ---------------------------------------------------------------- git / gh

def _ejecutar(cmd, **kw):
    return subprocess.run(cmd, cwd=RAIZ, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", **kw)


def _ruta_gh():
    for ruta in ("gh", r"C:\Program Files\GitHub CLI\gh.exe"):
        try:
            if _ejecutar([ruta, "--version"]).returncode == 0:
                return ruta
        except OSError:
            continue
    raise Error("No encuentro gh (GitHub CLI).")


def notas_anteriores(gh, ejecutar=_ejecutar):
    r = ejecutar([gh, "release", "view", "--json", "body", "-q", ".body"])
    if r.returncode != 0 or not r.stdout.strip():
        raise Error("No pude leer las notas de la última Release (¿gh con sesión?).")
    return r.stdout


def commit_compilado(dist=DIST, ejecutar=_ejecutar):
    """El commit con el que se compiló (version.txt), completo."""
    try:
        with open(os.path.join(dist, "VerificadorDahua", "version.txt"), encoding="utf-8") as f:
            corto = f.read().split()[0]
    except (OSError, IndexError):
        raise Error("No encuentro dist\\VerificadorDahua\\version.txt: compila con build.bat.")
    r = ejecutar(["git", "rev-parse", "--verify", corto + "^{commit}"])
    if r.returncode != 0:
        raise Error(f"El commit {corto} de version.txt no está en este repo.")
    return r.stdout.strip()


def etiqueta_por_defecto():
    """v<mayor>.<menor>.<parche> de tools/version_info.py (la versión que lleva el .exe)."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import version_info
    return "v" + ".".join(str(n) for n in version_info.VERSION[:3])


def apartar_anteriores(carpeta=RELEASE, escribir=print):
    """Mueve todo lo que haya en dist\\Release a dist\\Release_anteriores (si un nombre ya
    está allí, le añade _2, _3...): así la Release nueva va sola y no se borra nada."""
    if not os.path.isdir(carpeta):
        return 0
    destino = os.path.join(os.path.dirname(carpeta), "Release_anteriores")
    movidos = 0
    for nombre in sorted(os.listdir(carpeta)):
        os.makedirs(destino, exist_ok=True)
        base, ext = os.path.splitext(nombre)
        if ext == ".sha256":
            base, ext2 = os.path.splitext(base)
            ext = ext2 + ext
        nuevo, n = os.path.join(destino, nombre), 1
        while os.path.exists(nuevo):
            n += 1
            nuevo = os.path.join(destino, f"{base}_{n}{ext}")
        os.replace(os.path.join(carpeta, nombre), nuevo)
        movidos += 1
    if movidos:
        escribir(f"[i] {movidos} archivo(s) de compilaciones anteriores movidos a {destino}.")
    return movidos


def paso_comprobar(args, gh=None, ejecutar=_ejecutar):
    """Antes de gastar tiempo en VirusTotal: ¿gh instalado y con sesión? ¿Clave de
    VirusTotal? ¿El commit compilado ya está en origin/main? 0 = todo bien; 3 = solo falta
    subir main (build.bat ofrece hacerlo); Error con lo que falta si no."""
    faltan = []
    try:
        gh = gh or _ruta_gh()
    except Error:
        gh = None
        faltan.append("GitHub CLI (gh): instálalo con «winget install GitHub.cli»")
    if gh and ejecutar([gh, "auth", "status"]).returncode != 0:
        faltan.append("sesión de gh: ejecuta «gh auth login»")
    try:
        clave_api()
    except Error as ex:
        faltan.append(str(ex).rstrip("."))
    if faltan:
        raise Error("Para subir a GitHub falta: " + "; ".join(faltan) + ".")
    commit = commit_compilado(os.path.dirname(args.carpeta), ejecutar)
    cambios = ejecutar(["git", "status", "--porcelain", "--untracked-files=no"])
    if cambios.returncode == 0 and cambios.stdout.strip():
        print("[!] Hay cambios sin commit en el repositorio: la Release apuntará al commit "
              f"{commit[:7]}, que no los tiene.")
    print(f"[i] gh con sesión y clave de VirusTotal guardada. Compilado con {commit[:7]}; "
          f"etiqueta {etiqueta_por_defecto()}.")
    ejecutar(["git", "fetch", "-q", "origin", "main"])
    if ejecutar(["git", "merge-base", "--is-ancestor", commit, "origin/main"]).returncode != 0:
        print(f"[!] El commit {commit[:7]} todavía no está en GitHub (origin/main).")
        return 3
    return 0


# ---------------------------------------------------------------- pasos

def ruta_informe(nombre, dist=DIST):
    return os.path.join(dist, f"virustotal_{nombre}.json")


def paso_analizar(args, peticion=_peticion, dormir=time.sleep, gh=None, ejecutar=_ejecutar):
    datos = archivos_release(args.carpeta)
    clave = clave_api()
    res = {}
    for ext in ("exe", "zip"):
        atributos = analizar_archivo(datos[ext], datos["sha_" + ext], clave, peticion, dormir)
        res[ext] = resumen(atributos)
    motivos = veredicto(res["exe"], res["zip"], args.max_exe, args.max_zip)
    dist = os.path.dirname(args.carpeta)
    for ext in ("exe", "zip"):
        r = res[ext]
        print(f"\n{datos['nombre']}.{ext}: {r['detectan']} de {r['total']} antivirus lo detectan"
              f" — {enlace(datos['sha_' + ext])}")
        for motor, nombre in r["motores"].items():
            print(f"    {motor}: {nombre}")
        for motor, nombre in r["sospechosos"].items():
            print(f"    (sospechoso) {motor}: {nombre}")
    try:
        texto = notas_actualizadas(notas_anteriores(gh or _ruta_gh(), ejecutar), datos,
                                   res["exe"], res["zip"])
        with open(os.path.join(dist, "notas_release.md"), "w", encoding="utf-8") as f:
            f.write(texto)
        print("\n[i] Notas preparadas en dist\\notas_release.md (revísalas antes de publicar).")
    except Error as ex:
        motivos.append(f"notas: {ex}")
    informe = {"nombre": datos["nombre"], "sha_exe": datos["sha_exe"],
               "sha_zip": datos["sha_zip"], "exe": res["exe"], "zip": res["zip"],
               "motivos": motivos, "ok": not motivos, "analizado": time.time()}
    with open(ruta_informe(datos["nombre"], dist), "w", encoding="utf-8") as f:
        json.dump(informe, f, ensure_ascii=False, indent=1)
    if motivos:
        print("\n[!] NO SE PUEDE PUBLICAR: " + "; ".join(motivos) + ".")
        return 1
    detecciones = res["exe"]["detectan"] + res["zip"]["detectan"]
    if detecciones:
        print(f"\n[!] OJO: hay detecciones (.exe {res['exe']['detectan']} de "
              f"{res['exe']['total']}, .zip {res['zip']['detectan']} de {res['zip']['total']}; "
              "lista arriba). Están dentro del límite, pero míralas antes de publicar.")
    print("\n[OK] Pasa la revisión de VirusTotal. Para publicar: "
          "python tools\\publicar_release.py publicar")
    return 0


def paso_publicar(args, gh=None, ejecutar=_ejecutar):
    datos = archivos_release(args.carpeta)
    dist = os.path.dirname(args.carpeta)
    try:
        with open(ruta_informe(datos["nombre"], dist), encoding="utf-8") as f:
            informe = json.load(f)
    except (OSError, ValueError):
        raise Error("Primero «analizar»: no hay análisis de VirusTotal de esta Release.")
    if (informe.get("sha_exe"), informe.get("sha_zip")) != (datos["sha_exe"], datos["sha_zip"]):
        raise Error("Los archivos cambiaron desde el análisis de VirusTotal: «analizar» otra vez.")
    if not informe.get("ok"):
        raise Error("El análisis de VirusTotal no pasó: "
                    + ("; ".join(informe.get("motivos") or []) or "revisa las notas") + ".")
    notas = os.path.join(dist, "notas_release.md")
    if not os.path.isfile(notas):
        raise Error("Falta dist\\notas_release.md: «analizar» otra vez.")
    commit = commit_compilado(dist, ejecutar)
    ejecutar(["git", "fetch", "-q", "origin", "main"])
    if ejecutar(["git", "merge-base", "--is-ancestor", commit, "origin/main"]).returncode != 0:
        raise Error(f"El commit {commit[:7]} con el que se compiló no está en origin/main: "
                    "sube main antes de publicar.")
    gh = gh or _ruta_gh()
    archivos = [datos[e] + s for e in ("exe", "zip") for s in ("", ".sha256")]
    etiqueta = getattr(args, "etiqueta", None) or etiqueta_por_defecto()
    existe = ejecutar([gh, "release", "view", etiqueta, "--json", "assets",
                       "-q", "[.assets[].name]"])

    def hacer(cmd):
        r = ejecutar(cmd)
        if r.returncode != 0:
            raise Error(f"Falló «{' '.join(os.path.basename(c) for c in cmd[:3])}»: "
                        f"{(r.stderr or r.stdout).strip()[:300]}")
        return r
    if existe.returncode == 0:
        viejos = json.loads(existe.stdout or "[]")
        print(f"[i] La Release {etiqueta} ya existe: la sobreescribo con {datos['nombre']}.")
        hacer(["git", "tag", "-f", etiqueta, commit])
        hacer(["git", "push", "-f", "origin", f"refs/tags/{etiqueta}"])
        hacer([gh, "release", "upload", etiqueta, *archivos, "--clobber"])
        nuevos = {os.path.basename(a) for a in archivos}
        for nombre in viejos:
            if nombre not in nuevos:
                hacer([gh, "release", "delete-asset", etiqueta, nombre, "-y"])
        hacer([gh, "release", "edit", etiqueta, "--notes-file", notas])
    else:
        print(f"[i] Creo la Release {etiqueta} con {datos['nombre']}.")
        hacer([gh, "release", "create", etiqueta, *archivos, "--target", commit,
               "--title", f"Verificador Dahua {etiqueta.lstrip('v')}", "--notes-file", notas])
    final = hacer([gh, "release", "view", etiqueta, "--json", "assets",
                   "-q", "[.assets[] | {name, size}]"])
    publicados = {a["name"]: a["size"] for a in json.loads(final.stdout or "[]")}
    esperados = {os.path.basename(a): os.path.getsize(a) for a in archivos}
    if publicados != esperados:
        raise Error(f"La Release quedó distinta de lo esperado: {publicados}")
    print(f"[OK] Release {etiqueta} publicada: {', '.join(sorted(esperados))}.")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="paso", required=True)
    a = sub.add_parser("analizar", help="pasar dist\\Release por VirusTotal")
    a.add_argument("--max-exe", type=int, default=MAX_EXE)
    a.add_argument("--max-zip", type=int, default=MAX_ZIP)
    pub = sub.add_parser("publicar", help="publicar en GitHub lo ya analizado")
    pub.add_argument("--etiqueta", help="por defecto, la de tools\\version_info.py")
    com = sub.add_parser("comprobar", help="¿gh, clave de VirusTotal y commit en GitHub?")
    apa = sub.add_parser("apartar", help="mover dist\\Release a dist\\Release_anteriores")
    sub.add_parser("etiqueta", help="escribir la etiqueta por defecto")
    for s in (a, pub, com, apa):
        s.add_argument("--carpeta", default=RELEASE, help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    try:
        if args.paso == "etiqueta":
            print(etiqueta_por_defecto())
            return 0
        if args.paso == "apartar":
            apartar_anteriores(args.carpeta)
            return 0
        if args.paso == "comprobar":
            return paso_comprobar(args)
        return paso_analizar(args) if args.paso == "analizar" else paso_publicar(args)
    except Error as ex:
        print(f"[!] {ex}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
