"""fuente_verificador.py - Prepara el código del Verificador Dahua antes de compilarlo.

    python tools\\fuente_verificador.py <carpeta de salida>

build.bat lo llama antes de PyInstaller (paso 3g). Deja en la carpeta de salida:

  - netsd.py y movimiento_lateral.py RECORTADOS: las funciones que cambian algo en los
    equipos (reseteo de contraseña, correcciones, cuentas, hora, audio, marca de agua,
    firmware, limpieza guiada, apagar P2P, reiniciar...) y las que revisan OTROS equipos
    de la red (movimiento lateral, aislamiento de la red) quedan sin código: solo un
    error "no disponible en el verificador". No es un "if": el código no va en el .exe,
    así que tampoco se puede recuperar descompilándolo ni llamarlo parcheando una línea.
  - verificador.py (el mismo).
  - huellas_internas.py: las huellas SHA-256 de la lista de CVE (cve_dahua.json) y de
    bin\\dh-fwd.exe que van DENTRO del verificador, y las claves públicas para cifrar los
    informes (clave_publica_informes.pem y, si existe, clave_recuperacion_informes.pub). El verificador solo usa una lista
    de CVE o un dh-fwd.exe de fuera (del USB) si su huella es esta; si no, los internos.

En este repositorio el código fuente ya viene así (las funciones de QUITAR no tienen
código y lo que solo usaba el Auditor no está): el recorte se repite al compilar como
red de seguridad, por si alguien vuelve a añadir algo.

Al final comprueba que en lo recortado no queda ninguna orden que cambie un equipo
(setConfig, deleteUser, reboot, ResetPwd...). Si queda alguna, sale con error 1 y el
verificador no se compila: es la red de seguridad para cuando se añada una función
nueva que escriba en los equipos y no se agregue aquí.
"""
import ast
import hashlib
import os
import re
import shutil
import sys
from datetime import datetime

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MENSAJE = ("No disponible en el Verificador Dahua: solo mira, no cambia nada en los "
           "equipos ni revisa otros equipos de la red. Usa el Auditor.")

# {archivo: {nombre (Clase.metodo o funcion): cuerpo nuevo o None = raise PermissionError}}
QUITAR = {
    "netsd.py": {
        # Escriben en el equipo auditado
        "DahuaNetSDKManager._rpc_guardar_config": None,
        "DahuaNetSDKManager._ofrecer_correcciones": "return []",
        "_OperadorWeb.borrar": None,
        "_OperadorWeb.cambiar_clave": None,
        "_OperadorWeb.apagar_p2p": None,
        "_OperadorWeb.poner_config": None,
        "_OperadorWeb.reiniciar": None,
        "_OperadorSDK.borrar": None,
        "_OperadorSDK.cambiar_clave": None,
        "_OperadorSDK.apagar_p2p": None,
        "_OperadorSDK.reiniciar": None,
        "_apagar_p2p_camaras": None,
        "_limpieza_guiada_http": None,
        "_limpieza_guiada": None,
        "opcion_limpieza_guiada": None,
        "_FirmwareWeb.subir_firmware": None,
        "_actualizar_firmware": None,
        "opcion_firmware": None,
        "_crear_cuenta_web": None,
        "_gestionar_cuentas": None,
        "opcion_cuentas": None,
        "_gestionar_audio": None,
        "opcion_audio": None,
        "_con_operador_web": None,
        "_gestionar_marca_agua": None,
        "opcion_marca_agua": None,
        "_gestionar_hora": None,
        "opcion_hora": None,
        # Reseteo de contraseña (código de seguridad / QR). La clase _ResetClave ni
        # siquiera está en este repositorio (ver NO_ESTAN).
        "_guardar_qr_reset": None,
        "opcion_reset_clave": None,
        "_aplicar_reset": None,
        # Otros equipos de la red: el verificador solo mira el equipo que se audita
        "revisar_aislamiento": "return None",
    },
    "movimiento_lateral.py": {
        "explorar_red": "raise SinAutorizacion(MENSAJE_VERIFICADOR)",
        "_smb2_negociar": None,
        "_smb1_activo": None,
        "_nombre_netbios": None,
        "_web": None,
        "ruta_nmap": "return None",
        "comando_nmap": None,
        "_tabla_arp": "return {}",
    },
}

# Lo que en este repositorio ya no está ni como función vacía (se quitó del código al
# separar el verificador del Auditor). test_verificador_endurecido comprueba que siga así.
NO_ESTAN = {
    "netsd.py": ("_ResetClave", "menu", "opcion_cifrado_informes", "reporte_rapido"),
}

# Lo que delata una orden que cambia un equipo (sobre el código ya recortado, sin
# comentarios ni docstrings: ast.unparse).
PROHIBIDO = [
    r"'action':\s*'(setConfig|deleteUser|modifyPassword|addUser|uploadFirmware|"
    r"setCurrentTime|reboot)'",
    r"action=(setConfig|deleteUser|modifyPassword|addUser|uploadFirmware|setCurrentTime|"
    r"reboot)\b",
    r"\b(userManager\.(deleteUser|modifyPassword|addUser)|magicBox\.reboot|"
    r"configManager\.setConfig)\b",
    r"\.RebootDev\(",
    r"'(ResetPwd|CheckAuthCode|GetDescriptionForResetPwd)'",
    r"(?<!def )\b_rpc_guardar_config\(",
    r"(?<!def )\b_aplicar_reset\(",
]


def _cuerpo(texto, nodo):
    if texto is None:
        texto = "raise PermissionError(MENSAJE_VERIFICADOR)"
    cuerpo = ast.parse(texto).body
    for n in cuerpo:
        ast.copy_location(n, nodo)
        ast.fix_missing_locations(n)
    return cuerpo


class _Recortar(ast.NodeTransformer):
    def __init__(self, quitar):
        self.quitar = dict(quitar)
        self.hechos = set()
        self.ruta = []

    def _nombre(self, nodo):
        return ".".join(self.ruta + [nodo.name])

    def visit_ClassDef(self, nodo):
        nombre = self._nombre(nodo)
        if nombre in self.quitar:
            self.hechos.add(nombre)
            # Todos sus métodos sin código (también __init__: no se puede ni crear).
            for hijo in nodo.body:
                if isinstance(hijo, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    hijo.body = _cuerpo(None, hijo)
                    hijo.decorator_list = [d for d in hijo.decorator_list
                                           if isinstance(d, ast.Name)]
            nodo.body = [h for h in nodo.body
                         if isinstance(h, (ast.FunctionDef, ast.AsyncFunctionDef))] or \
                _cuerpo("pass", nodo)
            return nodo
        self.ruta.append(nodo.name)
        self.generic_visit(nodo)
        self.ruta.pop()
        return nodo

    def _funcion(self, nodo):
        nombre = self._nombre(nodo)
        if nombre in self.quitar:
            self.hechos.add(nombre)
            nodo.body = _cuerpo(self.quitar[nombre], nodo)
            return nodo
        self.ruta.append(nodo.name)
        self.generic_visit(nodo)
        self.ruta.pop()
        return nodo

    visit_FunctionDef = _funcion
    visit_AsyncFunctionDef = _funcion


def recortar(fuente, quitar, nombre="netsd.py"):
    """Devuelve (código recortado, nombres de 'quitar' que no aparecieron)."""
    arbol = ast.parse(fuente)
    t = _Recortar(quitar)
    arbol = t.visit(arbol)
    # Constantes que usa el código recortado (al final: no tapan nada del módulo).
    extra = ast.parse(f"MENSAJE_VERIFICADOR = {MENSAJE!r}\nSOLO_LECTURA_COMPILADO = True\n"
                      + ("EXPLORAR_DISPONIBLE = False\n" if nombre == "movimiento_lateral.py"
                         else ""))
    arbol.body.extend(extra.body)
    ast.fix_missing_locations(arbol)
    return ast.unparse(arbol) + "\n", sorted(set(quitar) - t.hechos)


def ordenes_prohibidas(codigo):
    """Las órdenes que cambian un equipo que siguen en el código (lista de textos)."""
    return [m.group(0) for p in PROHIBIDO for m in re.finditer(p, codigo)]


MARCA_CIFRA = "cifra_informes.txt"


def buscar_clave(nombre, raiz=RAIZ):
    """La clave en el proyecto o, si no, donde la deja «python cifrado_informes.py
    generar» (%LOCALAPPDATA%\\DahuaAuditor). None si no está."""
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    for ruta in (os.path.join(raiz, nombre), os.path.join(base, "DahuaAuditor", nombre)):
        if os.path.isfile(ruta):
            return ruta
    return None


def sha256_de(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for trozo in iter(lambda: f.read(1 << 20), b""):
            h.update(trozo)
    return h.hexdigest()


def texto_huellas(cve=None, dhfwd=None, clave_publica=None, ahora=None, recuperacion=None):
    ahora = ahora or datetime.now()
    generado = f"{ahora:%Y-%m-%d %H:%M:%S}"
    return ('"""Generado por tools\\fuente_verificador.py al compilar. No editar."""\n'
            + f"GENERADO = {generado!r}\n"
            + f"CVE_SHA256 = {cve!r}\n"
            + f"DHFWD_SHA256 = {dhfwd!r}\n"
            + f"CLAVE_PUBLICA_INFORMES = {clave_publica!r}\n"
            + f"CLAVE_RECUPERACION_INFORMES = {recuperacion!r}\n")


def preparar(salida, raiz=RAIZ, avisar=print):
    """Deja todo en 'salida'. Devuelve True si está bien; False si hay que parar."""
    os.makedirs(salida, exist_ok=True)
    bien = True
    for archivo, quitar in QUITAR.items():
        with open(os.path.join(raiz, archivo), encoding="utf-8") as f:
            codigo, faltan = recortar(f.read(), quitar, archivo)
        if faltan:
            avisar(f"[ERROR] {archivo}: no encuentro {', '.join(faltan)} (¿cambió de "
                   "nombre?). Actualiza tools\\fuente_verificador.py.")
            bien = False
        malas = ordenes_prohibidas(codigo)
        if malas:
            avisar(f"[ERROR] {archivo}: el verificador seguiría pudiendo cambiar equipos "
                   f"({', '.join(sorted(set(malas)))}). Añade la función a QUITAR en "
                   "tools\\fuente_verificador.py.")
            bien = False
        with open(os.path.join(salida, archivo), "w", encoding="utf-8") as f:
            f.write(codigo)
    shutil.copy2(os.path.join(raiz, "verificador.py"), os.path.join(salida, "verificador.py"))

    def huella(ruta, que):
        if os.path.isfile(ruta):
            return sha256_de(ruta)
        avisar(f"[AVISO] No está {ruta}: el verificador irá sin {que}.")
        return None
    cve = huella(os.path.join(raiz, "cve_dahua.json"), "lista de CVE")
    dhfwd = huella(os.path.join(raiz, "bin", "dh-fwd.exe"), "dh-fwd.exe")
    clave = None
    ruta_clave = buscar_clave("clave_publica_informes.pem", raiz)
    if ruta_clave:
        with open(ruta_clave, encoding="ascii") as f:
            clave = f.read().strip()
        # Marca de que este verificador puede cifrar (la lee portable.py).
        with open(os.path.join(salida, MARCA_CIFRA), "w", encoding="utf-8") as f:
            f.write("Este verificador cifra los informes (clave pública dentro).\n")
    else:
        avisar("[AVISO] No hay clave_publica_informes.pem: los informes del verificador "
               "irán SIN cifrar. Créala con: python cifrado_informes.py generar")
    recuperacion = None
    ruta_rec = buscar_clave("clave_recuperacion_informes.pub", raiz)
    if ruta_rec:
        with open(ruta_rec, encoding="ascii") as f:
            recuperacion = f.read().strip() or None
    elif clave:
        avisar("[AVISO] No está clave_recuperacion_informes.pub: si olvidas la contraseña "
               "de la clave privada, no podrás abrir los informes. Créala con: python "
               "cifrado_informes.py generar-recuperacion")
    with open(os.path.join(salida, "huellas_internas.py"), "w", encoding="utf-8") as f:
        f.write(texto_huellas(cve, dhfwd, clave, recuperacion=recuperacion))
    return bien


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(0 if preparar(sys.argv[1]) else 1)
