"""Diagnóstico de red del túnel/login P2P (opción 5 del auditor).

Separado de netsd.py (que lo reexporta con los mismos nombres): solo usa la
biblioteca estándar (y psutil si está), sin el SDK.
"""
import base64
import concurrent.futures
import hashlib
import json
import logging
import os
import random
import re
import socket
import subprocess
from datetime import datetime, timezone


try:  # opcional: ver qué conexiones abre el proceso durante el login
    import psutil
except ImportError:
    psutil = None

log = logging.getLogger("dahua_auditor")

# ==========================================
# DIAGNÓSTICO DE RED PARA LOGIN P2P FALLIDO (opción 5)
# ==========================================
# No arregla el login P2P (eso depende de que el SDK oficial implemente el
# mismo mecanismo que ConfigTool, y ya confirmamos que no lo hace); solo dice,
# con evidencia real en vez de suposiciones, en qué punto se atasca cada
# intento: si el SN se resolvió como si fuera un nombre DNS (indicio de que
# NO se está haciendo P2P real), si el proceso llegó a contactar algún
# dominio/IP de la nube de Dahua/Easy4IP, o si no salió nada a la red.

def _obtener_cache_dns_windows():
    """Nombres en la caché DNS de Windows, o None si no se pudo leer."""
    if os.name != "nt":
        return None
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-DnsClientCache | Select-Object -ExpandProperty Entry"],
            capture_output=True, text=True, errors="ignore", timeout=20,
        )
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        return None
    entradas = sorted({l.strip() for l in r.stdout.splitlines() if l.strip()})
    if r.returncode != 0 or not entradas:
        return None
    return entradas


def _diagnosticar_dns(numero_serie):
    entradas = _obtener_cache_dns_windows()
    print("\n    Diagnóstico DNS (caché de Windows):")
    if entradas is None:
        print("      · No se pudo leer la caché DNS (solo Windows; o vacía/ilegible). Sin conclusión.")
        return

    sn = numero_serie.lower()
    nubes = ("easy4ip", "dahua", "p2p", "imou", "lechange")
    relacionadas = [e for e in entradas if sn in e.lower() or any(k in e.lower() for k in nubes)]
    aparece_sn = any(sn in e.lower() for e in entradas)
    aparece_nube = any(any(k in e.lower() for k in nubes) and sn not in e.lower() for e in entradas)

    if relacionadas:
        for e in relacionadas[:15]:
            print(f"      · {e}")
    else:
        print("      · Sin entradas relacionadas con el SN ni con nubes de Dahua/Imou.")

    if aparece_sn:
        print("    -> El SN aparece como nombre resuelto: el SDK lo trató como un nombre de equipo,")
        print("       es decir, NO está haciendo P2P real en esta versión/mecanismo.")
    elif aparece_nube:
        print("    -> Hay dominios de nube de Dahua/Imou. Si son de esta ejecución, el SDK sí")
        print("       contactó la nube y el fallo estaría en el registro/estado del equipo ahí")
        print("       (fuera de línea, SN no asociado a esa cuenta, etc).")
    else:
        print("    -> Sin rastro DNS relacionado: con estos datos no se puede concluir nada.")


# Consulta directa a la nube P2P de Dahua (Easy4IP), basada en el proyecto
# público dh-p2p (github.com/khoanguyen-3fc/dh-p2p, licencia MIT), que
# reimplementó el protocolo por ingeniería inversa. Solo se usan los primeros
# pasos del handshake (consultas, sin abrir ningún túnel) para saber si la
# nube conoce el equipo y si está en línea. Las credenciales de cliente son
# las que ese proyecto recuperó de las apps oficiales (SmartPSS Lite): no son
# de ninguna cuenta del usuario.
_NUBE_P2P_SERVIDOR = ("www.easy4ipcloud.com", 8800)
_NUBE_P2P_USUARIO = "cba1b29e32cb17aa46b8ff9e73c7f40b"
_NUBE_P2P_CLAVE = "996103384cdf19179e19243e959bbf8b"
# El <Info> de /info/device viene cifrado (AES-256-OFB) con una clave fija
# común a todos los equipos; descifrarlo requiere el paquete 'cryptography'.
_NUBE_P2P_INFO_CLAVE = b"kRjmsUB&ezmdGLL67H#$ojw@XflcaIaf"
_NUBE_P2P_INFO_IV = b"MydvJw*Iw1w&i^kk"


def _consulta_nube_p2p(destino, ruta, cseq, timeout=5.0):
    """Una consulta DHGET firmada (WSSE) a la nube P2P por UDP. Devuelve
    (codigo, estado, cuerpo_xml) o (None, motivo, '') si no hubo respuesta."""
    nonce = random.randrange(2 ** 31)
    creado = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    resumen = base64.b64encode(hashlib.sha1(
        f"{nonce}{creado}DHP2P:{_NUBE_P2P_USUARIO}:{_NUBE_P2P_CLAVE}".encode()
    ).digest()).decode()
    pedido = (
        f"DHGET {ruta} HTTP/1.1\r\n"
        f"CSeq: {cseq}\r\n"
        f"Authorization: WSSE profile=\"UsernameToken\"\r\n"
        f"X-WSSE: UsernameToken Username=\"{_NUBE_P2P_USUARIO}\", "
        f"PasswordDigest=\"{resumen}\", Nonce=\"{nonce}\", Created=\"{creado}\"\r\n"
        f"\r\n"
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(pedido.encode(), destino)
            datos = s.recvfrom(8192)[0].decode("utf-8", errors="ignore")
    except socket.timeout:
        return None, "sin respuesta (timeout)", ""
    except OSError as e:
        return None, f"error de red: {e}", ""
    cabecera, _, cuerpo = datos.partition("\r\n\r\n")
    partes = cabecera.split("\r\n", 1)[0].split(" ", 2)
    try:
        return int(partes[1]), (partes[2] if len(partes) > 2 else ""), cuerpo
    except (IndexError, ValueError):
        return None, f"respuesta no reconocida: {datos[:120]!r}", ""


def _xml_campo(cuerpo, etiqueta):
    m = re.search(rf"<{etiqueta}>(.*?)</{etiqueta}>", cuerpo or "", re.S)
    return m.group(1).strip() if m else None


def _descifrar_info_p2p(info_b64):
    """Puertos/versión del equipo desde el <Info> cifrado. None si falta
    'cryptography' o no se pudo descifrar (otra nube, firmware distinto)."""
    if not info_b64:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        try:
            # Versiones nuevas de cryptography movieron OFB a 'decrepit'.
            from cryptography.hazmat.decrepit.ciphers.modes import OFB
        except ImportError:
            from cryptography.hazmat.primitives.ciphers.modes import OFB
    except ImportError:
        return None
    try:
        d = Cipher(algorithms.AES(_NUBE_P2P_INFO_CLAVE), OFB(_NUBE_P2P_INFO_IV)).decryptor()
        return json.loads(d.update(base64.b64decode(info_b64)) + d.finalize())
    except Exception:
        log.debug("Error ignorado", exc_info=True)
        return None


def diagnosticar_nube_p2p(numero_serie):
    """Le pregunta a la nube Easy4IP por el número de serie y dice, con la
    respuesta real de la nube, en qué punto está el problema: equipo que la
    nube no ve en línea (apagado, o SN inexistente: la nube no distingue), o
    equipo en línea (en cuyo caso el fallo del login P2P es del SDK/Modo
    Cuenta, no del equipo).
    Devuelve un dict con lo averiguado, además de imprimirlo."""
    print("\n    Diagnóstico de la nube P2P (Easy4IP):")
    resultado = {"sn": numero_serie}
    codigo, estado, cuerpo = _consulta_nube_p2p(
        _NUBE_P2P_SERVIDOR, f"/online/p2psrv/{numero_serie}", 1)
    resultado["online_p2psrv"] = f"{codigo} {estado}".strip()
    if codigo is None:
        print(f"      · No se pudo consultar la nube ({estado}). ¿Hay salida a Internet por UDP 8800?")
        resultado["conclusion"] = "Nube no accesible desde esta red"
        return resultado
    servidor_p2p = _xml_campo(cuerpo, "US")
    if codigo >= 400 or not servidor_p2p:
        print(f"      · La nube respondió {codigo} {estado} al pedir servidor para el SN.")
        print("    -> La nube Easy4IP rechazó este número de serie.")
        resultado["conclusion"] = "SN rechazado por Easy4IP"
        return resultado
    # Ojo: este paso solo asigna un servidor P2P; probado real (03/10) que
    # responde 200 incluso a un SN inventado, así que NO confirma registro.
    print(f"      · Servidor P2P asignado por la nube: {servidor_p2p}")

    try:
        host, puerto = servidor_p2p.rsplit(":", 1)
        destino = (host, int(puerto))
    except ValueError:
        resultado["conclusion"] = f"Servidor P2P con formato inesperado: {servidor_p2p}"
        print(f"    -> {resultado['conclusion']}")
        return resultado

    codigo, estado, _ = _consulta_nube_p2p(destino, f"/probe/device/{numero_serie}", 2)
    resultado["probe_device"] = f"{codigo} {estado}".strip()
    if codigo is None or codigo >= 400:
        print(f"      · Sondeo del equipo: {codigo or ''} {estado}".rstrip())
        print("    -> La nube NO ve este equipo en línea ahora mismo: está apagado, sin")
        print("       Internet o con el P2P deshabilitado, o el SN está mal escrito / no")
        print("       existe / usa otra nube (ej. Amcrest). La nube no distingue esos casos.")
        resultado["conclusion"] = "No visible en la nube (fuera de línea o SN inexistente)"
        return resultado
    print("      · El equipo responde al sondeo: está EN LÍNEA en la nube.")

    codigo, estado, cuerpo = _consulta_nube_p2p(destino, f"/info/device/{numero_serie}", 3)
    version = _xml_campo(cuerpo, "DevVersion")
    info = _descifrar_info_p2p(_xml_campo(cuerpo, "Info"))
    if version:
        resultado["version_p2p"] = version
        print(f"      · Versión del módulo P2P del equipo: {version}")
    if info:
        resultado["puertos"] = info
        print(f"      · Puertos del equipo: HTTP {info.get('httpport')}, NetSDK {info.get('privport')}, "
              f"RTSP {info.get('rtspport')}, TLS {info.get('tlsprivport')}")
    elif _xml_campo(cuerpo, "Info"):
        print("      · (Los puertos vienen cifrados; para verlos instalá: pip install cryptography)")
    print("    -> El equipo está en línea: si el login P2P falla igual, el problema no es el")
    print("       equipo sino el SDK (desde 01/2026 Dahua exige 'Modo Cuenta' para P2P de")
    print("       terceros). Alternativa: túnel dh-p2p hacia el 37777 + opción 4 a 127.0.0.1.")
    resultado["conclusion"] = "En línea en la nube"
    return resultado


def estado_nube_p2p(numero_serie, timeout=5.0):
    """Lo mismo que diagnosticar_nube_p2p pero sin imprimir (opción 18):
    {'sn', 'estado', 'detalle', 'version', 'puertos'}. estado es 'en_linea',
    'fuera_de_linea', 'rechazado' o 'sin_nube' (esta red no llega a la nube)."""
    r = {"sn": numero_serie, "estado": "", "detalle": "", "version": "", "puertos": None}
    codigo, estado, cuerpo = _consulta_nube_p2p(
        _NUBE_P2P_SERVIDOR, f"/online/p2psrv/{numero_serie}", 1, timeout)
    if codigo is None:
        r.update(estado="sin_nube", detalle=f"no se pudo consultar la nube ({estado})")
        return r
    servidor_p2p = _xml_campo(cuerpo, "US")
    if codigo >= 400 or not servidor_p2p:
        r.update(estado="rechazado", detalle=f"la nube respondió {codigo} {estado}")
        return r
    try:
        host, puerto = servidor_p2p.rsplit(":", 1)
        destino = (host, int(puerto))
    except ValueError:
        r.update(estado="sin_nube", detalle=f"servidor P2P raro: {servidor_p2p}")
        return r
    codigo, estado, _ = _consulta_nube_p2p(destino, f"/probe/device/{numero_serie}", 2, timeout)
    if codigo is None or codigo >= 400:
        r.update(estado="fuera_de_linea",
                 detalle="la nube no lo ve (apagado, sin Internet, P2P desactivado o SN mal escrito)")
        return r
    r.update(estado="en_linea", detalle="responde al sondeo de la nube")
    codigo, estado, cuerpo = _consulta_nube_p2p(destino, f"/info/device/{numero_serie}", 3, timeout)
    r["version"] = _xml_campo(cuerpo, "DevVersion") or ""
    r["puertos"] = _descifrar_info_p2p(_xml_campo(cuerpo, "Info"))
    return r


def _nombres_inversos(ips, espera=3.0):
    resultado = {}
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futuros = {ex.submit(socket.gethostbyaddr, ip): ip for ip in ips}
    hechos, _ = concurrent.futures.wait(futuros, timeout=espera)
    for f in hechos:
        try:
            resultado[futuros[f]] = f.result()[0]
        except Exception:
            pass
    ex.shutdown(wait=False, cancel_futures=True)
    return resultado


def _mostrar_destinos_contactados(destinos):
    print("\n    Conexiones de red observadas durante el intento:")
    if psutil is None:
        print("      · No disponible: instala psutil (pip install psutil) y repite la prueba.")
        return
    if not destinos:
        print("      · Ninguna detectada.")
        print("    -> No es concluyente: (1) pudo fallar antes de salir a la red; (2) un rechazo")
        print("       inmediato dura menos que el muestreo (~0.1s); (3) P2P usa mucho UDP sin")
        print("       'connect', y ese tráfico no siempre aparece en esta lista.")
        return
    ordenados = sorted(destinos, key=lambda d: (d[0], d[1], d[2]))
    nombres = _nombres_inversos(sorted({d[1] for d in ordenados}))
    for proto, ip, puerto, estado in ordenados:
        nombre = f"  [{nombres[ip]}]" if ip in nombres else ""
        print(f"      · {proto} {ip}:{puerto}  ({estado}){nombre}")
    print("    -> Si alguna IP es de Dahua o de un proveedor de nube, el SDK sí contactó la nube.")
    print("       Si es una IP inesperada, vale la pena revisarla (p.ej. https://ipinfo.io/<IP>).")


def _muestrear_conexiones_propias(evento_parar, destinos_out, incluir_loopback=False):
    """Corre en un hilo en paralelo al login, sondeando cada 0.1s las
    conexiones remotas abiertas por ESTE MISMO proceso (a diferencia de la
    versión anterior, que usaba un subproceso aparte; acá el login ocurre en
    el propio proceso vía NetClient, así que se sondea el propio PID)."""
    if psutil is None:
        return
    try:
        proc = psutil.Process(os.getpid())
    except Exception:
        return
    while not evento_parar.is_set():
        try:
            listar = getattr(proc, "net_connections", None) or proc.connections
            for c in listar(kind="inet"):
                if not c.raddr:
                    continue
                ip, puerto = c.raddr[0], c.raddr[1]
                if not incluir_loopback and (ip.startswith("127.") or ip == "::1"):
                    continue
                proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                destinos_out.add((proto, ip, puerto, c.status))
        except Exception:
            pass
        evento_parar.wait(0.1)

# Paquete oficial NetSDK (el .whl que ya tienes instalado). Se usa para las
# opciones 4 y 5: sustituye por completo los structs/llamadas ctypes hechas a
# mano que teníamos antes para el login, que eran la fuente de casi todos los
# errores 0x80000004/0x80000007 y del crash de GetDevConfig. Confirmado con tu
# propio entorno (dir(NetClient), inspect.getsource de cada método usado, y el
# contenido real de SDK_Enum.py/SDK_Struct.py) que:
#   - LoginWithHighLevelSecurity(stuIn, stuOut) -> (login_id, device_info, error_msg)
#   - device_info trae SN, nChanNum, nDVRType, nDiskNum, nAlarmInPortNum/OutPortNum
#     (NET_DEVICEINFO_Ex) ya con el login, sin llamada extra.
#   - emSpecCap=19 (P2P): pCapParam=None, y el número de serie va en el campo szIP.
#   - QueryDevInfo solo sirve para estado de cámara; GetDevConfig solo para hora
#     del equipo (EM_DEV_CFG_TYPE únicamente tiene TIMECFG). Pero el propio
#     NetClient SÍ expone GetSoftwareVersion (confirmado: hasattr==True y el
#     struct existe en SDK_Struct.py), que da la versión de firmware como texto
#     (szVersion), fecha de build y versión web — eso es lo que se usa ahora
#     para el campo "firmware", en vez del placeholder anterior.
