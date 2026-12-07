"""Qué vería un atacante desde el grabador ("movimiento lateral"), versión del verificador.

En el Dahua Auditor este módulo también revisa, con autorización expresa, los demás
equipos de la red del grabador. El Verificador Dahua NO lo hace: solo mira el equipo que
se audita. Aquí queda lo que trabaja con lo ya leído del grabador:

  A. la puerta de entrada (de las alertas ya calculadas; no se vuelve a probar nada);
  B. lo que el grabador sabe de la red (de lo ya leído: IP, puerta de enlace, DNS,
     cámaras, correo/FTP);
  D. un informe con la cadena "internet -> túnel P2P -> grabador -> red" y, por cada
     hallazgo, qué significa y cómo se cierra.

El paso C del Auditor (explorar la red desde el PC) no tiene código aquí: explorar_red,
nmap, SMB, NetBIOS y la tabla ARP devuelven un error o nada (EXPLORAR_DISPONIBLE = False).
"""
import ipaddress
import os
import re
import shutil
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import idioma

# --- configuración (se puede cambiar; las listas no permiten nada intrusivo) -------
PUERTOS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "web", 135: "RPC de Windows",
    139: "NetBIOS", 443: "web (HTTPS)", 445: "servicio para compartir archivos de Windows (SMB)",
    515: "impresión LPD", 548: "Mac/NAS (AFP)", 554: "video RTSP", 631: "impresión IPP",
    1433: "SQL Server", 3306: "MySQL", 3389: "escritorio remoto (RDP)",
    5000: "NAS (web)", 5900: "VNC", 5938: "TeamViewer", 5985: "WinRM",
    5986: "WinRM (HTTPS)", 7070: "AnyDesk", 8000: "puerto 8000 (SDK de cámaras u otra web)",
    8080: "web", 8443: "web (HTTPS)", 9100: "impresión directa (9100)",
    21118: "RustDesk", 37777: "cámara/grabador Dahua (NetSDK)",
}
# Primera pasada (¿qué equipos hay?): pocos puertos, los que casi todo equipo con
# servicios tiene; después, la lista completa solo en los que respondieron.
PUERTOS_DESCUBRIR = (80, 443, 445, 135, 22, 3389, 9100, 554, 8000, 37777, 7070, 5900, 8080)
ESPERA = 0.6        # s por conexión
HILOS = 24          # conexiones a la vez (suave para la red del cliente)
VALIDEZ_AUTORIZACION = 4 * 3600  # s
# En el Verificador Dahua no se exploran los demás equipos de la red: solo se mira el
# equipo auditado (explorar_red y las sondas de red no tienen código).
EXPLORAR_DISPONIBLE = False
MENSAJE_VERIFICADOR = 'No disponible en el Verificador Dahua: solo mira, no cambia nada en los equipos ni revisa otros equipos de la red. Usa el Auditor.'

SCRIPTS_NMAP = ("smb-os-discovery", "smb-protocols", "smb2-security-mode",
                "smb-security-mode", "smb-enum-shares", "nbstat", "rdp-ntlm-info",
                "http-title", "http-server-header")
_PALABRAS_NMAP_PROHIBIDAS = ("brute", "vuln", "exploit", "intrusive", "dos", "fuzz",
                             "--script-args", "-T4", "-T5", "--min-rate", "-sU", "-A")

PUERTAS_EXTRA = (("USUARIO POR DEFECTO PRESENTE", "usuario de fábrica (admin)"),)


class SinAutorizacion(PermissionError):
    """El paso C (mirar la red) no se hace sin autorización de esa red."""


# --- A. puerta de entrada -----------------------------------------------------------
def puertas_de_entrada(alertas, dev=None):
    """Nombres legibles de las puertas de entrada al grabador según sus alertas."""
    import netsd
    nombres = [n for prefijo, n in tuple(netsd._PUERTAS_DE_ENTRADA) + PUERTAS_EXTRA
               if any(prefijo in a and netsd._es_puerta_desde_fuera(a) for a in alertas or [])]
    if dev is not None and str(dev.get("destino", "")).startswith("P2P") \
            and not any("P2P" in n for n in nombres):
        nombres.insert(0, "P2P activo (con contraseña)")
    return nombres


# --- B. lo que sabe el grabador -----------------------------------------------------
def ips_del_grabador(dev):
    """IPs privadas del grabador: la de la auditoría y las de su config de red."""
    ips = []
    for texto in (dev.get("destino"), dev.get("ip_lan"), dev.get("red_estado")):
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", str(texto or "")):
            try:
                o = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if o.is_private and not o.is_loopback and ip not in ips \
                    and not ip.startswith("255.") and not ip.endswith(".255"):
                ips.append(ip)
    # en la config de red van también la máscara y la puerta de enlace: la IP del
    # grabador es la que va detrás de "IP "
    propias = re.findall(r"IP (\d{1,3}(?:\.\d{1,3}){3})", str(dev.get("red_estado") or ""))
    return [ip for ip in ips if ip in propias or ip in (dev.get("destino"), dev.get("ip_lan"))]


_IP = r"\b(\d{1,3}(?:\.\d{1,3}){3})\b"


def _privada(ip):
    try:
        o = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return o.is_private and not o.is_loopback and not o.is_link_local \
        and not ip.endswith((".0", ".255"))


def equipos_que_conoce(dev, excluir=()):
    """Equipos de la red que el propio grabador tiene en sus registros (sin escanear
    nada): {"pcs": {ip: de dónde}, "video": {ip: detalle}, "camaras": {ip: detalle}}.
    - pcs: los que se conectan a él (sesiones activas y registro de accesos): los PCs
      que miran las cámaras con SmartPSS o el navegador.
    - video / camaras: lo que tiene añadido (grabadores y cámaras), con modelo y firmware.
    Fuera la IP del propio grabador y la puerta de enlace. (La búsqueda de cámaras del
    grabador no se usa: haría que el grabador mandase sondeos a la red del cliente.)"""
    propias = set(ips_del_grabador(dev))
    _dns, puertas = _dns_y_puertas(dev.get("red_estado"))
    fuera = propias | set(puertas) | set(map(str, filter(None, excluir)))  # y el PC del auditor
    camaras, video = {}, {}
    for linea in str(dev.get("camaras_ip") or "").splitlines():
        m = re.search(r"IP " + _IP, linea)
        if not m or not _privada(m.group(1)) or m.group(1) in fuera:
            continue
        canal = re.match(r"\s*(Canal \d+)", linea)
        modelo = re.search(r"Modelo ([^|]+)", linea)
        fw = re.search(r"FW ([^|(]+)", linea)
        detalle = ", ".join(filter(None, (canal and canal.group(1),
                                          modelo and modelo.group(1).strip(),
                                          fw and f"firmware {fw.group(1).strip()}")))
        destino = video if modelo and re.search(r"(?i)NVR|XVR|DVR|HCVR", modelo.group(1)) \
            else camaras
        destino.setdefault(m.group(1), detalle or "cámara")
    pcs = {}
    accesos = []
    for e in dev.get("_evidencia_log") or []:
        texto = " ".join(map(str, e.values() if isinstance(e, dict) else e)) \
            if isinstance(e, (list, tuple, dict)) else str(e)
        if re.search(r"(?i)log ?in|log ?out|sesi[oó]n|acceso|account|usuario|user", texto):
            accesos.append(texto)
    for texto, origen in ((dev.get("sesiones_activas"), "conectado al auditar"),
                          (" ".join(accesos), "en el registro de accesos")):
        for ip in re.findall(_IP, str(texto or "")):
            if _privada(ip) and ip not in fuera and ip not in camaras and ip not in video:
                pcs.setdefault(ip, origen)
    return {"pcs": pcs, "video": video, "camaras": camaras}


def ordenar_conocidos(grupo, equipos):
    """[(ip, detalle)] de un grupo de equipos conocidos, en el orden de leer: las cámaras
    por su canal («Canal 10, ...»), como en el resto del informe; lo demás por IP."""
    def clave(par):
        ip, detalle = par
        m = re.search(r"\bCanal (\d+)", str(detalle)) if grupo == "camaras" else None
        return (0, int(m.group(1)), ipaddress.ip_address(ip)) if m \
            else (1, 0, ipaddress.ip_address(ip))
    return sorted((equipos or {}).items(), key=clave)


def _dns_y_puertas(red_txt):
    texto = str(red_txt or "")
    return (re.findall(r"DNS " + _IP, texto),
            re.findall(r"puerta de enlace " + _IP, texto))


def frase_red(dev, conocidos):
    """'Este grabador ve N equipos en la red X.X.X.0/24' (y las otras redes que tenga)."""
    por_red = {}
    for grupo in ("pcs", "video", "camaras"):
        for ip in conocidos[grupo]:
            red = str(ipaddress.ip_network(f"{ip}/24", strict=False))
            por_red.setdefault(red, set()).add(ip)
    if not por_red:
        return None
    propias = [str(ipaddress.ip_network(f"{ip}/24", strict=False)) for ip in ips_del_grabador(dev)]
    orden = sorted(por_red, key=lambda r: (r not in propias, r))
    partes = [f"{len(por_red[r])} equipo(s) en la red {r}" for r in orden]
    return "Este grabador ve " + partes[0] + (" y " + ", ".join(partes[1:]) if partes[1:] else "")


def lo_que_sabe_el_grabador(dev):
    """Lista de (qué, valor) con lo ya leído del grabador que sirve para moverse."""
    filas = []
    if dev.get("red_estado"):
        filas.append(("Su red (IP, máscara, puerta de enlace, DNS)", str(dev["red_estado"])))
    if dev.get("camaras_ip"):
        filas.append(("Sus cámaras IP", str(dev["camaras_ip"])[:400]))
    if dev.get("salidas_datos"):
        filas.append(("Correo, FTP/NAS y DNS configurados", str(dev["salidas_datos"])))
    if dev.get("aislamiento_red"):
        filas.append(("Equipos de oficina vistos al auditar", str(dev["aislamiento_red"])))
    if dev.get("sesiones_activas"):
        filas.append(("Quién estaba conectado", str(dev["sesiones_activas"])[:300]))
    return filas


# --- autorización -------------------------------------------------------------------
def _grabador_alcanzable(ip):
    """¿Responde el grabador en su IP local desde este PC? (si no, no es su red)"""
    return any(_puerto_abierto(ip, p, 1.0) for p in (37777, 80, 443))


def red_a_revisar(dev, ip_local_hacia, alcanzable=None):
    """(red /24, ip del grabador, motivo). La red solo si es privada, este PC está
    dentro y el grabador responde ahí; si no, red None y el motivo.
    Auditado por P2P: nunca (aunque tu red de casa use el mismo 192.168.1.x que la
    del cliente, no es la misma red)."""
    destino = str(dev.get("destino") or "")
    if destino.startswith("P2P") or destino.startswith("127."):
        return None, None, ("auditado por P2P: los demás equipos solo se pueden revisar "
                            "estando conectado a la red del cliente (paso C)")
    alcanzable = alcanzable or _grabador_alcanzable
    for ip in ips_del_grabador(dev):
        red = ipaddress.ip_network(f"{ip}/24", strict=False)
        propia = ip_local_hacia(ip)
        if propia and ipaddress.ip_address(propia) in red and red.is_private \
                and alcanzable(ip):
            return red, ip, None
    if not ips_del_grabador(dev):
        return None, None, "no se conoce la IP del grabador en su red local"
    return None, None, ("este PC no está en la red del grabador: solo se puede hacer "
                        "estando conectado a la red del cliente (nunca por el túnel P2P)")


def pedir_autorizacion(red, cliente, tecnico, preguntar=input, ahora=None):
    """Pide escribir AUTORIZO para esa red. Devuelve el registro o None."""
    print(f"\n[?] Puedo revisar, SOLO MIRANDO, los demás equipos de la red {red}")
    print("    (lo que vería quien entrase por el grabador). No se prueban contraseñas,")
    print("    no se entra en ningún equipo ni se cambia nada.")
    r = preguntar(f"    Si tienes permiso del cliente ({cliente or 'sin nombre'}) para revisar "
                  f"esa red, escribe AUTORIZO (Enter = no): ").strip()
    if not idioma.es_autorizo(r):   # AUTORIZO (o AUTHORIZE en inglés)
        return None
    ahora = ahora or datetime.now()
    return {"red": str(red), "cliente": cliente, "tecnico": tecnico,
            "fecha": f"{ahora:%Y-%m-%d %H:%M:%S}", "t": ahora.timestamp(),
            "texto": "El técnico confirma tener permiso del cliente para revisar esta red."}


def comprobar_autorizacion(autorizacion, red, ahora=None):
    if not autorizacion or autorizacion.get("red") != str(red):
        raise SinAutorizacion(f"sin autorización para revisar la red {red}")
    ahora = ahora or time.time()
    if ahora - float(autorizacion.get("t", 0)) > VALIDEZ_AUTORIZACION:
        raise SinAutorizacion("la autorización caducó: vuelve a darla")


# --- C. mirar la red (solo lectura) -------------------------------------------------
def _puerto_abierto(ip, puerto, espera=ESPERA):
    try:
        with socket.create_connection((ip, puerto), timeout=espera):
            return True
    except OSError:
        return False


def _smb2_negociar(ip, espera=2.0):
    """Negociación SMB2 (lo primero que hace cualquier cliente, antes de pedir
    usuario): versión máxima y si exige firma. None si no responde."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _smb1_activo(ip, espera=2.0):
    """¿Acepta SMBv1? Solo la negociación de dialecto (sin sesión)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _nombre_netbios(ip, espera=1.5):
    """Nombre del equipo y grupo de trabajo por NetBIOS (pregunta pública, UDP 137)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _web(ip, puerto, espera=4.0):
    """Una petición GET a la portada, sin usuario: ¿qué es y pide contraseña?"""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def ruta_nmap():
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    return None


def comando_nmap(nmap, hosts, puertos, scripts=SCRIPTS_NMAP):
    """Orden de nmap: conexión TCP normal, versiones, ritmo normal y solo scripts de
    la lista blanca. Cualquier otra cosa se rechaza."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise PermissionError(MENSAJE_VERIFICADOR)


def _tabla_arp():
    """IPs que este PC tiene en su tabla ARP (equipos encendidos sin servicios)."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    return {}


_ROUTERS = r"(?i)router|gateway|arcadyan|tp-?link|huawei|zte|mikrotik|fritz|sagemcom|askey|" \
           r"technicolor|movistar|livebox|ubiquiti|unifi|draytek|openwrt|cisco"


def explorar_red(red, autorizacion, excluir=(), puertos=None, usar_nmap=True,
                 probar=_puerto_abierto, ip_local=None, extras=True, puertas_enlace=()):
    """Paso C. Necesita la autorización de esa misma red (si no, SinAutorizacion).
    Devuelve [{ip, tipo, puertos, nombre, smb, web, carpetas, windows}]."""
    # Sin código en el Verificador Dahua: solo mira, no cambia nada en los equipos.
    raise SinAutorizacion(MENSAJE_VERIFICADOR)


# --- D. qué significa cada cosa y cómo se cierra ---------------------------------
def hallazgos_de(e):
    """[(gravedad, qué se ve, qué significa, cómo cerrarlo)] de un equipo."""
    h, p = [], set(e.get("puertos") or [])
    if e.get("smb1"):
        h.append(("alta", "SMBv1 activado",
                  "es el protocolo que usó WannaCry; tiene fallos graves conocidos",
                  "desactivar SMBv1 (Características de Windows > Compatibilidad con SMB 1.0)"))
    if e.get("carpetas"):
        h.append(("alta", "carpetas visibles sin contraseña: " + ", ".join(e["carpetas"]),
                  "cualquiera en la red puede ver (o cambiar) esos archivos",
                  "quitar el acceso de Invitado/Todos a esas carpetas"))
    if 445 in p:
        smb = e.get("smb") or {}
        if smb and not smb.get("firma_obligatoria"):
            h.append(("media", "firma SMB no obligatoria",
                      "permite ataques de 'reenvío' para usar la sesión de otro usuario",
                      "exigir la firma SMB (directiva 'Firmar digitalmente las "
                      "comunicaciones (siempre)')"))
        h.append(("media", "servicio para compartir archivos de Windows (SMB) a la vista",
                  "se pueden probar contraseñas contra ese equipo",
                  "red como 'Pública' en Windows o bloquear el 445 a la red del CCTV; "
                  "contraseñas fuertes"))
    if 3389 in p:
        h.append(("alta", "escritorio remoto (RDP) abierto",
                  "se ve el nombre del equipo y se pueden probar contraseñas para manejarlo",
                  "desactivarlo si no se usa o permitirlo solo desde IPs concretas"))
    if p & {5985, 5986}:
        h.append(("alta", "administración remota de Windows (WinRM) abierta",
                  "permite ejecutar órdenes en el equipo con un usuario válido",
                  "desactivar WinRM o limitarlo a la red de administración"))
    for puerto, nombre in ((7070, "AnyDesk"), (5938, "TeamViewer"), (5900, "VNC"),
                           (21118, "RustDesk")):
        if puerto in p:
            h.append(("alta", f"control remoto ({nombre}) a la vista",
                      "si tiene acceso desatendido con contraseña floja, es una puerta "
                      "directa al equipo",
                      f"desinstalar {nombre} si no se usa; si se usa, sin acceso "
                      "desatendido o con contraseña fuerte y lista blanca"))
    for puerto, nombre in ((23, "Telnet"), (21, "FTP")):
        if puerto in p:
            h.append(("alta", f"{nombre} abierto",
                      "usuario y contraseña viajan sin cifrar",
                      f"desactivar {nombre} y usar una alternativa cifrada"))
    if p & {1433, 3306}:
        h.append(("alta", "base de datos a la vista",
                  "se pueden probar contraseñas contra los datos del negocio",
                  "que la base de datos solo escuche al programa que la usa"))
    web = e.get("web")
    if web and not web.get("pide_contrasena") and re.search(
            r"impresora|router|cámara|grabador|NAS", e.get("tipo", "")):
        h.append(("media", "web de administración cuya portada abre sin pedir contraseña",
                  "puede que cualquiera cambie su configuración (comprobarlo a mano: algunas "
                  "piden la contraseña más adentro)",
                  "poner contraseña de administrador"))
    elif web:
        h.append(("baja", "web de administración a la vista (pide contraseña)",
                  "se pueden probar contraseñas; las de fábrica son conocidas",
                  "cambiar la contraseña de fábrica"))
    if p & {9100, 515}:
        h.append(("baja", "impresión directa sin pedir nada (9100/LPD)",
                  "cualquiera en la red puede mandar trabajos a la impresora",
                  "desactivar 9100/LPD en la impresora si no se usan"))
    if "cámara" in e.get("tipo", ""):
        h.append(("media", "otra cámara o grabador en la misma red",
                  "si tiene fallos o la contraseña de fábrica, es otra puerta igual que esta",
                  "auditarlo también; firmware al día y contraseña fuerte"))
    if e.get("nombre") and (e["nombre"].get("equipo") or e["nombre"].get("grupo")):
        h.append(("baja", f"nombre visible sin entrar: {e['nombre'].get('equipo') or '?'}"
                          f" (grupo {e['nombre'].get('grupo') or '?'})",
                  "el atacante sabe a qué equipo apuntar",
                  "red como 'Pública' en Windows"))
    return h


def analizar(dev, equipos=None, autorizacion=None, motivo=None, ip_auditor=None):
    """Todo el ejercicio de un grabador, listo para el informe y la evidencia."""
    alertas = dev.get("alertas") or []
    puertas = puertas_de_entrada(alertas, dev)
    res = {"equipo": dev.get("serial") or dev.get("destino"), "puertas": puertas,
           "sabe": lo_que_sabe_el_grabador(dev), "autorizacion": autorizacion,
           "equipos": equipos or [], "motivo": motivo}
    res["conocidos"] = equipos_que_conoce(dev, excluir=[ip_auditor])
    res["frase_red"] = frase_red(dev, res["conocidos"])
    res["hallazgos"] = {e["ip"]: hallazgos_de(e) for e in res["equipos"]}
    graves = sum(1 for hs in res["hallazgos"].values() for g, *_ in hs if g == "alta")
    con_servicios = [e for e in res["equipos"] if e.get("puertos")]
    if not puertas:
        res["resumen"] = "No hay puerta de entrada conocida al grabador."
    elif not res["equipos"] and autorizacion and not motivo:
        res["resumen"] = ("Puerta de entrada: " + ", ".join(puertas) + ". Red revisada: no se "
                          "ve ningún otro equipo desde el grabador.")
    elif not res["equipos"]:
        res["resumen"] = ("Puerta de entrada: " + ", ".join(puertas) + ". Red no revisada"
                          + (f" ({motivo})" if motivo else "") + ".")
    else:
        res["resumen"] = (f"Puerta de entrada: {', '.join(puertas)}. Desde el grabador se ven "
                          f"{len(res['equipos'])} equipo(s) ({len(con_servicios)} con servicios) "
                          f"y {graves} hallazgo(s) grave(s).")
    if puertas and res["frase_red"]:
        res["resumen"] += " " + res["frase_red"] + " (según sus propios registros)."
    return res


def informe_texto(res):
    """El informe en texto (va a <base>_movimiento_lateral.txt, con su huella)."""
    L = ["QUÉ VERÍA UN ATACANTE DESDE EL GRABADOR (revisión solo mirando)", "",
         f"Equipo: {res['equipo']}", res["resumen"], ""]
    a = res.get("autorizacion")
    if a:
        L += [f"Autorización: {a.get('texto')} Red {a.get('red')}, técnico "
              f"{a.get('tecnico') or '—'}, cliente {a.get('cliente') or '—'}, {a.get('fecha')}.", ""]
    L += ["CADENA: internet -> " + (" / ".join(res["puertas"]) or "sin puerta conocida")
          + " -> grabador -> red local -> " + (f"{len(res['equipos'])} equipo(s)"
                                               if res["equipos"] else "no revisada"), ""]
    L.append("A. PUERTA DE ENTRADA AL GRABADOR")
    L += [f"  - {p}" for p in res["puertas"]] or ["  - ninguna conocida"]
    L += ["  Cómo cerrarla: firmware al día, apagar el P2P si no se usa (o VPN), "
          "contraseña fuerte y única, no abrir puertos en el router.", ""]
    L.append("B. LO QUE EL GRABADOR SABE DE LA RED")
    L += [f"  - {q}: {v}" for q, v in res["sabe"]] or ["  - nada leído"]
    conocidos = res.get("conocidos") or {}
    if res.get("frase_red"):
        L += ["", f"  {res['frase_red']}:"]
        for grupo, titulo in (("pcs", "PCs que se conectan a él"),
                              ("video", "Grabadores y otros equipos de video"),
                              ("camaras", "Cámaras")):
            if conocidos.get(grupo):
                L.append(f"    {titulo}:")
                L += [f"      {ip} ({detalle})" for ip, detalle in
                      ordenar_conocidos(grupo, conocidos[grupo])]
        L += ["  Estos equipos salen de los registros del propio grabador (sesiones, registro "
              "de accesos y cámaras añadidas), no de un escaneo. Para ver los puertos y servicios "
              "de cada uno hay que hacer la auditoría desde dentro de la red (paso C)."]
    L.append("")
    L.append("C. LO QUE SE VE DE LOS DEMÁS EQUIPOS (sin contraseña)")
    if not res["equipos"]:
        L.append("  - no revisado" + (f": {res['motivo']}" if res.get("motivo") else ""))
    for e in res["equipos"]:
        nombre = (e.get("nombre") or {}).get("equipo")
        cab = f"  {e['ip']} - {e['tipo']}" + (f" ({nombre})" if nombre else "") \
            + (f", {e['windows']}" if e.get("windows") else "")
        L.append(cab)
        if e.get("servicios"):
            # "puerto 445: ..." y no "445 ...": se leía como "445 carpetas" (visto 20/11/2026)
            L.append("     puertos abiertos: " + "; ".join(
                f"puerto {p}: {s}" for p, s in sorted(e["servicios"].items())))
        if e.get("smb"):
            L.append(f"     SMB {e['smb']['dialecto']}, firma "
                     + ("obligatoria" if e["smb"]["firma_obligatoria"] else "NO obligatoria")
                     + (", SMBv1 ACTIVO" if e.get("smb1") else ", SMBv1 apagado"))
        for g, que, sig, cierre in res["hallazgos"].get(e["ip"], []):
            L.append(f"     [{g}] {que}: {sig}. Cómo cerrarlo: {cierre}.")
    L += ["", "D. LO QUE CORTA EL CAMINO",
          "  1. Separar el CCTV en su propia red (VLAN o red de invitados): el grabador deja "
          "de ver todo lo de arriba.",
          "  2. Cerrar la puerta de entrada del grabador (paso A).",
          "  3. Corregir los hallazgos [alta] de cada equipo.", "",
          "Revisión hecha solo mirando: sin probar contraseñas, sin iniciar sesión, sin "
          "explotar fallos y sin cambiar nada en ningún equipo."]
    return "\n".join(L) + "\n"


def resumen_csv(res):
    return res.get("resumen") if res else None
