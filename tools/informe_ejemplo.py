"""informe_ejemplo.py - El informe de una «Auditoría completa con contraseña» con un
equipo INVENTADO, para enseñarlo (README) sin datos de nadie.

    python tools\\informe_ejemplo.py [carpeta de salida]     (por defecto docs\\ejemplo)
    python tools\\informe_ejemplo.py --en [carpeta]          (en inglés, para README.en.md)

Deja Informe_ejemplo.docx (en inglés, Sample_report.docx) y su PDF (con Microsoft Word
si lo hay; si no, con docx_a_pdf). Usa las mismas funciones que una auditoría real (alertas, nivel de riesgo,
puntuación, CVE de cve_dahua.json y el Word): solo los datos del equipo son de mentira.

También lleva «Qué vería un atacante desde el grabador» (lo que el grabador sabe de su
red) y la imagen de cada cámara: dibujos simples hechos aquí, no fotos de ningún sitio.

Nada es real: número de serie con el patrón de los del manual, IP privadas, IP pública
de documentación (203.0.113.0/24, RFC 5737, no existe en internet), MAC administrada
localmente (02:...), cliente, sitio y usuarios de ejemplo. No se conecta a nada.
"""
# Copyright (C) 2026 Juan Borges. Licencia GPL-3.0 (ver LICENSE).
import os
import sys
import tempfile
from datetime import datetime, timedelta

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)
os.environ.setdefault("DAHUA_SIN_DESCARGA_SDK", "1")
# En inglés, como el programa con el idioma en inglés: antes de importar idioma.
INGLES = __name__ == "__main__" and "--en" in sys.argv[1:]
if INGLES:
    os.environ["DAHUA_IDIOMA"] = "en"

import idioma  # noqa: E402
import netsd  # noqa: E402

CLIENTE = "Sample client" if INGLES else "Cliente de ejemplo"
AUTOR = "Juan Borges"
SITIO = "Sample office" if INGLES else "Oficina de ejemplo"

# Los datos inventados del equipo van en castellano, como los lee el programa; en inglés
# se traducen al hacer el Word igual que el resto del informe. Solo para este ejemplo:
# textos_en.json no cambia.
EJEMPLO_EN = {
    "NVR Recepción": "Reception NVR",
    "Grabador de red (NVR)": "Network video recorder (NVR)",
    "(IP de ejemplo)": "(sample IP)",
    "España": "Spain",
    "Ejemplo (España) — aproximada por IP (IP de ejemplo)":
        "Sample (Spain), approximate by IP (sample IP)",
    "Abiertos en la red local:": "Open on the local network:",
    "HTTPS deshabilitado (la web va sin cifrar por HTTP)":
        "HTTPS disabled (the web interface is unencrypted, over HTTP)",
    "RTSP habilitado en el puerto 554 (autenticación: sí)":
        "RTSP enabled on port 554 (authentication: yes)",
    "instalador: cuenta de administrador sin uso en los últimos 7 días (¿la dejó el "
    "instalador?)": "installer: administrator account unused in the last 7 days (left "
                    "behind by the installer?)",
    "todo": "all",
    "de fábrica": "factory",
    "Usuario de fábrica (no se puede borrar): contraseña robusta":
        "Factory user (cannot be deleted): strong password",
    "ver en directo, reproducir": "live view, playback",
    "sin accesos": "never logged in",
    "Administrador sin uso": "Unused administrator",
    "8 (6 en uso)": "8 (6 in use)",
    "cámaras conectadas": "cameras connected",
    "Grabando en los": "Recording on",
    "canales; sobrescritura habilitada; la grabación más antigua es del":
        "channels; overwrite enabled; the oldest recording is from",
    "El equipo va 7 min por delante del PC": "The device is 7 min ahead of the PC",
    "Sin audio en los 6 canales": "No audio on the 6 channels",
    "Recepción": "Reception",
    "Almacén": "Warehouse",
    "Pasillo": "Corridor",
    "Muelle de carga": "Loading dock",
}


def equipo_de_ejemplo(ahora=None):
    """Un NVR de 8 canales inventado, con los hallazgos típicos de una auditoría."""
    ahora = ahora or datetime.now()
    hace = lambda dias, h=9, m=0: (ahora - timedelta(days=dias)).replace(  # noqa: E731
        hour=h, minute=m, second=0, microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
    hora_equipo = (ahora + timedelta(minutes=7)).strftime("%Y-%m-%d %H:%M:%S")
    return {
        "_sitio": SITIO,
        "_cliente": CLIENTE,
        "_hora_pc": ahora.strftime("%Y-%m-%d %H:%M:%S"),
        "destino": "192.168.1.90",
        "ip_lan": "192.168.1.90",
        "puerto": 37777,
        "nombre_equipo": "NVR Recepción",
        "modelo": "DHI-NVR4208-4KS2",
        "serial": "5A04XYZPAZ00004",
        "tipo_dispositivo": "Grabador de red (NVR)",
        "firmware": "4.001.0000000.4.R (build 2019-03-22) | Web: 3.2.1.1000",
        "ip_publica": "203.0.113.25 (IP de ejemplo)",
        "puertos_equipo": "HTTP 80, HTTPS 443, TCP 37777, UDP 37778, RTSP 554",
        "web_local": "http://192.168.1.90",
        "estado_init": "Inicializado",
        "mac": "02:00:00:4e:56:52",
        "submask": "255.255.255.0",
        "gateway": "192.168.1.1",
        "dhcp": "No (IP fija)",
        "pais": "España",
        "ubicacion_equipo": SITIO,
        "ubicacion_ip": "Ejemplo (España) — aproximada por IP (IP de ejemplo)",
        "red_estado": ("eth0 (predeterminada): IP 192.168.1.90, máscara 255.255.255.0, "
                       "puerta de enlace 192.168.1.1, DNS 192.168.1.1"),
        "puertos_riesgo": "Abiertos en la red local: 37777 (DHIP/NetSDK), Telnet (23)",
        "https_estado": "HTTPS deshabilitado (la web va sin cifrar por HTTP)",
        "rtsp_estado": "RTSP habilitado en el puerto 554 (autenticación: sí)",
        "usuarios": "3 usuario(s): admin (admin), recepcion (user), instalador (admin)",
        "usuarios_detalle": "3 usuario(s): admin (admin), recepcion (user), instalador (admin)",
        "usuarios_onvif": "1 usuario(s) ONVIF: admin",
        "permisos_usuarios": "2 de 3 con grupo administrador (admin, instalador)",
        "cuentas_sospechosas": ("instalador: cuenta de administrador sin uso en los "
                                "últimos 7 días (¿la dejó el instalador?)"),
        "sesiones_activas": ("1 sesión(es) activa(s):\nadmin desde 192.168.1.55 (DVRIP) - "
                             f"conectado desde: {hace(0, ahora.hour, ahora.minute)}"),
        "usuarios_auditoria": [
            {"usuario": "admin", "grupo": "admin", "permisos": "todo",
             "creado": "de fábrica", "ultimo": hace(0, ahora.hour, ahora.minute),
             "obs": "Usuario de fábrica (no se puede borrar): contraseña robusta"},
            {"usuario": "recepcion", "grupo": "user", "permisos": "ver en directo, reproducir",
             "creado": hace(400), "ultimo": hace(1, 8, 12), "obs": ""},
            {"usuario": "instalador", "grupo": "admin", "permisos": "todo",
             "creado": hace(1460), "ultimo": "sin accesos", "obs": "Administrador sin uso"},
        ],
        "eventos_log": (f"Últimos 7 días: 212 evento(s) desde {hace(7)[:10]} | 6 logins "
                        f"fallidos (usuario: admin, desde 192.168.1.77) | logins correctos: 38 "
                        f"(usuarios: admin, recepcion) | cambios de configuración: 2"),
        "num_canales_txt": "8 (6 en uso)",
        "titulos_canal": ("Canal 1: Entrada\nCanal 2: Recepción\nCanal 3: Almacén\n"
                          "Canal 4: Parking\nCanal 5: Pasillo\nCanal 6: Muelle de carga"),
        "resolucion_canal": "Canales 1-6: 2688x1520 (≈4.1 MPX) [stream principal]",
        "estado_camaras": "6 de 6 cámaras conectadas",
        "discos_hdd": 1,
        "almacenamiento": "Disco 1: 2.0 TB, 3% libre, estado: Normal",
        "grabacion_estado": ("Grabando en los 6 canales; sobrescritura habilitada; la grabación "
                             f"más antigua es del {hace(23)[:10]} (≈23 días)"),
        "retencion": "≈23 días guardados",
        "salud_disco": "Disco 1: S.M.A.R.T. correcto",
        "ntp_estado": "NTP Deshabilitado",
        "hora_equipo": hora_equipo,
        "desfase_reloj": "El equipo va 7 min por delante del PC",
        "alarmas_in": 4,
        "alarmas_out": 1,
        "registro_plataformas": "Sin registro automático a plataformas",
        "mantenimiento_estado": "Reinicio automático: deshabilitado",
        "access_filter": "Filtro de acceso Deshabilitado",
        "onvif_login_check": "ONVIF exige autenticación",
        "salidas_datos": "Correo deshabilitado | FTP deshabilitado | DNS: 192.168.1.1, 8.8.8.8",
        "telnet_estado": "Telnet Habilitado",
        "sshd_estado": "SSH Deshabilitado",
        "ddns_estado": "DDNS deshabilitado",
        "upnp_estado": "UPnP Habilitado, mapeos: HTTP 80->8080/TCP, TCP 37777->37777/TCP",
        "p2p_clasico_estado": "P2P clásico (T2UServer) Habilitado, servidor: www.easy4ipcloud.com",
        "snmp_estado": "SNMP Deshabilitado",
        "multicast_estado": "Multicast Deshabilitado",
        "bloqueo_login_estado": "Bloquea tras 5 intento(s) fallido(s)",
        "audio_grabacion": "Sin audio en los 6 canales",
        "marca_agua": "Marca de agua activada en los 6 canal(es)",
        "metodo": "NetSDK oficial (LoginWithHighLevelSecurity, TCP)",
        "clave_admin": "robusta",
        # cámaras IP inventadas (sin serie ni MAC): de aquí salen las que «conoce» el grabador
        "camaras_ip": "\n".join(
            f"Canal {c} (IPC): IP 192.168.1.{100 + c} | Modelo {m} | Serial — | FW {fw} | MAC —"
            for c, m, fw in ((1, "DH-IPC-HFW2441S-S", "2.840.0000000.18.R"),
                             (2, "DH-IPC-HDW2441T-S", "2.840.0000000.18.R"),
                             (3, "DH-IPC-HFW1230S", "2.622.0000000.31.R"),
                             (4, "DH-IPC-HFW2441S-S", "2.840.0000000.18.R"),
                             (5, "DH-IPC-HDW1230T1", "2.622.0000000.31.R"),
                             (6, "DH-IPC-HFW1230S", "2.622.0000000.31.R"))),
        "_evidencia_log": [
            {"hora": hace(0, 8, 2), "tipo": "Login", "detalle": "usuario admin desde 192.168.1.55"},
            {"hora": hace(1, 8, 12), "tipo": "Login",
             "detalle": "usuario recepcion desde 192.168.1.60"},
            {"hora": hace(3, 22, 41), "tipo": "Login fallido",
             "detalle": "usuario admin desde 192.168.1.77"},
        ],
    }


# Escenas de las capturas: (canal, nombre, cielo/pared, suelo, objetos)
_ESCENAS = (
    (1, "Entrada", (150, 170, 190), (95, 95, 92), "puerta"),
    (2, "Recepción", (205, 200, 185), (120, 105, 90), "mostrador"),
    (3, "Almacén", (175, 175, 170), (110, 110, 105), "estanterias"),
    (4, "Parking", (140, 165, 200), (70, 72, 75), "coches"),
    (5, "Pasillo", (215, 212, 205), (150, 140, 125), "pasillo"),
    (6, "Muelle de carga", (160, 165, 170), (85, 85, 85), "persianas"),
)


def capturas_de_ejemplo(carpeta, ahora=None):
    """Dibuja una imagen INVENTADA por canal (formas simples con el texto que el grabador
    sobreimprime: fecha arriba y nombre del canal abajo). No son fotos de ningún sitio."""
    import random
    from PIL import Image, ImageDraw, ImageFont
    ahora = ahora or datetime.now()
    os.makedirs(carpeta, exist_ok=True)
    try:
        letra = ImageFont.truetype("arial.ttf", 30)
    except OSError:
        letra = ImageFont.load_default()
    capturas = {}
    for canal, nombre, fondo, suelo, tipo in _ESCENAS:
        rnd = random.Random(canal)
        w, h = 1280, 720
        img = Image.new("RGB", (w, h), fondo)
        d = ImageDraw.Draw(img)
        horizonte = int(h * .45)
        for y in range(horizonte, h):  # suelo con degradado
            t = (y - horizonte) / (h - horizonte)
            d.line([(0, y), (w, y)], fill=tuple(int(c * (0.8 + 0.4 * t)) for c in suelo))
        for x in range(-w, 2 * w, 160):  # líneas del suelo hacia el fondo
            d.line([(w // 2, horizonte), (x, h)], fill=tuple(c - 25 for c in suelo), width=2)
        if tipo == "puerta":
            d.rectangle([520, 150, 760, horizonte + 60], fill=(80, 60, 45), outline=(40, 30, 20), width=6)
            d.rectangle([545, 180, 735, 330], fill=(170, 200, 215))
            d.ellipse([720, 340, 740, 360], fill=(200, 180, 90))
        elif tipo == "mostrador":
            d.rectangle([250, 330, 1030, 470], fill=(140, 90, 60), outline=(70, 45, 30), width=5)
            d.rectangle([250, 300, 1030, 335], fill=(220, 215, 205))
            d.rectangle([560, 220, 700, 300], fill=(40, 40, 45))
        elif tipo == "estanterias":
            for x0 in (80, 450, 820):
                d.rectangle([x0, 90, x0 + 330, horizonte + 120], outline=(60, 70, 90), width=8)
                for y0 in range(140, horizonte + 120, 80):
                    d.line([(x0, y0), (x0 + 330, y0)], fill=(60, 70, 90), width=6)
                    for b in range(x0 + 15, x0 + 300, 70):
                        alto = rnd.randint(30, 60)
                        d.rectangle([b, y0 - alto, b + 55, y0 - 4],
                                    fill=(rnd.randint(150, 200), rnd.randint(120, 160), 90))
        elif tipo == "coches":
            for i, x0 in enumerate((120, 480, 840)):
                color = ((180, 30, 30), (220, 220, 225), (40, 60, 110))[i]
                d.rounded_rectangle([x0, 400, x0 + 300, 520], 25, fill=color)
                d.rounded_rectangle([x0 + 50, 340, x0 + 250, 410], 20, fill=color)
                d.rectangle([x0 + 70, 352, x0 + 230, 400], fill=(150, 180, 200))
                for rx in (x0 + 40, x0 + 200):
                    d.ellipse([rx, 490, rx + 60, 550], fill=(25, 25, 25))
            for x in range(80, w, 360):
                d.line([(x, 560), (x + 60, h)], fill=(230, 230, 230), width=6)
        elif tipo == "pasillo":
            d.polygon([(0, 0), (420, 200), (420, horizonte + 90), (0, h)], fill=(190, 185, 175))
            d.polygon([(w, 0), (860, 200), (860, horizonte + 90), (w, h)], fill=(180, 176, 168))
            d.rectangle([420, 200, 860, horizonte + 90], fill=(225, 222, 215))
            for x0, y0 in ((150, 210), (1000, 210)):
                d.rectangle([x0, y0, x0 + 110, y0 + 260], fill=(120, 90, 60))
            d.rectangle([560, 60, 720, 85], fill=(250, 250, 235))
        elif tipo == "persianas":
            for x0 in (90, 500, 910):
                d.rectangle([x0, 110, x0 + 290, horizonte + 80], fill=(150, 155, 160))
                for y0 in range(115, horizonte + 80, 18):
                    d.line([(x0, y0), (x0 + 290, y0)], fill=(115, 120, 125), width=3)
            d.rectangle([520, 470, 760, 600], fill=(160, 120, 70), outline=(90, 65, 35), width=5)
        ruido = Image.effect_noise((w, h), 18).convert("RGB")  # grano de cámara
        img = Image.blend(img, ruido, 0.08)
        d = ImageDraw.Draw(img)
        fecha = ahora.strftime("%d-%m-%Y %H:%M:%S")
        nombre = idioma.traducir(nombre)  # el nombre del canal, en el idioma del informe
        for texto, (x, y) in ((fecha, (30, 24)), (nombre, (w - 30 - d.textlength(nombre, letra), h - 58))):
            d.text((x + 2, y + 2), texto, font=letra, fill=(0, 0, 0))
            d.text((x, y), texto, font=letra, fill=(255, 255, 255))
        ruta = os.path.join(carpeta, f"canal_{canal}.jpg")
        img.save(ruta, "JPEG", quality=85)
        capturas[str(canal)] = ruta
    return capturas


def lo_que_veria_un_atacante(dev):
    """El mismo análisis que hace el programa (movimiento_lateral.analizar): en el
    Verificador no se revisa la red, solo lo que el grabador ya sabe de ella."""
    import movimiento_lateral as ml
    motivo = ("el Verificador Dahua solo mira el equipo auditado, no otros equipos de la "
              "red (eso lo hace el Auditor)")
    res = ml.analizar(dev, [], None, motivo, ip_auditor="192.168.1.20")
    dev["movimiento_lateral"] = res
    dev["movimiento_lateral_resumen"] = ml.resumen_csv(res)
    return dev


def calcular(dev):
    """Lo mismo que calcula el programa antes del informe (netsd, tras consultar)."""
    if dev.get("capturas"):
        dev["revision_imagenes"] = netsd.revisar_capturas(dev["capturas"])
    ip = dev.get("ip_lan") or dev.get("destino")
    dev["exposicion_publica"] = netsd._evaluar_exposicion_publica(ip)
    dev["vulnerabilidades"] = netsd.resumen_vulnerabilidades(dev)
    dev["vulnerabilidades_alerta"] = netsd._evaluar_vulnerabilidades(dev["vulnerabilidades"])
    dev["alertas"] = netsd.evaluar_alertas_dispositivo(dev)
    dev["nivel_riesgo"] = netsd._calcular_nivel_riesgo(dev["alertas"])
    dev["puntuacion"] = netsd.puntuacion_seguridad(dev["alertas"])
    dev["recomendaciones"] = netsd._recomendaciones_para_alertas(dev["alertas"])
    return dev


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    argv = [a for a in argv if a != "--en"]
    salida = os.path.abspath(argv[0] if argv else os.path.join(RAIZ, "docs", "ejemplo"))
    os.makedirs(salida, exist_ok=True)
    if INGLES:
        idioma.anadir_textos(EJEMPLO_EN)
        idioma.instalar_todo()  # como al arrancar el programa en inglés
    dev = equipo_de_ejemplo()
    ruta = os.path.join(salida, "Sample_report.docx" if INGLES else "Informe_ejemplo.docx")
    with tempfile.TemporaryDirectory() as tmp:  # las imágenes van dentro del Word
        dev["capturas"] = capturas_de_ejemplo(tmp)
        dev = lo_que_veria_un_atacante(calcular(dev))
        netsd.exportar_reporte_word([dev], ruta, modo_seguridad=True, cliente=CLIENTE,
                                    autor=AUTOR)
    print(f"[i] {len(dev['alertas'])} alerta(s), riesgo {dev['nivel_riesgo']}, "
          f"puntuación {dev['puntuacion']}")
    print(f"[i] {dev['movimiento_lateral']['resumen']}")
    print(f"[i] {dev.get('revision_imagenes')}")
    print(f"[✔] {ruta}")
    pdf = netsd._word_a_pdf(ruta)
    print(f"[✔] {pdf}" if pdf else "[i] No se pudo hacer el PDF.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
