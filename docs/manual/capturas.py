"""Capturas de la ventana del verificador para el manual, con datos de ejemplo inventados:
números de serie de mentira, IP privadas o de documentación (RFC 5737) y «Cliente de
ejemplo». No se conecta a nada: la red, las nubes y el NetSDK están simulados.

    python docs\\manual\\capturas.py <carpeta de salida> [en]

Con «en», la ventana en inglés (para el manual en inglés). Deja una PNG por paso y
zonas.json (dónde está cada parte, para anotar.py). Lo usa generar.ps1."""
import ctypes
import json
import os
import sys
from unittest import mock

RAIZ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, RAIZ)
INGLES = sys.argv[2:3] == ["en"]
# Antes de importar idioma, que lo lee una vez.
os.environ["DAHUA_IDIOMA"] = "en" if INGLES else "es"
ctypes.windll.shcore.SetProcessDpiAwareness(1)
from PIL import ImageGrab  # noqa: E402

import idioma  # noqa: E402
import netsd  # noqa: E402
import portable  # noqa: E402
import ventana_portable as vp  # noqa: E402

idioma.instalar_todo()   # como al arrancar el programa: en inglés, la ventana traducida
SALIDA = os.path.abspath(sys.argv[1])
CLIENTE, SITIO = ("Sample client", "Building 2") if INGLES else ("Cliente de ejemplo", "Nave 2")
# La palabra del permiso: en inglés la ventana pide AUTHORIZE
PERMISO = idioma.AUTORIZO_EN if INGLES else "AUTORIZO"


def t(texto):
    """El texto como sale en la ventana (traducido, si va en inglés)."""
    return idioma.traducir(texto) if INGLES else texto
os.makedirs(SALIDA, exist_ok=True)
FECHA_CVE = "2026-12-10"
for objetivo, atributo, kw in (
        (netsd.DahuaNetSDKManager, "_obtener_ip_local", {"return_value": "192.168.1.55"}),
        (netsd, "fecha_base_cve", {"return_value": FECHA_CVE}),
        (vp.VentanaPortable, "_se_puede_instalar", {"return_value": True}),
        # sin consultar la IP pública de este PC (las capturas no se conectan a nada)
        (portable, "ip_publica_de_esta_red", {"return_value": None}),
        # Los resultados de las pruebas, a la carpeta de salida (no a reportes\ del repo)
        (netsd, "_carpeta_reportes", {"side_effect": lambda *s: os.path.join(SALIDA, "reportes", *s)})):
    mock.patch.object(objetivo, atributo, **kw).start()
# «Acerca de» con la huella de un .exe de ejemplo (corriendo desde el código no hay .exe)
_EJEMPLO = os.path.join(SALIDA, "VerificadorDahua_20261210.exe")
with open(_EJEMPLO, "wb") as _f:
    _f.write(b"ejemplo")
mock.patch.object(portable, "programa_a_verificar",
                  return_value=(_EJEMPLO, portable.sha256_de(_EJEMPLO))).start()

KEV = {"cve": "CVE-2021-33044", "cvss": 9.8, "kev": True, "estado": "afectado",
       "corrige": "2.800.0000016.0.R"}
FILAS_RED = [
    {"ip": "192.168.1.108", "serial": "5A01XYZPAZ00001", "modelo": "DH-XVR5108HS-I3",
     "firmware": "4.001.0000000.0.R", "estado_init": "Inicializado", "origen": "broadcast",
     "cve_afectado": [KEV, {"cve": "CVE-2022-30563", "cvss": 7.4, "estado": "afectado"}],
     "cve_posible": [], "p2pwn": "VULNERABLE", "rtsp_sin_clave": "no", "telnet": "cerrado",
     "nube": "easy4ip", "en_linea": "en_linea"},
    {"ip": "192.168.1.64", "serial": "5A02XYZPAZ00002", "modelo": "IPC-HFW2431S-S",
     "firmware": "2.800.0000000.25.R", "estado_init": "SIN INICIALIZAR (de fábrica)",
     "origen": "broadcast", "cve_afectado": [], "cve_posible": [], "p2pwn": "no vulnerable"},
    {"ip": "192.168.1.65", "serial": "5A03XYZPAZ00003", "modelo": "IPC-HDW1431T",
     "firmware": "2.800.0000000.16.R", "estado_init": "Inicializado", "origen": "broadcast",
     "cve_afectado": [{"cve": "CVE-2023-33321", "cvss": 6.5, "estado": "afectado"}],
     "cve_posible": [], "p2pwn": "no vulnerable"},
    {"ip": "192.168.1.70", "serial": "", "modelo": "", "firmware": "", "origen": "web",
     "cve_afectado": [], "cve_posible": [], "tcp_37777": True},
    {"ip": "192.168.1.90", "serial": "5A04XYZPAZ00004", "modelo": "DHI-NVR4208-4KS2",
     "firmware": "4.001.0000000.4.R", "estado_init": "Inicializado", "origen": "broadcast",
     "cve_afectado": [], "cve_posible": [], "p2pwn": "no vulnerable"},
]
SERIES = [
    {"sn": "5A01XYZPAZ00001", "estado": "en_linea", "nube": "easy4ip", "p2pwn": "VULNERABLE",
     "rtsp_sin_clave": "SÍ", "telnet": "cerrado", "ip_publica": "203.0.113.25",
     "datos_web": {"modelo": "IPC-HFW2431S-S", "firmware": "2.460.0000000.2.R (build 2017-03-08)",
                   "ip_interna": "192.168.1.64", "mac": "a0:bd:1d:00:00:01",
                   "desfase_hora": 25, "info_sin_clave": True}},
    {"sn": "5B07XYZPAZ00007", "estado": "en_linea", "nube": "Dolink/DMSS",
     "p2pwn": "no vulnerable"},
    {"sn": "5C09XYZPAZ00009", "estado": "fuera_de_linea",
     "detalle": "ninguna de las dos nubes lo ve (apagado, sin Internet, P2P desactivado o "
                "SN mal escrito)"},
]
# «Por IP»: una IP pública de documentación con el NetSDK y la web abiertos en internet y
# un grabador de la red local que contesta al broadcast.
PUBLICA, LOCAL = "203.0.113.10", "192.168.1.108"
TEXTO_IP = f"{PUBLICA}:5004\n{LOCAL}"
REGISTRO = ("=== Revisando la red 192.168.1.0/24… ===\n"
            "[i] Buscando dispositivos Dahua en la red local (Broadcast)...\n"
            "    [i] Forzando búsqueda por el adaptador local: 192.168.1.55\n"
            "    [+] Encontrado -> IP: 192.168.1.108 | S/N: 5A01XYZPAZ00001 | Estado: Inicializado\n"
            "[i] Pasada 2 de 2 del broadcast (a veces un equipo no contesta a la primera)...\n"
            "    [+] Encontrado -> IP: 192.168.1.64 | S/N: 5A02XYZPAZ00002 | Estado: SIN INICIALIZAR\n"
            "[i] Consultando 4 equipo(s)...\n"
            "[i] Compruebo si 1 equipo(s) abren el túnel P2P sin contraseña (hasta 30 s)...\n")


def filas_por_ip():
    """Las filas de «Por IP» como las saca portable.revisar_ip, con la red simulada."""
    abiertos = {PUBLICA: (80, 554, 23, 37777, 5004), LOCAL: (80, 554, 37777)}
    web = {80: "parece el grabador Dahua; título 'WEB'"}

    def nube(seriales):
        return [{"sn": s, "estado": "en_linea", "nube": "easy4ip",
                 "p2pwn": "VULNERABLE" if s == "5A05XYZPAZ00005" else "no vulnerable",
                 "rtsp_sin_clave": "no", "telnet": "cerrado"} for s in seriales]

    def sondear(ip, puerto):
        sn = "5A05XYZPAZ00005" if ip == PUBLICA else "5A01XYZPAZ00001"
        return {"realm": f"Login to {sn}", "web": "401", "serial": sn, "veredicto": "Dahua"}
    broadcast = {LOCAL: ("5A01XYZPAZ00001", {"modelo": "DH-XVR5108HS-I3",
                                             "firmware": "4.001.0000000.0.R",
                                             "estado_init": "Inicializado"})}
    with mock.patch.object(netsd, "_abre_tcp",
                           side_effect=lambda ip, p, t: p in abiertos.get(ip, ())), \
            mock.patch.object(netsd, "_identificar_servicio_web",
                              side_effect=lambda ip, p: web.get(p)), \
            mock.patch.object(netsd, "_identificar_servicio_binario", return_value=None), \
            mock.patch.object(portable, "es_ip_publica", side_effect=lambda ip: ip == PUBLICA):
        aut = portable.autorizar_ips([PUBLICA, LOCAL], CLIENTE.upper(), "JUAN BORGES",
                                     PERMISO)
        return [portable.revisar_ip(
            PUBLICA, 5004, aut, sondear=sondear, nube=nube,
            rtsp=lambda ip: "RTSP RESPONDE SIN PEDIR CREDENCIALES (200 OK)"),
            portable.revisar_ip(LOCAL, None, aut, sondear=sondear, nube=nube,
                                rtsp=lambda ip: "RTSP exige autenticación (401), como corresponde",
                                broadcast=broadcast)]


v = vp.VentanaPortable(iniciar_sdk=False)
v.version = "2026.12.10"
v.netclient = True
v.geometry("1240x700+10+10")
v.attributes("-topmost", True)
v.lbl_estado.configure(text=f"portable · NetSDK listo · CVE al {FECHA_CVE}")
if not v.btn_instalar.winfo_ismapped():
    v.btn_instalar.pack(side="right", padx=(0, 10), pady=8)
v.var_tecnico.set("Juan Borges")
v.var_cliente.set(CLIENTE)
v.var_sitio.set(SITIO)
v.var_red.set("192.168.1.0/24")

zonas = {}


def caja(w, ref=None):
    ref = ref or v
    return [w.winfo_rootx() - ref.winfo_rootx(), w.winfo_rooty() - ref.winfo_rooty(),
            w.winfo_width(), w.winfo_height()]


def foto(nombre, ventana=None, extra=None):
    ventana = ventana or v
    ventana.lift()
    ventana.update()
    x, y = ventana.winfo_rootx(), ventana.winfo_rooty()
    ImageGrab.grab((x, y, x + ventana.winfo_width(), y + ventana.winfo_height()),
                   all_screens=True).save(os.path.join(SALIDA, nombre + ".png"))
    zonas[nombre] = extra or {}


def _todos(w):
    pila, out = [w], []
    while pila:
        x = pila.pop(0)
        out.append(x)
        pila.extend(x.winfo_children())
    return out


def entrada_de(var, marco=None):
    return [w for w in _todos(marco or v) if isinstance(w, vp.tk.Entry)
            and str(w.cget("textvariable")) == str(var)][0]


def aviso():
    return [w for w in _todos(v) if isinstance(w, vp.tk.Frame)
            and w.cget("bg") == "#fff1d6" and w.winfo_ismapped()][0]


def boton_con(texto, marco=None):
    return [w for w in _todos(marco or v) if isinstance(w, vp.tk.Button)
            and str(w.cget("text")) in (texto, t(texto))][0]


def casillas(marco):
    return [w for w in _todos(marco) if isinstance(w, vp.tk.Checkbutton)]


def zonas_comunes():
    z = {"estado": caja(v.lbl_estado)}
    for clave, texto in (("actualizar", "🔄 Actualizar CVE"), ("resultados", "📁 Resultados"),
                         ("ayuda", "❓ Ayuda"), ("acerca", "ℹ Acerca de"),
                         ("idioma", "🌐 Idioma / Language"),
                         ("instalar", "💻 Instalar en este PC")):
        z[clave] = caja(boton_con(texto, v.lbl_estado.master))
    for modo in ("serie", "ip", "red"):
        z["modo_" + modo] = caja(v.botones_modo[modo])
    z["tarjetas"] = caja(v.lbl_cuentas["total"].master.master)
    z["tabla"] = caja(v.tabla.master)
    z["detalle"] = caja(v.detalle.master)
    z["completa"] = caja(v.btn_completa)
    z["pie"] = caja(v.lbl_pie)
    z["progreso"] = caja(v.progreso)
    z["registro_btn"] = caja(v.btn_registro)
    z["exportar"] = caja(boton_con("📊 Exportar a Excel"))
    etiqueta = [w for w in _todos(v) if isinstance(w, vp.tk.Label)
                and ("Buscar" in str(w.cget("text")) or "Search" in str(w.cget("text")))][0]
    texto = [w for w in etiqueta.master.winfo_children() if isinstance(w, vp.tk.Entry)][0]
    z["buscar"] = [caja(etiqueta)[0], caja(texto)[1],
                   caja(texto)[0] + caja(texto)[2] - caja(etiqueta)[0], caja(texto)[3]]
    z["tecnico"] = caja(entrada_de(v.var_tecnico))
    z["cliente"] = caja(entrada_de(v.var_cliente))
    z["sitio"] = caja(entrada_de(v.var_sitio))
    z["entregar"] = caja(entrada_de(v.var_destinatario))
    z["autorizo"] = caja(aviso())
    return z


def cambiar_modo(modo):
    v.var_modo.set(modo)
    v._cambio_modo()
    v.update()


def paso1():
    cambiar_modo("red")
    v.var_autorizo.set(PERMISO)
    v.update()
    web, nube = casillas(v.marco_red)[:2]
    z = zonas_comunes()
    z.update(red=caja(entrada_de(v.var_red)), web=caja(web), nube=caja(nube),
             revisar=caja(v.btn_red))
    foto("01_inicio_red", extra=z)
    v.after(300, paso2)


def paso2():
    v.mostrar_filas(FILAS_RED, "verificacion_red_20261210_101500.csv")
    v.lbl_pie.configure(text="Listo: 5 equipo(s) en 192.168.1.0/24. Guardado en "
                             "reportes\\verificacion_red_20261210_101500.csv")
    v.var_autorizo.set("")
    v.update()
    botones = [w for w in v.detalle.master.winfo_children()[-1].winfo_children()]
    z = zonas_comunes()
    z.update(det_completa=caja(botones[0]), det_copiar=caja(botones[1]),
             det_csv=caja(botones[2]))
    foto("02_resultados_red", extra=z)
    v.after(300, paso3)


def paso3():
    cambiar_modo("serie")
    v.txt_series.insert("1.0", "\n".join(s["sn"] for s in SERIES))
    v.var_autorizo.set(PERMISO)
    v.mostrar_filas([portable.fila_de_serial(s) for s in SERIES])
    v.lbl_pie.configure(text="Listo: 3 equipo(s). Guardado en "
                             "reportes\\en_linea_20261210_102000.csv")
    v.update()
    z = zonas_comunes()
    z.update(series=caja(v.txt_series), cargar=caja(boton_con("📄 Cargar lista (.txt, .csv, .xlsx)…", v.marco_serie)),
             comprobar=caja(v.btn_serie), revisar_ip=caja(v.btn_revisar_ip))
    foto("03_por_serie", extra=z)
    v.after(300, paso_ip)


def paso_ip():
    cambiar_modo("ip")
    v.txt_ips.insert("1.0", TEXTO_IP)
    v.var_autorizo.set(PERMISO)
    v.mostrar_filas(filas_por_ip(), "verificacion_ip_20261210_103000.csv")
    v.lbl_pie.configure(text="Listo: 2 equipo(s). Guardado en "
                             "reportes\\verificacion_ip_20261210_103000.csv")
    v.update()
    nube, tipicos = casillas(v.marco_ip)[:2]
    z = zonas_comunes()
    z.update(ips=caja(v.txt_ips), nube=caja(nube), tipicos=caja(tipicos),
             comprobar=caja(v.btn_ip))
    foto("07_por_ip", extra=z)
    v.after(300, paso4)


def paso4():
    cambiar_modo("red")
    v._registro()
    v._log(REGISTRO)
    v.ocupado = True
    v.progreso.configure(mode="indeterminate")
    v.progreso.start(12)
    for b in (v.btn_red, v.btn_serie, v.btn_ip, v.btn_completa):
        b.configure(state="disabled")
    v.lbl_pie.configure(text="[i] Compruebo si 1 equipo(s) abren el túnel P2P sin contraseña "
                             "(hasta 30 s)...")
    v.update()
    z = zonas_comunes()
    z["registro"] = caja(v.marco_registro)
    v.after(400, lambda: (foto("04_trabajando", extra=z), v.after(200, paso5)))


def paso5():
    v.progreso.stop()
    v.progreso.configure(mode="determinate", value=0)
    v.ocupado = False
    for b in (v.btn_red, v.btn_serie, v.btn_ip, v.btn_completa):
        b.configure(state="normal")
    v._registro()

    def capturar_dialogo():
        d = [w for w in v.winfo_children() if isinstance(w, vp.tk.Toplevel)][-1]
        d.attributes("-topmost", True)
        d.update()
        foto("05_auditoria_completa", ventana=d)
        d.destroy()
        v.after(300, paso6)
    v.after(800, capturar_dialogo)
    vp._DialogoAuditoria(v, "192.168.1.108")


def paso6():
    a = v.acerca_de()
    a.attributes("-topmost", True)
    a.geometry("+60+60")
    v.after(500, lambda: (foto("06_acerca_de", ventana=a), a.destroy(), v.after(200, fin)))


def fin():
    with open(os.path.join(SALIDA, "zonas.json"), "w", encoding="utf-8") as f:
        json.dump(zonas, f, ensure_ascii=False, indent=1)
    v.destroy()


v.after(800, paso1)
v.mainloop()
os.remove(_EJEMPLO)
print("ok", sorted(zonas))
