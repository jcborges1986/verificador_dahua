"""idioma.py - Idioma (Español / English) y país (España / Genérico) del programa.

Se guardan en la configuración del usuario (%LOCALAPPDATA%\\DahuaAuditor\\config.json,
la misma que usa netsd) con las claves "idioma" ("es" / "en") y "pais" ("ES" / "GEN").
Por defecto: Español y España, o sea, el programa como siempre.

El código sigue escrito en español. El inglés se pone al MOSTRAR el texto:
- consola: instalar_consola(modulo) cambia print/input de ese módulo por unos que
  traducen (y aceptan «y»/«yes» como «s»);
- ventanas Tk: instalar_tk() traduce text/label/title de botones, etiquetas, menús,
  pestañas, títulos y los cuadros de aviso;
- informes Word/Excel: instalar_informes() traduce el documento justo antes de guardarlo.

La traducción sale de textos_en.json (español → inglés). Primero se busca la frase
entera; si no está, se cambian los trozos conocidos (frases fijas de un f-string), del
más largo al más corto y solo entre límites de palabra. Lo que no esté en el
diccionario sale en español: nunca se rompe nada por faltar una traducción.

El país decide la parte legal: con España, el informe ENS, las leyes españolas del
aviso de confidencialidad, etc.; con Genérico, esas partes no salen o salen sin
citar normativa española (ver es_espana() donde se usa).
"""
import json
import os
import re
import sys

IDIOMAS = {"es": "Español", "en": "English"}
PAISES = {"ES": "España", "GEN": "Genérico / Generic"}

_estado = {"idioma": None, "pais": None}
_dic = None
_patron = None
_cache = {}


def _ruta_config():
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.join(base, "DahuaAuditor", "config.json")


def _leer_config():
    try:
        with open(_ruta_config(), encoding="utf-8") as f:
            return json.load(f) or {}
    except (OSError, ValueError):
        return {}


def _en_tests():
    """En los tests se usa Español/España aunque la configuración real del PC diga
    otra cosa (los tests comparan textos en español). test_idioma.py pone
    DAHUA_IDIOMA_CONFIG=1 para probar la configuración, en una carpeta temporal."""
    return "unittest" in sys.modules and not os.environ.get("DAHUA_IDIOMA_CONFIG")


def _cargar():
    if _estado["idioma"] is None:
        cfg = {} if _en_tests() else _leer_config()
        _estado["idioma"] = os.environ.get("DAHUA_IDIOMA") or cfg.get("idioma") or "es"
        _estado["pais"] = os.environ.get("DAHUA_PAIS") or cfg.get("pais") or "ES"
        if _estado["idioma"] not in IDIOMAS:
            _estado["idioma"] = "es"
        if _estado["pais"] not in PAISES:
            _estado["pais"] = "ES"


def idioma():
    _cargar()
    return _estado["idioma"]


def pais():
    _cargar()
    return _estado["pais"]


def es_ingles():
    return idioma() == "en"


def es_espana():
    return pais() == "ES"


def guardar(idioma_nuevo=None, pais_nuevo=None):
    """Guarda idioma y/o país en la configuración. Vale desde ya para este proceso;
    las ventanas ya abiertas cambian del todo al volver a abrir el programa."""
    cfg = _leer_config()
    if idioma_nuevo in IDIOMAS:
        cfg["idioma"] = idioma_nuevo
        _estado["idioma"] = idioma_nuevo
    if pais_nuevo in PAISES:
        cfg["pais"] = pais_nuevo
        _estado["pais"] = pais_nuevo
    try:
        os.makedirs(os.path.dirname(_ruta_config()), exist_ok=True)
        with open(_ruta_config(), "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except OSError:
        pass
    _cache.clear()


def entorno():
    """Variables para un proceso hijo (motor de la ventana, túnel...), para que
    use el mismo país. El idioma del motor de la ventana lo pone la ventana."""
    return {"DAHUA_IDIOMA": idioma(), "DAHUA_PAIS": pais()}


# --- diccionario -------------------------------------------------------------

def _carpetas():
    aqui = os.path.dirname(os.path.abspath(__file__))
    res = [aqui]
    if getattr(sys, "frozen", False):
        res.insert(0, os.path.dirname(os.path.abspath(sys.executable)))
    if hasattr(sys, "_MEIPASS"):
        res.append(sys._MEIPASS)
    return res


# Textos que añade quien llama (p. ej. los datos inventados de tools/informe_ejemplo.py),
# sin tocar textos_en.json.
_EXTRA = {}


def anadir_textos(pares):
    """Añade traducciones para este proceso (las de textos_en.json siguen igual)."""
    global _dic, _patron
    _EXTRA.update(pares)
    _dic = _patron = None
    _cache.clear()


def _diccionario():
    global _dic, _patron
    if _dic is None:
        _dic = {}
        for carpeta in _carpetas():
            try:
                with open(os.path.join(carpeta, "textos_en.json"), encoding="utf-8") as f:
                    datos = json.load(f)
                break
            except (OSError, ValueError):
                continue
        else:
            datos = {}
        datos = {**datos, **_EXTRA}
        for es, en in datos.items():
            if isinstance(en, str) and en and en != es:
                _dic[es.strip()] = en.strip()
        trozos = sorted((k for k in _dic if len(k) >= 4), key=len, reverse=True)
        if trozos:
            # Solo entre límites de palabra: «canal» no cambia dentro de «canales». El
            # límite se mira solo en el lado que acaba en letra: un trozo como «Si tienes
            # permiso del cliente (» va pegado a lo que sigue («(sin nombre)») y antes no
            # se reconocía (visto real 30/11/2026).
            def _alt(k):
                ini = r"(?<!\w)" if re.match(r"\w", k) else ""
                fin = r"(?!\w)" if re.search(r"\w$", k) else ""
                return ini + re.escape(k) + fin
            _patron = re.compile("|".join(_alt(k) for k in trozos))
    return _dic


# País «Genérico»: las citas de leyes españolas se quitan o se cambian por algo neutro
# (en los dos idiomas, antes de traducir). Lo que es un bloque entero (aviso legal,
# marco normativo, ENS...) lo decide el propio código con es_espana().
_AJUSTES_GENERICO = [
    (re.compile(r"Agencia Española de Protección de Datos \(AEPD\)"),
     "autoridad de protección de datos"),
    (re.compile(r"\bla AEPD\b"), "la autoridad de protección de datos"),
    (re.compile(r"\bAEPD\b"), "autoridad de protección de datos"),
    (re.compile(r"Policía / Guardia Civil / juzgado"), "Policía / juzgado"),
    (re.compile(r"\s*\((?:RGPD|LOPDGDD)(?:/LOPDGDD)?(?: art\. [\d.]+[a-z.]*)?(?:, [^)]*)?\)"), ""),
    (re.compile(r"(?:LOPDGDD|RGPD|ENS) (?:art\. ?[\d.]+[a-z.]*|[a-z]{2}\.[a-z]{3,4}\.\d+[^;]*)(?:; )?"), ""),
    (re.compile(r"\bdel (?:RGPD/LOPDGDD|LOPDGDD|RGPD)\b"), "de la normativa de protección de datos"),
    (re.compile(r"\bel (?:RGPD/LOPDGDD|LOPDGDD|RGPD)\b"), "la normativa de protección de datos"),
    (re.compile(r"\bRGPD/LOPDGDD\b|\bLOPDGDD\b|\bRGPD\b"), "la normativa de protección de datos"),
]


def _ajustar_pais(texto):
    original = texto
    for patron, cambio in _AJUSTES_GENERICO:
        texto = patron.sub(cambio, texto)
    if original.strip() and not texto.strip():
        return "—"   # una celda que solo citaba leyes españolas
    return texto


def traducir(texto):
    """El texto en el idioma y país elegidos (en español y España, tal cual)."""
    if not isinstance(texto, str) or not texto:
        return texto
    if not es_espana():
        texto = _ajustar_pais(texto)
    if not es_ingles():
        return texto
    return _traducir_en(texto)


def activo():
    """Hay que tocar lo que se muestra (inglés o país distinto de España)."""
    return es_ingles() or not es_espana()


# Palabras de unión que solo se traducen cuando son TODO el trozo (p. ej. el « de » de
# «Página 1 de 3» en la cabecera del Word, que va en su propio trozo entre campos):
# sueltas dentro de una frase podrían ser parte de un nombre («Ayuntamiento de ...»).
_SOLO_ENTERAS = {"de": "of", "para": "for", "Página": "Page"}
# «1 de 1», «0 de 4 canal(es)»...: entre números siempre es «of».
_RE_N_DE_M = re.compile(r"(\d+) de (\d+)")

# Palabras sueltas que van pegadas a un dato (número, fecha, IP) y que, solas, serían
# demasiado cortas o ambiguas para el diccionario.
_FECHA = r"\d{4}-\d{2}-\d{2}"
_REGLAS_EN = [
    (re.compile(r"\bRed (?=\d)"), "Network "),                       # Red 192.168.1.0/24
    (re.compile(r"\bpuertos? (?=\d)"), "port "),                     # puerto 53: DNS
    (re.compile(rf"\bdesde (?={_FECHA})"), "since "),                # desde 2026-11-25
    (re.compile(r"\bdesde (?=\d)"), "from "),                        # admin desde 192.168...
    (re.compile(rf"\bel (?={_FECHA})"), "on "),                      # autorizada ... el 2026-11-30
    (re.compile(rf" de (?={_FECHA})"), " of "),                      # versión X de 2021-07-10
    (re.compile(r"(Copy no\. \S+) para "), r"\1 for "),              # Copia nº ... para PEPE
    (re.compile(r"^Y (?=\d)"), "And "),                              # Y 10 punto(s) más...
    (re.compile(r"\btime/veces\b"), "time(s)"),
    # Restos de frases que el diccionario parte por otro sitio.
    (re.compile(r"\btime\(s\) en la última semana"), "time(s) in the last week"),
    (re.compile(r"\bfor administración remota, usar una VPN"), "for remote administration, use a VPN"),
    (re.compile(r"\bdevice\(s\) de oficina"), "office device(s)"),
]

# Sufijos de los archivos del informe (<base>_cumplimiento.docx...). En inglés, en inglés.
# Quien escribe y quien vuelve a leer un archivo (p. ej. _huellas.txt en el registro de
# entregas) usan los dos sufijo_archivo(), así que siempre coinciden en un mismo idioma.
SUFIJOS_EN = {
    "_cumplimiento": "_compliance",
    "_evidencia": "_evidence",
    "_huellas": "_hashes",
    "_movimiento_lateral": "_lateral_movement",
    "_plan_accion": "_action_plan",
    "_resumen_cliente": "_client_summary",
    "_usuarios": "_users",
    "_borrador_brecha": "_breach_draft",
}


# Cabecera del CSV del informe en inglés (el programa no lo vuelve a leer: es para el
# cliente o para otra herramienta). Lo que no esté aquí sale igual.
COLUMNAS_CSV_EN = {
    "Destino": "Target", "Puerto": "Port", "Nivel_Riesgo": "Risk_Level", "Puntuacion": "Score",
    "Puntuacion_Anterior": "Previous_Score", "Expuesto_A_Internet": "Exposed_To_Internet",
    "Nombre_Equipo": "Device_Name", "Modelo": "Model", "Serial": "Serial", "Tipo": "Type",
    "Firmware": "Firmware", "CVE_Conocidos": "Known_CVE", "IP LAN": "LAN IP", "IP WAN": "WAN IP",
    "IP_Publica": "Public_IP", "IP_Publica_Red_PC": "Public_IP_PC_Network",
    "Puertos_Equipo": "Device_Ports", "Web_Equipo": "Device_Web", "Estado_Init": "Init_Status",
    "MAC": "MAC", "Vendor": "Vendor", "Mascara": "Netmask", "Gateway": "Gateway", "DHCP": "DHCP",
    "Definicion": "Definition", "Grupo_Maquina": "Machine_Group", "Pais": "Country",
    "Origen": "Origin", "Ubicacion_Equipo": "Device_Location", "Coordenadas": "Coordinates",
    "Ubicacion_IP": "IP_Location", "Usuario_Autenticado": "Authenticated_User",
    "Usuarios_En_Dispositivo": "Users_On_Device", "Usuarios_ONVIF": "ONVIF_Users",
    "Sesiones_Activas": "Active_Sessions", "Permisos_Usuarios": "User_Permissions",
    "Registro_Eventos": "Event_Log", "Dias_Guardados": "Days_Kept", "Telnet_Estado": "Telnet_Status",
    "Salud_Disco": "Disk_Health", "DDNS": "DDNS", "Cambios_Datos": "Data_Changes",
    "Usuarios_Auditoria": "Audit_Users", "P2P_Sin_Clave": "P2P_Without_Password",
    "Envio_Datos": "Data_Sent_Out", "Registro_Plataformas": "Platform_Registration",
    "Mantenimiento": "Maintenance", "ONVIF_Sospechosas": "Suspicious_ONVIF",
    "P2P_Camaras": "Camera_P2P", "Camaras_Internet": "Internet_Cameras",
    "Cuentas_Sospechosas": "Suspicious_Accounts", "Cuentas_En_Uso": "Accounts_In_Use",
    "Cuentas_En_Otros_Equipos": "Accounts_On_Other_Devices", "Nº_Canales": "No_Channels",
    "Canales_Tipo": "Channel_Types", "Canales_Video_In": "Video_In_Channels",
    "Canales_Video_Out": "Video_Out_Channels", "Canales_Alarma_In": "Alarm_In_Channels",
    "Canales_Alarma_Out": "Alarm_Out_Channels", "Canales_Detalle": "Channel_Detail",
    "Nombres_Canal": "Channel_Names", "Resolucion_Grabacion": "Recording_Resolution",
    "Camaras_IP": "IP_Cameras", "Claves_Camaras": "Camera_Passwords",
    "Hora_Camaras": "Camera_Time", "Corregido": "Fixed", "Estado_Camaras": "Camera_Status",
    "Discos_HDD": "HDD_Disks", "Almacenamiento": "Storage", "Grabacion": "Recording",
    "NTP_Estado": "NTP_Status", "Red": "Network", "Reset_Pwd": "Password_Reset",
    "Alarmas_In": "Alarm_Inputs", "Alarmas_Out": "Alarm_Outputs", "Hora_Equipo": "Device_Time",
    "Filtro_Acceso": "Access_Filter", "Login_ONVIF": "ONVIF_Login", "SSH_Estado": "SSH_Status",
    "UPnP_Estado": "UPnP_Status", "P2P_Clasico_Estado": "Classic_P2P_Status",
    "Modo_Cuenta_PaaS": "Account_Mode_PaaS", "SNMP_Estado": "SNMP_Status",
    "Multicast_Estado": "Multicast_Status", "Bloqueo_Login_Estado": "Login_Lockout_Status",
    "Recuperacion_Clave": "Password_Recovery", "Audio_Grabacion": "Audio_Recording",
    "Marca_Agua": "Watermark", "Reputacion_IPs": "IP_Reputation", "Shodan": "Shodan",
    "DNS": "DNS", "Aislamiento_Red": "Network_Isolation", "Movimiento_Lateral": "Lateral_Movement",
    "Metodo": "Method", "Descripcion": "Description", "Alerta_Credenciales": "Credentials_Alert",
    "Puertos_Riesgo": "Risk_Ports", "Alerta_Puertos_Criticos": "Critical_Ports_Alert",
    "HTTPS_Estado": "HTTPS_Status", "Alerta_HTTPS": "HTTPS_Alert", "Certificado_DSS": "DSS_Certificate",
    "RTSP_Estado": "RTSP_Status", "Alerta_RTSP": "RTSP_Alert", "Alerta_Firmware": "Firmware_Alert",
    "Alerta_Reloj": "Clock_Alert", "Alerta_ONVIF": "ONVIF_Alert",
    "Alerta_Usuario_Default": "Default_User_Alert", "Alerta_Almacenamiento": "Storage_Alert",
    "Alerta_NTP": "NTP_Alert", "Alerta_ONVIF_Sin_Login": "ONVIF_No_Login_Alert",
    "Alerta_Sin_Filtro_Acceso": "No_Access_Filter_Alert", "Alerta_UPnP": "UPnP_Alert",
    "Alerta_SNMP": "SNMP_Alert", "Alerta_Bloqueo_Login": "Login_Lockout_Alert",
    "Alerta_Puerto_Defecto": "Default_Port_Alert", "Alerta_Grabacion": "Recording_Alert",
    "Alerta_Camaras_IP": "IP_Cameras_Alert", "Alerta_CVE": "CVE_Alert",
    "Exposicion_IP_Publica": "Public_IP_Exposure", "Alerta_Puertos_Internet": "Internet_Ports_Alert",
    "Recomendaciones": "Recommendations", "Cambio_Vs_Auditoria_Anterior": "Change_Vs_Previous_Audit",
    "RESUMEN DE CONEXIÓN": "CONNECTION SUMMARY", "N": "N", "Estado": "Status", "Motivo": "Reason",
}


def columna_csv(nombre):
    """El nombre de una columna del CSV del informe en el idioma elegido."""
    return COLUMNAS_CSV_EN.get(nombre, nombre) if es_ingles() else nombre


def sufijo_archivo(sufijo):
    """El sufijo del archivo en el idioma elegido («_huellas» → «_hashes» en inglés)."""
    return SUFIJOS_EN.get(sufijo, sufijo) if es_ingles() else sufijo


# Permiso del cliente: en español se escribe AUTORIZO; en inglés se pide AUTHORIZE.
# Se aceptan las dos en cualquier idioma (es_autorizo).
AUTORIZO_EN = "AUTHORIZE"
_RE_AUTORIZO = re.compile(r"\bAUTORIZO\b")


def es_autorizo(texto):
    """¿Escribió la palabra del permiso? AUTORIZO o AUTHORIZE, en mayúsculas."""
    return (texto or "").strip() in ("AUTORIZO", AUTORIZO_EN)


def _traducir_en(texto):
    if texto in _cache:
        return _cache[texto]
    dic = _diccionario()
    if not dic:
        return texto
    lineas = texto.split("\n")
    res = []
    for linea in lineas:
        nucleo = linea.strip()
        if not nucleo:
            res.append(linea)
            continue
        entera = dic.get(nucleo) or _SOLO_ENTERAS.get(nucleo)
        if entera:
            ini = linea[:len(linea) - len(linea.lstrip())]
            fin = linea[len(linea.rstrip()):]
            res.append(ini + entera + fin)
        else:
            if _patron is not None:
                linea = _patron.sub(lambda m: dic[m.group(0)], linea)
            linea = _RE_N_DE_M.sub(r"\1 of \2", linea)
            for patron, cambio in _REGLAS_EN:
                linea = patron.sub(cambio, linea)
            res.append(linea)
    # La palabra que se escribe para dar permiso, también en inglés (es_autorizo()).
    salida = _RE_AUTORIZO.sub(AUTORIZO_EN, "\n".join(res))
    # Los nombres de archivo que se citan («_huellas.txt») como se llaman en inglés.
    for es_suf, en_suf in SUFIJOS_EN.items():
        salida = salida.replace(es_suf + ".", en_suf + ".")
    if len(_cache) < 20000:
        _cache[texto] = salida
    return salida


# Atajo corto para el código: _t("texto").
_t = traducir


def respuesta(texto):
    """Lo que escribe el usuario, en el idioma del código: en inglés «y»/«yes» son «s»."""
    if not es_ingles() or not isinstance(texto, str):
        return texto
    limpio = texto.strip().lower()
    if limpio in ("y", "yes"):
        return texto.replace(texto.strip(), "s")
    return texto


# --- consola -------------------------------------------------------------------

def instalar_consola(*modulos):
    """Cambia print/input de esos módulos por unos que traducen. No hace nada en
    español, ni si el motor corre dentro de la ventana del auditor (la ventana lee
    sus mensajes en español y traduce ella lo que enseña)."""
    if not activo() or os.environ.get("DAHUA_GUI") == "1":
        return
    import builtins
    for mod in modulos:
        if getattr(mod, "_idioma_consola", False):
            continue
        print_orig = mod.__dict__.get("print", builtins.print)

        def _print(*args, _p=print_orig, **kw):
            _p(*[traducir(a) if isinstance(a, str) else a for a in args], **kw)

        def _input(prompt="", _m=mod):
            entrada = getattr(builtins, "input")
            return respuesta(entrada(traducir(prompt)))

        mod.print = _print
        mod.input = _input
        mod._idioma_consola = True


_global_instalado = False


def instalar_todo():
    """Al arrancar cualquier programa (auditor, motor de la ventana, verificador,
    visor). En español no hace nada. En inglés: la consola traduce lo que imprime y
    pregunta (salvo el motor de la ventana, que sigue en español porque la ventana lee
    sus mensajes; ahí solo se acepta «y» como «s»), las ventanas Tk se traducen y los
    informes Word/Excel también."""
    global _global_instalado
    if _global_instalado or not activo():
        return
    _global_instalado = True
    import builtins
    en_motor = os.environ.get("DAHUA_GUI") == "1"
    print_orig = builtins.print
    input_orig = builtins.input

    if not en_motor:
        def _print(*args, **kw):
            print_orig(*[traducir(a) if isinstance(a, str) else a for a in args], **kw)
        builtins.print = _print

    def _input(prompt=""):
        if not en_motor:
            prompt = traducir(prompt)
        return respuesta(input_orig(prompt))
    builtins.input = _input
    instalar_tk()
    instalar_informes()


# --- selectores --------------------------------------------------------------------

def opcion_consola():
    """Opción del menú de consola: elegir idioma y país (bilingüe a propósito)."""
    print("\nIdioma / Language:")
    print("  1. Español")
    print("  2. English")
    r = input(f"[{'2' if es_ingles() else '1'}]: ").strip()
    nuevo_idioma = {"1": "es", "2": "en"}.get(r, idioma())
    print("\nPaís / Country:")
    print("  1. España / Spain (ENS, leyes españolas / Spanish law)")
    print("  2. Genérico / Generic (sin normativa española / no Spanish law)")
    # Al pasar a inglés se propone Genérico (pedido 30/11/2026); Enter lo acepta.
    pais_defecto = "GEN" if nuevo_idioma == "en" and idioma() != "en" else pais()
    r = input(f"[{'1' if pais_defecto == 'ES' else '2'}]: ").strip()
    nuevo_pais = {"1": "ES", "2": "GEN"}.get(r, pais_defecto)
    guardar(nuevo_idioma, nuevo_pais)
    print(f"\n[✔] {IDIOMAS[nuevo_idioma]} · {PAISES[nuevo_pais]}")
    print("[i] Cierra y vuelve a abrir el programa para verlo todo en el idioma elegido. / "
          "Close and reopen the program to see everything in the chosen language.")


def dialogo_tk(padre, al_guardar=None):
    """Cuadro «Idioma / Language» de las ventanas (bilingüe a propósito)."""
    import tkinter as tk
    from tkinter import ttk
    v = tk.Toplevel(padre)
    v.title("Idioma / Language")
    v.resizable(False, False)
    v.transient(padre)
    cuerpo = tk.Frame(v, padx=18, pady=14)
    cuerpo.pack()
    tk.Label(cuerpo, text="Idioma / Language").grid(row=0, column=0, sticky="w", pady=4)
    var_i = tk.StringVar(value=IDIOMAS[idioma()])
    combo_i = ttk.Combobox(cuerpo, textvariable=var_i, values=list(IDIOMAS.values()),
                           state="readonly", width=24)
    combo_i.grid(row=0, column=1, padx=(10, 0))
    tk.Label(cuerpo, text="País / Country").grid(row=1, column=0, sticky="w", pady=4)
    var_p = tk.StringVar(value=PAISES[pais()])
    ttk.Combobox(cuerpo, textvariable=var_p, values=list(PAISES.values()),
                 state="readonly", width=24).grid(row=1, column=1, padx=(10, 0))

    def _al_elegir_idioma(_e=None):
        # Al elegir inglés, el país pasa a Genérico (se puede volver a cambiar).
        if var_i.get() == IDIOMAS["en"]:
            var_p.set(PAISES["GEN"])
    combo_i.bind("<<ComboboxSelected>>", _al_elegir_idioma)
    tk.Label(cuerpo, fg="#666", justify="left", wraplength=330,
             text="España: informe ENS y leyes españolas en los informes.\n"
                  "Genérico / Generic: sin normativa española.\n\n"
                  "Se aplica al volver a abrir el programa.\n"
                  "Applies when the program is reopened.").grid(
        row=2, column=0, columnspan=2, sticky="w", pady=(8, 10))

    def _ok():
        nuevo_i = next(k for k, n in IDIOMAS.items() if n == var_i.get())
        nuevo_p = next(k for k, n in PAISES.items() if n == var_p.get())
        guardar(nuevo_i, nuevo_p)
        v.destroy()
        if al_guardar:
            al_guardar()
    tk.Button(cuerpo, text="OK", width=10, command=_ok).grid(row=3, column=1, sticky="e")
    v.grab_set()
    return v


# --- ventanas Tk -----------------------------------------------------------------

_tk_instalado = False


def instalar_tk():
    """Traduce los textos de las ventanas Tk (en español no hace nada)."""
    global _tk_instalado
    if _tk_instalado or not activo():
        return
    _tk_instalado = True
    import tkinter as tk
    from tkinter import messagebox, simpledialog

    claves = ("-text", "-label", "-title", "-message", "-detail")
    orig_options = tk.Misc._options

    def _options(self, cnf, kw=None):
        res = orig_options(self, cnf, kw)
        for i in range(0, len(res) - 1, 2):
            if res[i] in claves and isinstance(res[i + 1], str):
                res = res[:i + 1] + (traducir(res[i + 1]),) + res[i + 2:]
        return res
    tk.Misc._options = _options

    # Texto de solo lectura de los cuadros de resultados y ayuda (Text.insert). Los campos
    # de una línea (Entry) no se tocan: ahí escribe el usuario.
    orig_insert = tk.Text.insert

    def _insert(self, index, chars, *args):
        return orig_insert(self, index, traducir(chars) if isinstance(chars, str) else chars,
                           *args)
    tk.Text.insert = _insert

    orig_title = tk.Wm.wm_title

    def _title(self, string=None):
        return orig_title(self, traducir(string) if isinstance(string, str) else string)
    tk.Wm.wm_title = tk.Wm.title = _title

    _instalar_desplegables(tk)

    # ttk.Notebook.add/tab y Treeview.heading pasan por _options o por _format_optdict.
    try:
        from tkinter import ttk
        orig_fmt = ttk._format_optdict

        def _format_optdict(optdict, script=False, ignore=None):
            d = dict(optdict)
            for k in ("text", "label", "title"):
                if isinstance(d.get(k), str):
                    d[k] = traducir(d[k])
            return orig_fmt(d, script, ignore)
        ttk._format_optdict = _format_optdict
    except Exception:
        pass

    for nombre in ("showinfo", "showwarning", "showerror", "askquestion", "askokcancel",
                   "askyesno", "askyesnocancel", "askretrycancel"):
        orig = getattr(messagebox, nombre, None)
        if orig is None:
            continue

        def _mb(title=None, message=None, _o=orig, **opts):
            if "detail" in opts:
                opts["detail"] = traducir(opts["detail"])
            return _o(traducir(title), traducir(message), **opts)
        setattr(messagebox, nombre, _mb)

    for nombre in ("askstring", "askinteger", "askfloat"):
        orig = getattr(simpledialog, nombre, None)
        if orig is None:
            continue

        def _sd(title, prompt, _o=orig, **kw):
            return _o(traducir(title), traducir(prompt), **kw)
        setattr(simpledialog, nombre, _sd)


def _instalar_desplegables(tk):
    """Desplegables (ttk.Combobox) en inglés sin romper el código: el código compara lo
    elegido con el texto en español («Todas», «automático»...). Se MUESTRA el inglés,
    pero get() del desplegable y de su variable devuelven el valor original en español,
    y set() con el español muestra el inglés."""
    from tkinter import ttk
    mapas_var = {}   # nombre de la variable Tcl -> {inglés: español}
    orig_var_get = tk.StringVar.get
    orig_var_set = tk.Variable.set

    def _mapa(combo):
        if not hasattr(combo, "_idioma_mapa"):
            combo._idioma_mapa = {}
        return combo._idioma_mapa

    def _preparar(combo, kw):
        valores = kw.get("values")
        if isinstance(valores, (list, tuple)):
            mapa = _mapa(combo)
            nuevos = []
            for v in valores:
                if isinstance(v, str):
                    t = traducir(v)
                    mapa.setdefault(t, v)
                    nuevos.append(t)
                else:
                    nuevos.append(v)
            kw["values"] = nuevos
        var = kw.get("textvariable")
        if var is not None:
            mapas_var[str(var)] = _mapa(combo)
            # La variable ya traía un valor en español (StringVar(value="automático")).
            try:
                actual = orig_var_get(var)
                inverso = {es: en for en, es in _mapa(combo).items()}
                if actual in inverso:
                    orig_var_set(var, inverso[actual])
            except Exception:
                pass
        return kw

    orig_init = ttk.Combobox.__init__

    def _init(self, master=None, **kw):
        self._idioma_mapa = {}
        orig_init(self, master, **_preparar(self, dict(kw)))
    ttk.Combobox.__init__ = _init

    orig_configure = ttk.Combobox.configure

    def _configure(self, cnf=None, **kw):
        if isinstance(cnf, dict):
            kw = {**cnf, **kw}
            cnf = None
        if "values" in kw or "textvariable" in kw:
            kw = _preparar(self, kw)
            # Un desplegable que ya tenía variable: que la variable siga el mapa.
            try:
                var = self.cget("textvariable")
                if str(var):
                    mapas_var[str(var)] = _mapa(self)
            except Exception:
                pass
        return orig_configure(self, cnf, **kw)
    ttk.Combobox.configure = ttk.Combobox.config = _configure
    ttk.Combobox.__setitem__ = lambda self, k, v: _configure(self, **{k: v})

    orig_get = ttk.Combobox.get
    orig_set = ttk.Combobox.set

    def _get(self):
        v = orig_get(self)
        return getattr(self, "_idioma_mapa", {}).get(v, v)

    def _set(self, value):
        mapa = getattr(self, "_idioma_mapa", {})
        inverso = {es: en for en, es in mapa.items()}
        return orig_set(self, inverso.get(value, value))
    ttk.Combobox.get = _get
    ttk.Combobox.set = _set

    def _var_get(self):
        v = orig_var_get(self)
        mapa = mapas_var.get(str(self))
        return mapa.get(v, v) if mapa else v

    def _var_set(self, value):
        mapa = mapas_var.get(str(self))
        if mapa and isinstance(value, str):
            inverso = {es: en for en, es in mapa.items()}
            value = inverso.get(value, value)
        return orig_var_set(self, value)
    tk.StringVar.get = _var_get
    tk.Variable.set = _var_set


# --- informes ------------------------------------------------------------------------

_informes_instalado = False


def _traducir_parrafos(parrafos):
    for p in parrafos:
        runs = p.runs
        if not runs:
            continue
        completo = "".join(r.text for r in runs)
        if not completo.strip():
            continue
        nuevo = traducir(completo)
        if nuevo == completo:
            continue
        # Si la frase entera cambia, va al primer trozo con el formato del primero;
        # si se puede, se traduce trozo a trozo para conservar negritas y colores.
        # Solo se reescriben los trozos que cambian y que tienen texto: asignar .text
        # vacía el trozo entero, y los campos del Word (número de página, «de N»)
        # van en trozos sin texto; antes se borraban (visto real 30/11/2026: «Page of»).
        por_trozos = [traducir(r.text) for r in runs]
        if "".join(por_trozos) != completo:
            for r, t in zip(runs, por_trozos):
                if t != r.text:
                    r.text = t
        else:
            con_texto = [r for r in runs if r.text]
            con_texto[0].text = nuevo
            for r in con_texto[1:]:
                r.text = ""


def traducir_docx(documento):
    if not activo():
        return
    # Las celdas combinadas salen varias veces en fila.cells: se traduce cada una una
    # sola vez. Se guarda el propio elemento, no id(): el envoltorio de lxml es
    # temporal y su id() se reutiliza, y entonces se saltaban celdas que no eran la
    # misma (visto real 30/11/2026: «Cliente», «Sitio»... quedaban en español).
    vistos = set()

    def _bloque(cont):
        _traducir_parrafos(cont.paragraphs)
        for tabla in getattr(cont, "tables", []):
            for fila in tabla.rows:
                for celda in fila.cells:
                    if celda._tc in vistos:
                        continue
                    vistos.add(celda._tc)
                    _bloque(celda)
    _bloque(documento)
    for seccion in documento.sections:
        for parte in (seccion.header, seccion.footer):
            try:
                _bloque(parte)
            except Exception:
                pass


def traducir_xlsx(libro):
    if not activo():
        return
    for hoja in libro.worksheets:
        hoja.title = traducir(hoja.title)[:31]
        for fila in hoja.iter_rows():
            for celda in fila:
                v = celda.value
                if isinstance(v, str) and not v.startswith("="):
                    celda.value = traducir(v)


def instalar_informes():
    """Los Word y Excel que genera el programa se traducen al guardarlos."""
    global _informes_instalado
    if _informes_instalado or not activo():
        return
    _informes_instalado = True
    try:
        import docx.document
        orig = docx.document.Document.save

        def _save(self, path_or_stream):
            try:
                traducir_docx(self)
            except Exception:
                pass
            return orig(self, path_or_stream)
        docx.document.Document.save = _save
    except Exception:
        pass
    try:
        import openpyxl.workbook.workbook as wbmod
        orig_x = wbmod.Workbook.save

        def _save_x(self, filename):
            if not getattr(self, "_sin_traducir", False):
                try:
                    traducir_xlsx(self)
                except Exception:
                    pass
            return orig_x(self, filename)
        wbmod.Workbook.save = _save_x
    except Exception:
        pass


# --- marco legal al abrir (pedido 11/12/2026) ---------------------------------------
# La primera vez que se abre el portable (en su carpeta de datos) se avisa de que los
# informes están pensados para el marco legal de España y se deja elegir: España
# (español), Español genérico o English generic. Bilingüe a propósito: sale antes de
# elegir idioma. Luego se cambia con 🌐 (ventana) o el selector de la consola.

MARCOS = (("es", "ES"), ("es", "GEN"), ("en", "GEN"))
TEXTOS_MARCOS = ("España (español): ENS y leyes españolas",
                 "Español – genérico (otro país)",
                 "English – generic (other country)")
AVISO_MARCO = ("Los informes están pensados para el marco legal de España (ENS, RGPD y "
               "LOPDGDD, AEPD). Si trabajas en otro país, elige un informe genérico, sin "
               "normativa española.\n\n"
               "Reports are designed for the Spanish legal framework. If you work in another "
               "country, choose a generic report, without Spanish law.")


def falta_elegir_marco():
    """¿Hay que preguntar el marco legal al abrir? Solo la primera vez (la elección
    queda en config.json), no en los tests ni si el país viene por DAHUA_PAIS."""
    if _en_tests() or os.environ.get("DAHUA_PAIS"):
        return False
    return not _leer_config().get("marco_elegido")


def elegir_marco(indice):
    """Guarda la opción 'indice' de MARCOS (0 = España) y la aplica desde ya: en
    inglés se instala la traducción antes de abrir la ventana o el menú."""
    idioma_nuevo, pais_nuevo = MARCOS[indice]
    _cargar()
    guardar(idioma_nuevo, pais_nuevo)
    cfg = _leer_config()
    cfg["marco_elegido"] = True
    try:
        os.makedirs(os.path.dirname(_ruta_config()), exist_ok=True)
        with open(_ruta_config(), "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except OSError:
        pass
    instalar_todo()
    return idioma_nuevo, pais_nuevo


def preguntar_marco_consola(preguntar=input):
    """El aviso en la consola. Enter = España."""
    print("\n" + AVISO_MARCO)
    for n, texto in enumerate(TEXTOS_MARCOS, 1):
        print(f"  {n}. {texto}")
    r = preguntar("[1]: ").strip()
    indice = int(r) - 1 if r in ("1", "2", "3") else 0
    return elegir_marco(indice)


def preguntar_marco_tk():
    """El aviso en un cuadro propio, antes de la ventana principal (así, si se elige
    inglés, la ventana ya sale traducida). Cerrar el cuadro = España."""
    import tkinter as tk
    raiz = tk.Tk()
    raiz.title("Marco legal / Legal framework")
    raiz.resizable(False, False)
    eleccion = {"i": 0}
    cuerpo = tk.Frame(raiz, padx=20, pady=16)
    cuerpo.pack()
    tk.Label(cuerpo, text=AVISO_MARCO, justify="left", wraplength=440).pack(anchor="w")

    def _elegir(i):
        eleccion["i"] = i
        raiz.destroy()
    for i, texto in enumerate(TEXTOS_MARCOS):
        tk.Button(cuerpo, text=texto, width=44,
                  command=lambda i=i: _elegir(i)).pack(fill="x", pady=(12 if i == 0 else 4, 0))
    tk.Label(cuerpo, fg="#666", text="Se puede cambiar luego con 🌐 Idioma / Language.\n"
                                     "You can change it later with 🌐 Idioma / Language.",
             justify="left").pack(anchor="w", pady=(12, 0))
    raiz.protocol("WM_DELETE_WINDOW", lambda: _elegir(0))
    try:
        raiz.attributes("-topmost", True)
        raiz.after(300, lambda: raiz.attributes("-topmost", False))
    except tk.TclError:
        pass
    raiz.mainloop()
    return elegir_marco(eleccion["i"])
