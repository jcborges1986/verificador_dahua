"""ventana_portable.py - La ventana del portable de verificación (portable.py).

Se abre al hacer doble clic en el Verificador Dahua (VerificadorDahua.exe, verificador.py);
con --consola sigue el menú de texto.

A la izquierda se elige qué verificar: por número de serie, por IP o dominio, o los
equipos de esta red local (con AUTORIZO, igual que en el menú de texto). A la derecha, el
resumen, la tabla con un semáforo por equipo y el detalle del elegido, desde
donde se puede lanzar la auditoría completa con usuario y contraseña.

Las comprobaciones corren en un hilo aparte con las mismas funciones del menú
de texto (portable.revisar_red, portable.revisar_ips, netsd.comprobar_seriales_nube...). Lo que
imprimen va al registro de abajo; si alguna pregunta algo (input), sale un
cuadro de diálogo.
"""
import builtins
from datetime import datetime
import ipaddress
import os
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, simpledialog, ttk

import portable

AZUL = "#1f3a5f"

# Licencia del propio verificador (pedido 07/12/2026: que salga en «Acerca de»). El
# titular y el año, los de la cabecera de verificador.py y el LICENSE del repositorio.
# build.bat copia el LICENSE a licencias\ con este nombre, junto a TERCEROS.txt.
# Con un permiso adicional (sección 7 de la GPL-3.0) para usarlo con las bibliotecas
# del NetSDK de Dahua (decisión 07/12/2026): LICENSE-EXCEPTION.txt, copiado como
# EXCEPCION_ARCHIVO.
COPYRIGHT = "Copyright (C) 2026 Juan Borges"
LICENCIA = "GPL-3.0"
LICENCIA_ARCHIVO = "VerificadorDahua-LICENSE-GPL-3.0.txt"
EXCEPCION_ARCHIVO = "VerificadorDahua-LICENSE-EXCEPTION-NetSDK.txt"
# Dónde está cada texto en el código fuente: raíz del repositorio del verificador, o
# docs\licencias\ (con el nombre del compilado) en el del Auditor.
_LICENCIAS = {"licencia": (LICENCIA_ARCHIVO, "LICENSE"),
              "excepcion": (EXCEPCION_ARCHIVO, "LICENSE-EXCEPTION.txt")}
LICENCIA_URL = "https://www.gnu.org/licenses/gpl-3.0.html"
FONDO = "#f3f4f6"
COLORES = {  # nivel: (fondo de la fila, texto, recuadro del resumen)
    portable.CRITICO: ("#fde2e1", "#8a1c1c", "Críticos"),
    portable.AVISO: ("#fff1d6", "#7a4b00", "Con avisos"),
    portable.BIEN: ("#e3f5e6", "#1d5b2c", "Sin avisos"),
    portable.SIN_DATOS: ("#eef0f3", "#4a5563", "Sin respuesta"),
}
_RE_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
COLUMNAS = (("nivel", "", 28), ("ip", "IP", 100), ("serie", "Número de serie", 135),
            ("modelo", "Modelo", 120), ("firmware", "Firmware", 120), ("cve", "CVE", 80),
            ("p2p", "P2P sin clave", 85), ("video", "Video sin clave", 95),
            ("telnet", "Telnet", 55))


def _ns():
    import netsd
    return netsd


def _a_mayusculas(var):
    """Pasa a MAYÚSCULAS lo escrito en un campo (técnico, cliente, sitio) mientras se
    escribe, como hace el auditor con lo que se le contesta."""
    valor = var.get()
    if valor != valor.upper():
        var.set(valor.upper())


# ---------------------------------------------------------------------------
# Lo que se muestra (sin tkinter: se prueba en tests/test_ventana_portable.py)
# ---------------------------------------------------------------------------
def texto_cve(fila):
    if fila.get("origen") == "serie":
        return "—"
    if not fila.get("firmware"):
        return "?"
    af, po = fila.get("cve_afectado") or [], fila.get("cve_posible") or []
    if not af and not po:
        return "0"
    kev = sum(1 for c in af if c.get("kev"))
    texto = str(len(af)) + (f" ({kev} KEV)" if kev else "")
    return texto + (f" +{len(po)}?" if po else "")


def _si_no(valor, si, no=("no", "cerrado", "no vulnerable")):
    if valor in si:
        import idioma   # las celdas de la tabla no pasan por la traducción de Tk
        return "YES" if idioma.es_ingles() else "SÍ"
    if valor in no:
        return "no"
    return "—" if not valor else "?"


def valores_fila(fila):
    """Los textos de una fila de la tabla (mismo orden que COLUMNAS)."""
    return ("●", fila.get("ip") or fila.get("host") or fila.get("ip_publica_p2p") or "—",
            fila.get("serial") or "—", fila.get("modelo") or "—",
            fila.get("firmware") or "—", texto_cve(fila),
            _si_no(fila.get("p2pwn"), ("VULNERABLE",)),
            _si_no(fila.get("rtsp_sin_clave"), ("SÍ",)),
            _si_no(fila.get("telnet"), ("ABIERTO",)))


def texto_detalle(fila):
    """Detalle del equipo elegido: lista de (texto, estilo)."""
    titulo = " · ".join(x for x in (fila.get("serial"), fila.get("host"), fila.get("ip"))
                        if x) or "Equipo"
    lineas = [(titulo, "titulo")]
    if fila.get("origen") == "ip" and fila.get("ip"):
        lineas.append((("IP pública de la red de este PC: desde aquí NO se ve lo que ve "
                        "internet" if fila.get("ip_de_esta_red") else
                        "IP pública: lo que se ve desde internet" if fila.get("ip_publica")
                        else "IP de red local") + (f"  ·  {fila['es_dahua']}"
                                                   if fila.get("es_dahua") else ""), "gris"))
    datos = [x for x in (fila.get("modelo"), fila.get("firmware") and
                         f"firmware {fila['firmware']}", fila.get("estado_init"),
                         fila.get("nube") and f"nube {fila['nube']}",
                         fila.get("ip_interna") and f"IP interna {fila['ip_interna']}",
                         fila.get("mac") and f"MAC {fila['mac']}") if x]
    if datos:
        lineas.append(("  ·  ".join(datos), "gris"))
    estilo = {portable.CRITICO: "rojo", portable.AVISO: "ambar"}.get(portable.nivel(fila), "")
    hall = portable.hallazgos(fila)
    for h in hall:
        lineas.append(("• " + h, "rojo" if any(p in h for p in (
            "SIN CONTRASEÑA", "SIN INICIALIZAR", "TELNET", "explotadas")) else estilo or "gris"))
    if not hall:
        lineas.append(("✔ Nada que avisar con lo que se ve sin contraseña.", "verde"))
    if fila.get("origen") == "ip" and fila.get("puertos"):
        lineas.append(("Puertos: " + fila["puertos"], "gris"))
    if fila.get("ip_publica_p2p") and fila.get("origen") != "ip":
        lineas.append((f"IP pública (vista por el P2P): {fila['ip_publica_p2p']}. Para ver qué "
                       f"puertos tiene abiertos a Internet: «🌐 Revisar su IP pública».", "gris"))
    cves = (fila.get("cve_afectado") or []) + (fila.get("cve_posible") or [])
    if cves:
        lineas.append(("Vulnerabilidades:", "negrita"))
        for c in cves[:15]:
            extra = [f"CVSS {c['cvss']}" if c.get("cvss") else "",
                     "explotada (CISA KEV)" if c.get("kev") else "",
                     "posible" if c.get("estado") == "posible" else "",
                     f"corrige: {c['corrige']}" if c.get("corrige") else ""]
            lineas.append((f"   {c['cve']}  " + ", ".join(x for x in extra if x),
                           "rojo" if c.get("kev") else ""))
        if len(cves) > 15:
            lineas.append((f"   ... y {len(cves) - 15} más (en el CSV)", "gris"))
    if fila.get("origen") == "ip" and fila.get("responde") and not fila.get("firmware"):
        lineas.append(("Sin contraseña no se ve el firmware (ni sus CVE), los usuarios ni las "
                       "contraseñas débiles: «Auditoría completa con contraseña».", "gris"))
    elif fila.get("origen") != "serie":
        lineas.append(("Sin contraseña no se ven los usuarios de fábrica ni las contraseñas "
                       "débiles: «Auditoría completa con contraseña».", "gris"))
    return lineas


def ip_para_revisar(fila):
    """La IP pública vista por el P2P de una fila que no es ya «Por IP», o None."""
    if fila and fila.get("ip_publica_p2p") and fila.get("origen") != "ip":
        return fila["ip_publica_p2p"]
    return None


def objetivo_de_fila(fila):
    """Para la auditoría completa: por IP si se conoce (red local), si no por serie.
    Comprobado «Por IP»: el dominio si se escribió uno (DDNS) y el puerto NetSDK visto."""
    if fila.get("origen") == "ip" and (fila.get("host") or fila.get("ip")):
        return ("ip", fila.get("host") or fila["ip"], fila.get("puerto_netsdk") or 37777)
    if fila.get("ip"):
        return ("ip", fila["ip"], 37777)
    if fila.get("serial"):
        return ("serie", fila["serial"], None)
    return None


# ---------------------------------------------------------------------------
# Puente entre el hilo de trabajo y la ventana
# ---------------------------------------------------------------------------
class _Salida:
    """sys.stdout/stderr mientras la ventana está abierta: todo va a la cola."""
    def __init__(self, cola, original):
        self.cola, self.original = cola, original
        self.encoding = "utf-8"

    def write(self, texto):
        if texto:
            self.cola.put(("log", _RE_ANSI.sub("", texto)))
        return len(texto or "")

    def flush(self):
        pass

    def isatty(self):
        return False


class VentanaPortable(tk.Tk):
    def __init__(self, iniciar_sdk=True):
        super().__init__()
        self.title("Verificador Dahua (portable)")
        try:
            self.escala = max(1.0, float(self.tk.call("tk", "scaling")) / (96 / 72))
        except (tk.TclError, ValueError):
            self.escala = 1.0
        ancho, alto = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"{min(int(1240 * self.escala), ancho - 40)}x"
                      f"{min(int(780 * self.escala), alto - 80)}")
        self.minsize(900, 560)
        self.configure(bg=FONDO)
        self.cola = queue.Queue()
        self.ocupado = False
        self.filas = []
        self.filtro = None   # nivel elegido en los recuadros del resumen (None = todos)
        self.por_item = {}
        self.sdk = None
        self.sdk_disponible = self.netclient = False
        self.ultima_ruta = None
        self.version = ""
        self._estilos()
        self._armar()
        self.protocol("WM_DELETE_WINDOW", self.cerrar)
        self.after(60, self._vaciar_cola)
        if iniciar_sdk:
            self._puentes()
            self.after(150, self._arrancar)

    # -- aspecto ------------------------------------------------------------
    def _estilos(self):
        s = ttk.Style(self)
        try:
            s.theme_use("vista" if os.name == "nt" else "clam")
        except tk.TclError:
            pass
        s.configure("Tabla.Treeview", rowheight=int(26 * self.escala), font=("Segoe UI", 9))
        s.configure("Tabla.Treeview.Heading", font=("Segoe UI", 9, "bold"))
        # La fila elegida, en un azul claro con letra oscura (el azul fuerte de
        # Windows tapaba el color del semáforo).
        s.map("Tabla.Treeview", background=[("selected", "#bcd3f7")],
              foreground=[("selected", "#0b1f3a")])
        s.configure("Azul.Horizontal.TProgressbar", troughcolor="#dde2e8", background="#1f6feb")

    def _boton(self, padre, texto, cmd, primario=False, **kw):
        b = tk.Button(padre, text=texto, command=cmd, relief="flat", cursor="hand2",
                      font=("Segoe UI", 10 if primario else 9, "bold" if primario else "normal"),
                      bg="#1f6feb" if primario else "#e7edf5",
                      fg="white" if primario else AZUL,
                      activebackground="#3b82f6" if primario else "#d7e2f0",
                      activeforeground="white" if primario else AZUL,
                      disabledforeground="#8fb0ec" if primario else "#9aa5b1",
                      padx=12, pady=4, **kw)
        return b

    def _armar(self):
        arriba = tk.Frame(self, bg=AZUL)
        arriba.pack(fill="x")
        tk.Label(arriba, text="🛡 Verificador Dahua", bg=AZUL, fg="white",
                 font=("Segoe UI", 15, "bold")).pack(side="left", padx=(14, 8), pady=8)
        self.lbl_estado = tk.Label(arriba, text="portable · cargando el NetSDK…", bg=AZUL,
                                   fg="#c9d6e6", font=("Segoe UI", 9))
        self.lbl_estado.pack(side="left")
        for texto, cmd in (("🌐 Idioma / Language", self._idioma),
                           ("ℹ Acerca de", self.acerca_de), ("❓ Ayuda", self.ayuda),
                           ("📁 Resultados", self.abrir_resultados),
                           ("🔄 Actualizar CVE", self.actualizar_cve)):
            tk.Button(arriba, text=texto, command=cmd, bg="white", fg=AZUL, relief="flat",
                      font=("Segoe UI", 9, "bold"), padx=10, cursor="hand2").pack(
                side="right", padx=(0, 10), pady=8)
        # Solo en el portable sin instalar (USB, carpeta o .exe de un solo archivo).
        self.btn_instalar = tk.Button(arriba, text="💻 Instalar en este PC",
                                      command=self.instalar_en_pc, bg="#2f9e44", fg="white",
                                      activebackground="#37b24d", activeforeground="white",
                                      relief="flat", font=("Segoe UI", 9, "bold"), padx=10,
                                      cursor="hand2")
        if self._se_puede_instalar():
            self.btn_instalar.pack(side="right", padx=(0, 10), pady=8)

        cuerpo = tk.Frame(self, bg=FONDO)
        cuerpo.pack(fill="both", expand=True)
        izq = tk.Frame(cuerpo, bg="white", width=int(300 * self.escala),
                       highlightthickness=1, highlightbackground="#e1e4e8")
        izq.pack(side="left", fill="y", padx=(10, 0), pady=10)
        izq.pack_propagate(False)
        der = tk.Frame(cuerpo, bg=FONDO)
        der.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        self._panel_izquierdo(izq)
        self._panel_derecho(der)

        pie = tk.Frame(self, bg="#e9ecef")
        pie.pack(fill="x", side="bottom", before=cuerpo)
        self.progreso = ttk.Progressbar(pie, mode="determinate", length=160, value=0,
                                        style="Azul.Horizontal.TProgressbar")
        self.progreso.pack(side="left", padx=(12, 8), pady=5)
        self.lbl_pie = tk.Label(pie, text="Listo.", bg="#e9ecef", fg="#555", anchor="w",
                                font=("Segoe UI", 9))
        self.lbl_pie.pack(side="left", fill="x", expand=True)
        self.btn_registro = tk.Button(pie, text="▸ Registro", command=self._registro,
                                      relief="flat", bg="#e9ecef", fg="#555",
                                      font=("Segoe UI", 9), cursor="hand2")
        self.btn_registro.pack(side="right", padx=8)

    def _panel_izquierdo(self, izq):
        modo = tk.Frame(izq, bg="white")
        modo.pack(fill="x", padx=12, pady=(12, 8))
        self.var_modo = tk.StringVar(value="red")
        self.botones_modo = {}
        # Tres en una fila: con los nombres largos de antes no cabían (pedido 10/12/2026).
        for valor, texto in (("serie", "Por serie"), ("ip", "Por IP"), ("red", "Red local")):
            b = tk.Radiobutton(modo, text=texto, value=valor, variable=self.var_modo,
                               indicatoron=False, command=self._cambio_modo, relief="flat",
                               font=("Segoe UI", 9, "bold"), cursor="hand2", pady=6,
                               bg="#e7edf5", fg=AZUL, selectcolor="#1f6feb",
                               activebackground="#d7e2f0", bd=0)
            b.pack(side="left", fill="x", expand=True)
            self.botones_modo[valor] = b
        self.marco_serie = tk.Frame(izq, bg="white")
        self.marco_ip = tk.Frame(izq, bg="white")
        self.marco_red = tk.Frame(izq, bg="white")
        # Técnico, cliente y AUTORIZO: los mismos en los dos modos (se ven en los dos).
        self.var_tecnico = tk.StringVar(value=((_ns()._leer_config_usuario() or {})
                                               .get("autor_informe") or "").upper())
        self.var_cliente = tk.StringVar()
        # Sitio: dónde está el equipo (va a la portada, al cumplimiento y a la firma).
        self.var_sitio = tk.StringVar()
        # A quién se entrega la copia del informe (pedido 03/12/2026, como en la opción 11
        # del auditor): va en el aviso de copia, la marca de agua y el registro de entregas.
        # Vacío = el cliente (como en el auditor).
        self.var_destinatario = tk.StringVar()
        self.var_autorizo = tk.StringVar()
        # Técnico, cliente y sitio se escriben en MAYÚSCULAS, como en el auditor.
        # after_idle: cambiada dentro de su propio aviso, la variable sí cambia pero la
        # casilla no se repinta (seguía viéndose en minúsculas).
        for var in (self.var_tecnico, self.var_cliente, self.var_sitio, self.var_destinatario):
            var.trace_add("write", lambda *_a, v=var: self.after_idle(_a_mayusculas, v))

        # -- por número de serie
        m = self.marco_serie
        self._etiqueta(m, "Números de serie (uno por línea, o separados por comas)")
        self.txt_series = tk.Text(m, height=4, font=("Consolas", 10), relief="solid", bd=1,
                                  wrap="word")
        self.txt_series.pack(fill="x", padx=12)
        # Uno debajo del otro: en una sola fila no caben en el panel y el segundo
        # quedaba cortado ("Plantilla Exc", visto 27/11/2026).
        fila_lista = tk.Frame(m, bg="white")
        fila_lista.pack(fill="x", padx=12, pady=(6, 0))
        self._boton(fila_lista, "📄 Cargar lista (.txt, .csv, .xlsx)…",
                    self.cargar_lista, anchor="w").pack(fill="x")
        self._boton(fila_lista, "📥 Descargar plantilla Excel", self.descargar_plantilla,
                    anchor="w").pack(fill="x", pady=(4, 0))
        # Corto: con el bloque de abajo fijo, un texto largo se cortaba a medias.
        self._nota(m, "Pregunta a las nubes de Dahua si está en línea y si abre el P2P sin "
                      "contraseña (y, si lo abre, video y Telnet). Necesita Internet.")

        # -- por IP o dominio (pedido 10/12/2026): pública o de la red local
        m = self.marco_ip
        self._etiqueta(m, "IP o dominio, con :puerto si no es el de fábrica (varios, uno por "
                          "línea o separados por comas)")
        self.txt_ips = tk.Text(m, height=3, font=("Consolas", 10), relief="solid", bd=1,
                               wrap="word")
        self.txt_ips.pack(fill="x", padx=12)
        self.var_nube_ip = tk.BooleanVar(value=True)
        tk.Checkbutton(m, text="P2P sin contraseña, con su serie (necesita Internet)",
                       variable=self.var_nube_ip, bg="white", activebackground="white",
                       font=("Segoe UI", 9)).pack(anchor="w", padx=8, pady=(6, 0))
        # Decisión 10/12/2026: por defecto solo los puertos del equipo; los ~100 típicos,
        # a propósito y con permiso para toda la IP (detrás puede haber otros aparatos).
        self.var_tipicos_ip = tk.BooleanVar(value=False)
        tk.Checkbutton(m, text="También los ~100 puertos típicos de la IP pública (permiso "
                               "para toda la IP)", variable=self.var_tipicos_ip, bg="white",
                       activebackground="white", font=("Segoe UI", 9), justify="left",
                       wraplength=int(260 * self.escala)).pack(anchor="w", padx=8, pady=(2, 0))
        self._nota(m, "Sin contraseña: qué puertos del equipo responden y quién contesta, video "
                      "sin clave y Telnet. En una IP pública es lo que ve cualquiera desde internet.")

        # -- red local
        m = self.marco_red
        self._etiqueta(m, "Red a revisar")
        self.var_red = tk.StringVar(value=self._red_por_defecto())
        self._entrada(m, self.var_red)
        self.var_web = tk.BooleanVar(value=False)   # lento: solo si el broadcast no basta
        self.var_nube = tk.BooleanVar(value=True)
        for var, texto in ((self.var_web, "También por la web, IP por IP (más lento)"),
                           (self.var_nube, "P2P sin contraseña (necesita Internet)")):
            tk.Checkbutton(m, text=texto, variable=var, bg="white", activebackground="white",
                           font=("Segoe UI", 9)).pack(anchor="w", padx=8, pady=(6, 0))

        # Abajo del todo, siempre a la vista: técnico, cliente, sitio y AUTORIZO (los
        # mismos en los dos modos), el botón del modo («Comprobar» o «Revisar la red») y
        # la auditoría completa. Antes iban al final de cada modo y, al añadir el campo
        # Sitio, el botón y la casilla AUTORIZO no cabían (visto real 01/12/2026). Si
        # falta alto, ahora se recorta el texto de arriba, nunca algo que hay que usar.
        self._avisos_autorizacion = {
            "serie": "Solo con permiso del dueño de esos equipos: se abre el túnel P2P hacia "
                     "cada uno. Escribe AUTORIZO:",
            "ip": "Solo con permiso del dueño de esos equipos. SOLO MIRANDO: se prueban sus "
                  "puertos, sin contraseñas y sin cambiar nada. Escribe AUTORIZO:",
            "red": "Solo con permiso del cliente. Se revisa SOLO MIRANDO: no se prueban "
                   "contraseñas ni se cambia nada. Escribe AUTORIZO:"}
        abajo = tk.Frame(izq, bg="white")
        abajo.pack(side="bottom", fill="x", pady=(0, 12))
        self._bloque_autorizacion(abajo)
        # Si el texto no cabe a lo ancho del panel (letra más grande en otro PC, o el
        # inglés), pasa a dos líneas en vez de cortarse.
        ajuste = {"wraplength": int(250 * self.escala)}
        self.btn_serie = self._boton(abajo, "▶ Comprobar", self.comprobar_series, primario=True,
                                     **ajuste)
        self.btn_ip = self._boton(abajo, "▶ Comprobar la IP", self.comprobar_ip, primario=True,
                                  **ajuste)
        self.btn_red = self._boton(abajo, "▶ Revisar la red", self.revisar_red, primario=True,
                                   **ajuste)
        self.btn_completa = self._boton(abajo, "🔐 Auditoría completa con contraseña",
                                        lambda: self.auditoria_completa(self._filas_elegidas()),
                                        **ajuste)
        self.btn_completa.pack(fill="x", side="bottom", padx=12, pady=(8, 0))
        self._cambio_modo()

    def _bloque_autorizacion(self, m):
        """Técnico, cliente, sitio, a quién se entrega y la casilla AUTORIZO (los mismos en
        los dos modos; el texto del aviso lo pone _cambio_modo). De dos en dos por fila:
        con una fila más, el botón y AUTORIZO no cabían (visto real 01/12/2026)."""
        for pareja in ((("Técnico", self.var_tecnico), ("Cliente", self.var_cliente)),
                       (("Sitio (lugar del equipo)", self.var_sitio),
                        ("Entregar a", self.var_destinatario))):
            fila = tk.Frame(m, bg="white")
            fila.pack(fill="x")
            for col, (texto, var) in enumerate(pareja):
                c = tk.Frame(fila, bg="white")
                c.grid(row=0, column=col, sticky="ew")
                fila.columnconfigure(col, weight=1, uniform="aut")
                tk.Label(c, text=texto, bg="white", fg="#555", font=("Segoe UI", 9),
                         anchor="w").pack(fill="x", padx=(12, 0) if col == 0 else (6, 12),
                                          pady=(8, 2))
                tk.Entry(c, textvariable=var, font=("Segoe UI", 10), relief="solid",
                         bd=1).pack(fill="x", padx=(12, 0) if col == 0 else (6, 12), ipady=2)
        aviso = tk.Frame(m, bg="#fff1d6", highlightthickness=1, highlightbackground="#f2c94c")
        aviso.pack(fill="x", padx=12, pady=(10, 0))
        self.lbl_aviso_autorizacion = tk.Label(
            aviso, text="", bg="#fff1d6", fg="#7a4b00", font=("Segoe UI", 9),
            justify="left", wraplength=int(250 * self.escala))
        self.lbl_aviso_autorizacion.pack(anchor="w", padx=8, pady=(6, 2))
        tk.Entry(aviso, textvariable=self.var_autorizo, font=("Segoe UI", 10), relief="solid",
                 bd=1).pack(fill="x", padx=8, pady=(0, 8), ipady=2)

    def _etiqueta(self, padre, texto):
        tk.Label(padre, text=texto, bg="white", fg="#555", font=("Segoe UI", 9), anchor="w",
                 justify="left", wraplength=int(270 * self.escala)).pack(
            fill="x", padx=12, pady=(8, 2))

    def _entrada(self, padre, var):
        tk.Entry(padre, textvariable=var, font=("Segoe UI", 10), relief="solid", bd=1).pack(
            fill="x", padx=12, ipady=3)

    def _nota(self, padre, texto):
        tk.Label(padre, text=texto, bg="white", fg="#777", font=("Segoe UI", 8),
                 justify="left", wraplength=int(270 * self.escala)).pack(
            anchor="w", padx=12, pady=(8, 0))

    def _panel_derecho(self, der):
        tarjetas = tk.Frame(der, bg=FONDO)
        tarjetas.pack(fill="x")
        self.lbl_cuentas = {}
        self.tarjetas = {}   # clave: (marco, color del texto), para marcar el filtro activo
        for clave, (fondo, texto, titulo) in [("total", ("#ffffff", "#1f2937", "Equipos"))] + \
                [(k, v) for k, v in COLORES.items()]:
            t = tk.Frame(tarjetas, bg=fondo, highlightthickness=1, highlightbackground="#e1e4e8",
                         cursor="hand2")
            t.pack(side="left", fill="x", expand=True, padx=(0, 8))
            tk.Label(t, text=titulo, bg=fondo, fg=texto, font=("Segoe UI", 9),
                     cursor="hand2").pack(anchor="w", padx=10, pady=(6, 0))
            n = tk.Label(t, text="0", bg=fondo, fg=texto, font=("Segoe UI", 18, "bold"),
                         cursor="hand2")
            n.pack(anchor="w", padx=10, pady=(0, 6))
            self.lbl_cuentas[clave] = n
            self.tarjetas[clave] = (t, texto)
            # Clic en el recuadro = ver solo esos equipos; otra vez (o «Equipos») = todos.
            for w in (t, *t.winfo_children()):
                w.bind("<Button-1>", lambda e, c=clave: self.filtrar(c))

        # Buscador y exportar (pedido 26/11/2026): se combinan con el filtro de los recuadros.
        barra_tabla = tk.Frame(der, bg=FONDO)
        barra_tabla.pack(fill="x", pady=(10, 0))
        tk.Label(barra_tabla, text="🔎 Buscar:", bg=FONDO, fg="#374151",
                 font=("Segoe UI", 9)).pack(side="left")
        self.var_buscar = tk.StringVar()
        self.entrada_buscar = tk.Entry(barra_tabla, textvariable=self.var_buscar, width=34,
                                       font=("Segoe UI", 9), relief="solid", bd=1)
        self.entrada_buscar.pack(side="left", padx=(6, 4), ipady=2)
        self.var_buscar.trace_add("write", lambda *_a: self.mostrar_filas(self.filas))
        tk.Button(barra_tabla, text="✕", command=lambda: self.var_buscar.set(""), relief="flat",
                  bg=FONDO, fg="#6b7280", cursor="hand2").pack(side="left")
        tk.Label(barra_tabla, text="serie, IP, modelo, firmware…", bg=FONDO, fg="#9ca3af",
                 font=("Segoe UI", 8)).pack(side="left", padx=(4, 0))
        tk.Button(barra_tabla, text="📊 Exportar a Excel", command=self.exportar_excel,
                  bg="white", fg=AZUL, relief="flat", font=("Segoe UI", 9, "bold"), padx=10,
                  cursor="hand2", highlightthickness=1, highlightbackground="#e1e4e8").pack(
            side="right")

        marco = tk.Frame(der, bg="white", highlightthickness=1, highlightbackground="#e1e4e8")
        marco.pack(fill="both", expand=True, pady=(6, 0))
        # Varios a la vez (Ctrl/Mayús + clic) para la auditoría completa en lote.
        self.tabla = ttk.Treeview(marco, columns=[c[0] for c in COLUMNAS], show="headings",
                                  style="Tabla.Treeview", selectmode="extended")
        for clave, titulo, ancho in COLUMNAS:
            self.tabla.heading(clave, text=titulo)
            self.tabla.column(clave, width=int(ancho * self.escala), anchor="w",
                              stretch=clave in ("modelo", "firmware"))
        for nivel, (fondo, texto, _t) in COLORES.items():
            self.tabla.tag_configure(nivel, background=fondo, foreground=texto)
        barra = ttk.Scrollbar(marco, command=self.tabla.yview)
        self.tabla.configure(yscrollcommand=barra.set)
        barra.pack(side="right", fill="y")
        self.tabla.pack(fill="both", expand=True)
        self.tabla.bind("<<TreeviewSelect>>", lambda e: self._mostrar_detalle())
        self.tabla.bind("<Button-3>", self._menu_fila)
        self.tunel_web = None   # (serie, Event que lo cierra) mientras está abierto
        self.lbl_vacia = tk.Label(marco, text="Elige a la izquierda qué verificar.",
                                  bg="white", fg="#888", font=("Segoe UI", 11))
        self.lbl_vacia.place(relx=0.5, rely=0.45, anchor="center")

        det = tk.Frame(der, bg="white", highlightthickness=1, highlightbackground="#e1e4e8")
        det.pack(fill="x", pady=(10, 0), side="bottom", before=marco)
        self.detalle = tk.Text(det, height=11, font=("Segoe UI", 9), wrap="word", bd=0,
                               padx=10, pady=8, state="disabled", bg="white")
        self.detalle.pack(fill="x")
        for tag, opciones in (("titulo", {"font": ("Segoe UI", 11, "bold")}),
                              ("negrita", {"font": ("Segoe UI", 9, "bold")}),
                              ("rojo", {"foreground": "#b42318"}),
                              ("ambar", {"foreground": "#8a5a00"}),
                              ("verde", {"foreground": "#1d6b33"}),
                              ("gris", {"foreground": "#666"})):
            self.detalle.tag_configure(tag, **opciones)
        botones = tk.Frame(det, bg="white")
        botones.pack(fill="x", padx=10, pady=(0, 8))
        self.btn_completa_fila = self._boton(
            botones, "🔐 Auditoría completa de este equipo",
            lambda: self.auditoria_completa(self._filas_elegidas()))
        self.btn_completa_fila.pack(side="left")
        self.btn_revisar_ip = self._boton(botones, "🌐 Revisar su IP pública",
                                          self.revisar_ip_de_fila)
        self.btn_revisar_ip.pack(side="left", padx=(6, 0))
        self.btn_revisar_ip.configure(state="disabled")
        self._boton(botones, "📋 Copiar", self.copiar_detalle).pack(side="left", padx=6)
        self._boton(botones, "📄 Abrir el CSV", self.abrir_csv).pack(side="left")

        self.marco_registro = tk.Frame(der, bg="#0f1720")
        self.registro = tk.Text(self.marco_registro, height=9, bg="#0f1720", fg="#cdd6e0",
                                font=("Consolas", 9), bd=0, padx=8, pady=6, state="disabled",
                                wrap="word")
        self.registro.pack(fill="both", expand=True)
        self._escribir_detalle([("Aún no hay resultados.", "gris")])

    # -- utilidades de la ventana ---------------------------------------------
    @staticmethod
    def _red_por_defecto():
        try:
            ip = _ns().DahuaNetSDKManager._obtener_ip_local()
            return str(ipaddress.ip_network(f"{ip}/24", strict=False)) if ip else ""
        except Exception:
            return ""

    def _cambio_modo(self):
        modo = self.var_modo.get()
        for valor, b in self.botones_modo.items():
            b.configure(bg="#1f6feb" if valor == modo else "#e7edf5",
                        fg="white" if valor == modo else AZUL)
        marcos = {"serie": self.marco_serie, "ip": self.marco_ip, "red": self.marco_red}
        botones = {"serie": self.btn_serie, "ip": self.btn_ip, "red": self.btn_red}
        modo = modo if modo in marcos else "red"
        for valor in marcos:
            if valor != modo:
                marcos[valor].pack_forget()
                botones[valor].pack_forget()
        marcos[modo].pack(fill="x")
        botones[modo].pack(fill="x", side="bottom", padx=12, pady=(10, 0))
        self.lbl_aviso_autorizacion.configure(text=self._avisos_autorizacion[modo])

    def _registro(self):
        if self.marco_registro.winfo_ismapped():
            self.marco_registro.pack_forget()
            self.btn_registro.configure(text="▸ Registro")
        else:
            # debajo del detalle; la tabla es la que se encoge
            self.marco_registro.pack(fill="x", pady=(10, 0), side="bottom",
                                     before=self.detalle.master)
            self.btn_registro.configure(text="▾ Registro")

    def _log(self, texto):
        """Añade texto al registro. Un '\\r' vuelve al principio de la línea, como en
        la consola: el avance "Probando 37/254..." se pisa a sí mismo. (Antes se
        acumulaba todo en una sola línea enorme y la ventana se congelaba: visto
        real 25/11/2026 en la búsqueda por la web del segmento.)"""
        self.registro.configure(state="normal")
        for trozo in re.split(r"(\r\n|\r|\n)", texto):
            if trozo == "\r":
                self.registro.delete("end-1c linestart", "end-1c")
            elif trozo in ("\n", "\r\n"):
                self.registro.insert("end", "\n")
            elif trozo:
                self.registro.insert("end", trozo)
        lineas = int(self.registro.index("end-1c").split(".")[0])
        if lineas > 4000:
            self.registro.delete("1.0", f"{lineas - 3000}.0")
        self.registro.configure(state="disabled")
        if self.marco_registro.winfo_ismapped():
            self.registro.see("end")
        ultima = [x.strip() for x in re.split(r"[\r\n]+", texto) if x.strip()]
        if ultima and self.ocupado:
            self.lbl_pie.configure(text=ultima[-1][:160])

    def _escribir_detalle(self, lineas):
        self.detalle.configure(state="normal")
        self.detalle.delete("1.0", "end")
        for texto, estilo in lineas:
            self.detalle.insert("end", texto + "\n", estilo or ())
        self.detalle.configure(state="disabled")

    def _fila_elegida(self):
        sel = self.tabla.selection()
        return self.por_item.get(sel[0]) if sel else None

    def _filas_elegidas(self):
        return [self.por_item[i] for i in self.tabla.selection() if i in self.por_item]

    def _mostrar_detalle(self):
        n = len(self.tabla.selection())
        self.btn_completa_fila.configure(
            text=f"🔐 Auditoría completa de los {n} elegidos" if n > 1
            else "🔐 Auditoría completa de este equipo")
        fila = self._fila_elegida()
        self.btn_revisar_ip.configure(state="normal" if ip_para_revisar(fila) else "disabled")
        if fila:
            self._escribir_detalle(texto_detalle(fila))

    def _menu_fila(self, evento):
        """Clic derecho en un equipo (pedido 12/12/2026): «Abrir en el navegador», por su
        IP y puerto web o, si solo tiene serie, por el túnel P2P de siempre (dh-fwd)."""
        item = self.tabla.identify_row(evento.y)
        if not item or item not in self.por_item:
            return
        if item not in self.tabla.selection():
            self.tabla.selection_set(item)
            self.tabla.focus(item)
            self._mostrar_detalle()
        fila = self.por_item[item]
        url, serie = url_web_de_fila(fila), serie_para_p2p(fila)
        menu = tk.Menu(self, tearoff=0)
        if url:
            menu.add_command(label=f"🌐 Abrir en el navegador ({url})",
                             command=lambda: self.abrir_web_ip(url))
        if serie:
            menu.add_command(label=f"🔗 Abrir en el navegador por P2P (serie {serie})",
                             command=lambda: self.abrir_web_p2p(
                                 serie, sin_clave=fila.get("p2pwn") == "VULNERABLE"))
        if not url and not serie:
            menu.add_command(label="Sin IP ni serie: no se puede abrir", state="disabled")
        try:
            menu.tk_popup(evento.x_root, evento.y_root)
        finally:
            menu.grab_release()

    def abrir_web_ip(self, url):
        self._log(f"\n[i] Abriendo {url} en el navegador...\n")
        try:
            webbrowser.open(url)
        except Exception as e:
            messagebox.showerror("Abrir en el navegador", f"No se pudo abrir {url}: {e}",
                                 parent=self)

    def abrir_web_p2p(self, serie, sin_clave=False):
        """La web del equipo por P2P: netsd._abrir_web_p2p (túnel dh-fwd a 127.0.0.1, el
        mismo de la consola). Queda abierto hasta pulsar «Cerrar el túnel» en el aviso."""
        ns = _ns()
        if self.tunel_web:
            messagebox.showinfo("Abrir por P2P", f"Ya hay un túnel web abierto (serie "
                                f"{self.tunel_web[0]}). Ciérralo antes de abrir otro.",
                                parent=self)
            return
        if not ns._ruta_dhfwd():
            messagebox.showerror("Abrir por P2P", "Falta bin\\dh-fwd.exe: sin él no se "
                                 "puede abrir el túnel P2P.", parent=self)
            return
        usuario = simpledialog.askstring("Abrir por P2P", f"Usuario del equipo {serie}:",
                                         initialvalue="admin", parent=self)
        if not usuario:
            return
        password = simpledialog.askstring("Abrir por P2P", f"Contraseña de {usuario} en "
                                          f"{serie}:", show="*", parent=self)
        if password is None:
            return
        cerrar = threading.Event()

        def esperar_cierre(url):
            self._en_ventana(lambda: self._aviso_tunel_abierto(serie, url, cerrar))
            cerrar.wait()

        def tarea():
            try:
                return ns._abrir_web_p2p(serie, usuario.strip(), tras_auditar=False,
                                         password=password, esperar_cierre=esperar_cierre,
                                         sin_clave_primero=sin_clave)
            finally:   # también si falla: se puede volver a abrir
                self._en_ventana(lambda: setattr(self, "tunel_web", None))

        def fin(url):
            if not url:
                self._registro_visible()
                messagebox.showwarning("Abrir por P2P", f"No se pudo abrir la web de {serie} "
                                       "por P2P. El motivo está en el registro.", parent=self)

        if self._trabajar(f"Abriendo por P2P la web de {serie}", tarea, fin):
            self.tunel_web = (serie, cerrar)

    def _registro_visible(self):
        if not self.marco_registro.winfo_ismapped():
            self._registro()

    def _aviso_tunel_abierto(self, serie, url, cerrar):
        """Ventanita mientras el túnel está abierto: su botón (o cerrarla) lo cierra."""
        v = tk.Toplevel(self)
        v.title("Túnel P2P abierto")
        v.configure(bg="white")
        v.transient(self)
        v.resizable(False, False)
        tk.Label(v, text=f"La web de {serie} está abierta en el navegador por P2P:",
                 bg="white", font=("Segoe UI", 10, "bold")).pack(padx=16, pady=(14, 4))
        enlace = tk.Label(v, text=url, bg="white", fg="#1f6feb", cursor="hand2",
                          font=("Segoe UI", 10, "underline"))
        enlace.pack(padx=16)
        enlace.bind("<Button-1>", lambda e: webbrowser.open(url))
        tk.Label(v, text="El túnel sigue abierto mientras esta ventana esté abierta.\n"
                         "Al terminar, ciérralo aquí.", bg="white", fg="#555",
                 font=("Segoe UI", 9), justify="center").pack(padx=16, pady=(8, 10))

        def cerrar_tunel():
            cerrar.set()
            v.destroy()

        self._boton(v, "✖ Cerrar el túnel", cerrar_tunel, primario=True).pack(pady=(0, 14))
        v.protocol("WM_DELETE_WINDOW", cerrar_tunel)

    def revisar_ip_de_fila(self):
        """«🌐 Revisar su IP pública» (pedido 11/12/2026): la IP pública que se vio por el
        P2P pasa a «Por IP». No se revisa sola: esa IP puede tener otros aparatos del cliente
        detrás, así que hay que volver a escribir AUTORIZO para ella. Si es la IP pública
        de la red de este PC (revisando la red local), se avisa de que desde aquí no vale."""
        ip = ip_para_revisar(self._fila_elegida())
        if not ip:
            return
        self.var_modo.set("ip")
        self._cambio_modo()
        self.txt_ips.delete("1.0", "end")
        self.txt_ips.insert("1.0", ip)
        self.var_autorizo.set("")
        texto = (f"{ip} es la IP pública con la que este equipo sale a Internet (no su IP de "
                 "la red local, que ya se revisó). Queda en «Por IP»: si el permiso del cliente "
                 "cubre esa IP, escribe AUTORIZO y pulsa el botón azul.")
        if portable.ips_de_esta_red([ip]):
            messagebox.showwarning("Revisar su IP pública", portable.texto_ip_de_esta_red([ip])
                                   + "\n\n" + texto, parent=self)
        else:
            messagebox.showinfo("Revisar su IP pública", texto, parent=self)

    def filtrar(self, clave):
        """Clic en un recuadro del resumen: deja en la tabla solo los de ese nivel.
        Repetir el clic, o pulsar «Equipos», vuelve a mostrar todos."""
        self.filtro = None if clave == "total" or clave == self.filtro else clave
        self.mostrar_filas(self.filas)

    def _marcar_filtro(self):
        """Borde grueso en el recuadro del filtro activo."""
        for clave, (marco, color) in self.tarjetas.items():
            activo = clave == self.filtro
            marco.configure(highlightthickness=3 if activo else 1,
                            highlightbackground=color if activo else "#e1e4e8")

    def mostrar_filas(self, filas, ruta=None):
        if filas is not self.filas:
            self.filtro = None   # lista nueva: se ven todos, sin búsqueda
            if hasattr(self, "var_buscar") and self.var_buscar.get():
                self.filas = list(filas)
                self.var_buscar.set("")   # su aviso vuelve a pintar la tabla
                filas = self.filas
        self.filas = list(filas)
        self.ultima_ruta = ruta or self.ultima_ruta
        self.tabla.delete(*self.tabla.get_children())
        self.por_item = {}
        orden = {portable.CRITICO: 0, portable.AVISO: 1, portable.SIN_DATOS: 2, portable.BIEN: 3}
        visibles = filas_filtradas(self.filas, self.filtro, self.var_buscar.get()
                                   if hasattr(self, "var_buscar") else "")
        for f in sorted(visibles, key=lambda f: orden[portable.nivel(f)]):
            item = self.tabla.insert("", "end", values=valores_fila(f), tags=(portable.nivel(f),))
            self.por_item[item] = f
        cuentas = portable.resumen(self.filas)
        for clave, lbl in self.lbl_cuentas.items():
            lbl.configure(text=str(cuentas.get(clave, 0)))
        self._marcar_filtro()
        if visibles:
            self.lbl_vacia.place_forget()
            primero = self.tabla.get_children()[0]
            self.tabla.selection_set(primero)
            self.tabla.focus(primero)
            self._mostrar_detalle()   # el <<TreeviewSelect>> llega después
        elif self.filas:
            self.lbl_vacia.configure(text="Ningún equipo con ese filtro o búsqueda.\n"
                                          "Pulsa «Equipos» o borra la búsqueda para ver todos.")
            self.lbl_vacia.place(relx=0.5, rely=0.45, anchor="center")
            self._escribir_detalle([("Sin equipos en este grupo.", "gris")])
        else:
            self.lbl_vacia.configure(text="No apareció ningún equipo.")
            self.lbl_vacia.place(relx=0.5, rely=0.45, anchor="center")
            self._escribir_detalle([("Sin resultados.", "gris")])

    # -- trabajo en segundo plano ---------------------------------------------
    def _puentes(self):
        """stdout/stderr a la cola; input() y las contraseñas, con un diálogo."""
        self._originales = (sys.stdout, sys.stderr, builtins.input)
        sys.stdout = _Salida(self.cola, sys.stdout)
        sys.stderr = _Salida(self.cola, sys.stderr)
        builtins.input = lambda prompt="": self._preguntar_desde_hilo(prompt, False)
        ns = _ns()
        self._clave_original = ns.leer_password_con_asteriscos
        ns.leer_password_con_asteriscos = lambda prompt="Contraseña: ": \
            self._preguntar_desde_hilo(prompt, True)

    def _quitar_puentes(self):
        if hasattr(self, "_originales"):
            sys.stdout, sys.stderr, builtins.input = self._originales
            _ns().leer_password_con_asteriscos = self._clave_original

    def _preguntar_desde_hilo(self, prompt, clave):
        if threading.current_thread() is threading.main_thread():
            return self._dialogo(prompt, clave)
        caja, hecho = {}, threading.Event()
        self.cola.put(("pregunta", (prompt, clave, caja, hecho)))
        hecho.wait()
        if caja.get("r") is None:
            raise KeyboardInterrupt
        return caja["r"]

    def _dialogo(self, prompt, clave):
        texto = _RE_ANSI.sub("", str(prompt)).strip() or "Respuesta:"
        return simpledialog.askstring("El verificador pregunta", texto, parent=self,
                                      show="*" if clave else None)

    def _vaciar_cola(self, presupuesto=0.05):
        """Lo que mandó el hilo de trabajo. El texto se junta y se escribe de una
        vez, y como mucho 'presupuesto' segundos seguidos: si no, con mucha salida
        la ventana no llegaba a repintarse nunca (quedaba "No responde")."""
        limite = time.monotonic() + presupuesto
        textos = []
        quedan = True
        try:
            while time.monotonic() < limite:
                tipo, dato = self.cola.get_nowait()
                if tipo == "log":
                    textos.append(dato)
                    continue
                if textos:
                    self._log("".join(textos))
                    textos = []
                if tipo == "pregunta":
                    prompt, clave, caja, hecho = dato
                    caja["r"] = self._dialogo(prompt, clave)
                    hecho.set()
                elif tipo == "llamar":
                    dato()
        except queue.Empty:
            quedan = False
        if textos:
            self._log("".join(textos))
        self.after(10 if quedan else 60, self._vaciar_cola)

    def _en_ventana(self, funcion):
        """Que 'funcion' corra en el hilo de la ventana (desde el hilo de trabajo)."""
        self.cola.put(("llamar", funcion))

    def _trabajar(self, descripcion, tarea, al_terminar=None):
        if self.ocupado:
            messagebox.showinfo("Verificador", "Espera a que termine lo que está en marcha.",
                                parent=self)
            return False
        self.ocupado = True
        for b in (self.btn_red, self.btn_serie, self.btn_ip, self.btn_completa):
            b.configure(state="disabled")
        self.progreso.configure(mode="indeterminate")
        self.progreso.start(12)
        self.lbl_pie.configure(text=descripcion)
        self._log(f"\n=== {descripcion} ===\n")

        def hilo():
            resultado, error = None, None
            try:
                resultado = tarea()
            except KeyboardInterrupt:
                error = "Cancelado."
            except Exception as e:
                _ns().log.exception("Error en la ventana del portable")
                error = str(e) or e.__class__.__name__

            def fin():
                self.ocupado = False
                self.progreso.stop()
                self.progreso.configure(mode="determinate", value=0)   # vacía en reposo
                if not error and al_terminar:
                    al_terminar(resultado)   # antes: puede cambiar self.netclient
                for b in (self.btn_red, self.btn_serie, self.btn_ip):
                    b.configure(state="normal")
                self.btn_completa.configure(state="normal" if self.netclient else "disabled")
                if error:
                    self.lbl_pie.configure(text=f"No se pudo terminar: {error}")
                    messagebox.showerror("Verificador", error, parent=self)
            self._en_ventana(fin)
        threading.Thread(target=hilo, daemon=True, name="verificador").start()
        return True

    def _arrancar(self):
        ns = _ns()
        self.version = ns._version_programa()
        if ns._configurar_log():
            ns.log.info("=== Portable de verificación, ventana (versión %s) ===", self.version)

        def tarea():
            sdk = ns.DahuaNetSDKManager()
            disponible = sdk.cargar_sdks()
            if disponible:
                sdk.inicializar()
            netclient = sdk.inicializar_netclient()
            sdk.ofrecer_correcciones = False   # el portable solo mira
            sdk.capturar_imagenes = True
            return sdk, disponible, netclient

        def listo(r):
            self.sdk, self.sdk_disponible, self.netclient = r
            ns._GESTOR_SDK = self.sdk if self.netclient else None
            self._pintar_estado()
            self.lbl_pie.configure(text="Listo.")
        self._trabajar("Cargando el NetSDK…", tarea, listo)

    def _pintar_estado(self):
        ns = _ns()
        partes = ["portable",
                  "NetSDK listo" if self.netclient else "sin NetSDK (solo P2P y web)",
                  f"CVE al {ns.fecha_base_cve() or '—'}"]
        self.lbl_estado.configure(text=" · ".join(partes))

    # -- acciones ---------------------------------------------------------------
    def cargar_lista(self):
        ruta = filedialog.askopenfilename(parent=self, title="Lista de números de serie",
                                          filetypes=[("Listas", "*.txt *.csv *.xlsx"),
                                                     ("Todos", "*.*")])
        if ruta:
            series = _ns()._seriales_de_texto(ruta)
            if not series:
                messagebox.showwarning("Lista", "No encontré números de serie en ese archivo.",
                                       parent=self)
                return
            self.txt_series.delete("1.0", "end")
            self.txt_series.insert("1.0", "\n".join(series))

    def descargar_plantilla(self):
        """Guarda la plantilla de números de serie donde se elija (pedido 26/11/2026)."""
        ruta = filedialog.asksaveasfilename(
            parent=self, title="Guardar la plantilla de números de serie",
            initialdir=portable._escritorio(), initialfile=portable.NOMBRE_PLANTILLA_SERIES,
            defaultextension=".xlsx", filetypes=[("Excel", "*.xlsx")])
        if not ruta:
            return
        try:
            portable.escribir_plantilla_series(ruta)
        except Exception as e:  # p. ej. el archivo está abierto en Excel
            _ns().log.info("No se pudo guardar la plantilla", exc_info=True)
            messagebox.showerror("Plantilla", f"No se pudo guardar la plantilla:\n{e}\n\nSi ese "
                                 f"archivo está abierto en Excel, ciérralo y vuelve a probar.",
                                 parent=self)
            return
        if messagebox.askyesno("Plantilla", f"Plantilla guardada en:\n{ruta}\n\nEscribe un número "
                               f"de serie por fila y luego usa «Cargar lista».\n\n¿Abrirla ahora?",
                               parent=self):
            try:
                os.startfile(ruta)  # noqa: S606
            except OSError:
                _ns().log.info("No se pudo abrir la plantilla", exc_info=True)

    def _filas_visibles(self):
        return [self.por_item[i] for i in self.tabla.get_children() if i in self.por_item]

    def exportar_excel(self, ruta=None, preguntar_abrir=True):
        """Guarda en Excel lo que se ve ahora en la tabla (con el filtro y la búsqueda)."""
        filas = self._filas_visibles()
        if not filas:
            messagebox.showinfo("Exportar", "No hay equipos en la tabla para exportar.", parent=self)
            return None
        import exportar_excel
        grupo = NOMBRES_NIVEL.get(self.filtro, "todos")
        sufijo = "" if not self.filtro else "_" + grupo.lower().replace(" ", "_")
        ruta = ruta or filedialog.asksaveasfilename(
            parent=self, title="Exportar la tabla a Excel",
            initialdir=_ns()._carpeta_reportes(),
            initialfile=f"verificacion{sufijo}_{datetime.now():%Y%m%d_%H%M}.xlsx",
            defaultextension=".xlsx", filetypes=[("Excel", "*.xlsx")])
        if not ruta:
            return None
        cabeceras, datos = hoja_exportar(filas)
        buscado = self.var_buscar.get().strip()
        titulo = (f"Verificador Dahua — {len(filas)} equipo(s), {grupo}"
                  + (f", búsqueda «{buscado}»" if buscado else "")
                  + f" — {datetime.now():%d/%m/%Y %H:%M}")
        try:
            exportar_excel.guardar(ruta, [("Equipos", cabeceras, datos)], titulo=titulo)
        except Exception as e:  # p. ej. el archivo está abierto en Excel
            _ns().log.info("No se pudo exportar la tabla", exc_info=True)
            messagebox.showerror("Exportar", f"No se pudo guardar el Excel:\n{e}\n\nSi ese "
                                 f"archivo está abierto en Excel, ciérralo y vuelve a probar.",
                                 parent=self)
            return None
        if preguntar_abrir and messagebox.askyesno(
                "Exportar", f"{len(filas)} equipo(s) guardados en:\n{ruta}\n\n¿Abrir el Excel "
                f"ahora?", parent=self):
            exportar_excel.abrir(ruta)
        return ruta

    def comprobar_series(self):
        ns = _ns()
        series = ns._seriales_de_texto(self.txt_series.get("1.0", "end"))
        if not series:
            messagebox.showwarning("Números de serie", "Escribe al menos un número de serie "
                                   "(letras y números, de 8 a 24 caracteres).", parent=self)
            return
        tecnico = self.var_tecnico.get().strip().upper()
        if not tecnico:
            messagebox.showwarning("Técnico", "Escribe el nombre del técnico: queda en el "
                                   "registro de la autorización.", parent=self)
            return
        autorizacion = portable.autorizar_seriales(
            series, self.var_cliente.get().strip().upper() or None, tecnico,
            self.var_autorizo.get())
        if autorizacion is None:
            messagebox.showwarning("Autorización", portable.AVISO_SERIALES + "\n\nSi lo tienes, "
                                   "escribe AUTORIZO (en mayúsculas).", parent=self)
            return
        aviso = portable.aviso_pruebas_seguidas(series)
        if aviso and not messagebox.askyesno("Pruebas seguidas", aviso + "\n\n¿Probar "
                                             "igualmente?", parent=self, default="no"):
            return

        def tarea():
            res = portable.comprobar_seriales_autorizados(series, autorizacion)
            if res is None:
                raise RuntimeError("No se pudo hablar con las nubes de Dahua: revisa que haya "
                                   "Internet y que la red deje salir UDP al puerto 8800.")
            ruta = ns._mostrar_seriales_nube(res, guardar=True, autorizacion=autorizacion)
            return [portable.fila_de_serial(r) for r in res], ruta

        def listo(r):
            filas, ruta = r
            self.var_autorizo.set("")   # la próxima comprobación, otra vez con AUTORIZO
            self.mostrar_filas(filas, ruta)
            self.lbl_pie.configure(text=f"Listo: {len(filas)} equipo(s). Guardado en {ruta}"
                                   if ruta else f"Listo: {len(filas)} equipo(s).")
        self._trabajar(f"Comprobando {len(series)} número(s) de serie…", tarea, listo)

    def comprobar_ip(self):
        """«Por IP» (pedido 10/12/2026): IPs públicas o de la red local, o dominios, sin
        contraseña y con AUTORIZO, como en el menú de texto (portable.revisar_ips)."""
        objetivos, malos = portable.objetivos_ip_de_texto(self.txt_ips.get("1.0", "end"))
        if not objetivos:
            messagebox.showwarning("Por IP", "Escribe al menos una IP o un dominio, con "
                                   ":puerto si no es el de fábrica (ej. 203.0.113.10:5004).",
                                   parent=self)
            return
        if malos and not messagebox.askyesno(
                "Por IP", f"No entiendo: {', '.join(malos[:5])}{'…' if len(malos) > 5 else ''}."
                f"\n\n¿Seguir con los otros {len(objetivos)}?", parent=self):
            return
        tecnico = self.var_tecnico.get().strip().upper()
        if not tecnico:
            messagebox.showwarning("Técnico", "Escribe el nombre del técnico: queda en el "
                                   "registro de la autorización.", parent=self)
            return
        de_esta_red = portable.ips_de_esta_red([h for h, _p in objetivos])
        if de_esta_red and not messagebox.askyesno(
                "Por IP", portable.texto_ip_de_esta_red(de_esta_red)
                + "\n\n¿Comprobar igualmente?", parent=self, default="no"):
            return
        cliente = self.var_cliente.get().strip().upper() or None
        tipicos = self.var_tipicos_ip.get()
        autorizacion = portable.autorizar_ips([h for h, _p in objetivos], cliente, tecnico,
                                              self.var_autorizo.get(), tipicos=tipicos)
        if autorizacion is None:
            messagebox.showwarning("Autorización", portable.aviso_ip(tipicos) + "\n\nSi lo tienes, "
                                   "escribe AUTORIZO (en mayúsculas).", parent=self)
            return
        _ns().log.info("Portable (ventana): por IP %s, autorizado por %s (%s) a las %s",
                       ", ".join(autorizacion["objetivos"]), tecnico, cliente or "—",
                       autorizacion["fecha"])
        nube = self.var_nube_ip.get()

        def tarea():
            filas = portable.revisar_ips(objetivos, autorizacion, comprobar_nube=nube,
                                         sdk_manager=self.sdk if self.sdk_disponible else None)
            ruta = portable.guardar_csv_ip(filas, autorizacion) if filas else None
            return filas, ruta

        def listo(r):
            filas, ruta = r
            self.var_autorizo.set("")   # la próxima comprobación, otra vez con AUTORIZO
            self.mostrar_filas(filas, ruta)
            self.lbl_pie.configure(text=f"Listo: {len(filas)} equipo(s). Guardado en {ruta}"
                                   if ruta else f"Listo: {len(filas)} equipo(s).")
        self._trabajar(f"Comprobando {len(objetivos)} IP o dominio(s)…", tarea, listo)

    def revisar_red(self):
        import movimiento_lateral as ml
        try:
            red = ipaddress.ip_network(self.var_red.get().strip(), strict=False)
        except ValueError:
            messagebox.showwarning("Red", "Escribe la red así: 192.168.1.0/24", parent=self)
            return
        tecnico = self.var_tecnico.get().strip().upper()
        if not tecnico:
            messagebox.showwarning("Técnico", "Escribe el nombre del técnico: queda en el "
                                   "registro de la autorización.", parent=self)
            return
        cliente = self.var_cliente.get().strip().upper() or None
        texto = self.var_autorizo.get().strip()
        # La misma autorización (y el mismo registro) que en el menú de texto.
        autorizacion = ml.pedir_autorizacion(red, cliente, tecnico, lambda _p: texto)
        if autorizacion is None:
            messagebox.showwarning("Autorización", "Sin permiso del cliente no se revisa la "
                                   "red. Si lo tienes, escribe AUTORIZO (en mayúsculas).",
                                   parent=self)
            return
        _ns().log.info("Portable (ventana): red %s autorizada por %s (%s) a las %s", red,
                       tecnico, cliente or "—", autorizacion["fecha"])
        web, nube = self.var_web.get(), self.var_nube.get()
        fuera = []

        def tarea():
            filas = portable.revisar_red(red, autorizacion, buscar_web=web,
                                         comprobar_nube=nube,
                                         sdk_manager=self.sdk if self.sdk_disponible else None,
                                         fuera_de_red=fuera)
            ruta = portable.guardar_csv_red(filas, autorizacion) if filas else None
            return filas, ruta

        def listo(r):
            filas, ruta = r
            self.var_autorizo.set("")   # la próxima revisión, otra vez con AUTORIZO
            self.mostrar_filas(filas, ruta)
            self.lbl_pie.configure(text=(f"Listo: {len(filas)} equipo(s) en {red}. Guardado en "
                                         f"{ruta}") if filas else
                                   f"No apareció ningún equipo Dahua en {red}.")
            self._proponer_otra_red(red, fuera)
        self._trabajar(f"Revisando la red {red}…", tarea, listo)

    def _proponer_otra_red(self, red, fuera):
        """Contestaron equipos con IP de otra red (visto real 11/12/2026: el PC en una red y
        los equipos en otra del mismo cable): se propone esa red. No se revisa
        sola: queda escrita en «Red» y hace falta otra vez AUTORIZO, porque la
        autorización es por red."""
        otras = portable.redes_sugeridas(fuera, red)
        if not otras:
            return
        otra = otras[0]
        if messagebox.askyesno(
                "Equipos en otra red",
                f"Contestaron {len(fuera)} equipo(s) Dahua con IP de otra red ({otra}), "
                f"fuera de la que autorizaste ({red}). No se han revisado.\n\n"
                f"¿Pongo {otra} en «Red» para revisarla? Hará falta escribir AUTORIZO otra "
                f"vez, solo si el cliente también te da permiso para esa red.", parent=self):
            self.var_red.set(str(otra))
            self.lbl_pie.configure(text=f"Red cambiada a {otra}: escribe AUTORIZO y pulsa "
                                        f"«Revisar la red».")

    def auditoria_completa(self, filas=None, reintento=None):
        """Uno o varios equipos (pedido 26/11/2026: elegir varios de la tabla con
        Ctrl/Mayús + clic, o escribir varios separados por comas). Con varios, el
        mismo usuario y contraseña para todos, un informe por equipo y uno
        consolidado, como el lote de la opción 11.

        reintento=(equipo, usuario): el equipo rechazó la contraseña y se vuelve a
        abrir el cuadro con esos datos y el foco en la contraseña."""
        if not self.netclient:
            messagebox.showinfo("Auditoría completa", "Hace falta el NetSDK (carpeta dll del "
                                "portable) y no se pudo cargar.", parent=self)
            return
        ns = _ns()
        if isinstance(filas, dict):
            filas = [filas]
        inicial = ", ".join(f.get("ip") or f.get("serial") or "" for f in filas or []
                            if f.get("ip") or f.get("serial"))
        if reintento:
            inicial, usuario_inicial = reintento
        else:
            usuario_inicial = "admin"
        d = _DialogoAuditoria(self, inicial, usuario_inicial, foco_clave=bool(reintento))
        if not d.resultado:
            return
        texto, usuario, clave = d.resultado
        objetivos, malos = objetivos_de_texto(texto)
        if not objetivos:
            messagebox.showwarning("Auditoría completa", "Eso no parece un número de serie ni "
                                   "una IP[:puerto].", parent=self)
            return
        if malos and not messagebox.askyesno(
                "Auditoría completa", f"No entiendo: {', '.join(malos[:5])}"
                f"{'…' if len(malos) > 5 else ''}.\n\n¿Seguir con los otros {len(objetivos)}?",
                parent=self):
            return
        portada = {"cliente": self.var_cliente.get().strip().upper() or None,
                   "autor": self.var_tecnico.get().strip().upper() or None,
                   "sitio": self.var_sitio.get().strip().upper() or None,
                   "destinatario": self.var_destinatario.get().strip().upper() or None,
                   "puertos_tipicos": getattr(d, "tipicos", True) is not False}
        varios = len(objetivos) > 1
        if not varios:
            # Con un solo equipo hay alguien delante: «Qué vería un atacante desde el
            # grabador» pide AUTORIZO en un cuadro de esta ventana (no hay consola).
            portada["_preguntar"] = self._preguntar_autorizo_red
        if varios and not messagebox.askyesno(
                "Auditoría completa", f"Se van a auditar {len(objetivos)} equipos con el mismo "
                f"usuario ({usuario}) y contraseña: un informe por equipo y uno consolidado.\n\n"
                f"Solo mira: no cambia nada en los equipos. ¿Seguir?", parent=self):
            return
        nombre = (f"{len(objetivos)} equipos" if varios
                  else ns._nombre_objetivo(objetivos[0]))

        def tarea():
            ns.empezar_tarea_informes()
            if varios:
                return ns._reporte_rapido_lote(self.sdk, objetivos, usuario, clave, True,
                                               portada=portada)
            return ns._auditar_y_guardar_reporte(self.sdk, objetivos[0], usuario, clave, True,
                                                 portada=portada)

        def listo(hubo):
            fallos = ns.fallos_tarea_informes()
            if hubo and fallos:
                # Nunca «Informe guardado» si falta algo (visto real 01/12/2026: faltaban
                # la evidencia y las huellas y no se avisaba).
                self.lbl_pie.configure(text=f"Informe INCOMPLETO de {nombre} (mira el aviso).")
                messagebox.showwarning(
                    "Informe INCOMPLETO",
                    "El informe se guardó, pero le falta algo. No lo entregues así:\n\n"
                    + "\n".join(f"• {f}" for f in fallos[:8])
                    + "\n\nEl detalle está en el Registro (abajo a la derecha) y en logs.",
                    parent=self)
                self.abrir_resultados()
                return
            if hubo:
                self.lbl_pie.configure(text=(
                    f"Auditados {hubo} de {len(objetivos)} equipos" if varios
                    else f"Informe de {nombre}") + f"; guardado en {ns._carpeta_reportes()}")
                aviso = (f"Se auditaron {hubo} de {len(objetivos)} equipos (los que no "
                         f"conectaron están en el informe consolidado y en el Registro)."
                         if varios and hubo < len(objetivos) else "Informe(s) guardado(s).")
                # El informe se abre aquí mismo (pedido 14/12/2026): con el lector de PDF
                # de la PC o, si no tiene, con Edge. Con varios equipos, el consolidado.
                informes = ns.informes_tarea()
                if informes:
                    cual = "el informe consolidado" if varios else "el informe"
                    if messagebox.askyesno("Auditoría completa", f"{aviso} ¿Abrir {cual} "
                                           f"ahora?", parent=self):
                        if not ns.abrir_documento(informes[-1]):
                            self.abrir_resultados()
                elif messagebox.askyesno("Auditoría completa", f"{aviso} ¿Abrir la carpeta de "
                                         f"resultados?", parent=self):
                    self.abrir_resultados()
            elif not varios and ns.es_motivo_credenciales(ns.ultimo_motivo_reporte()):
                # Visto real 07/12/2026: con la contraseña mal escrita acababa en «No
                # conectó». El equipo la rechazó: se vuelve a pedir, con el foco ahí.
                self.lbl_pie.configure(text=f"{nombre} rechazó el usuario o la contraseña.")
                messagebox.showwarning(
                    "Contraseña rechazada", "El equipo rechazó el usuario o la contraseña.\n\n"
                    "Revisa la contraseña y vuelve a intentarlo.", parent=self)
                self.after(10, lambda: self.auditoria_completa(reintento=(texto, usuario)))
            else:
                self.lbl_pie.configure(text=f"No se pudo auditar {nombre} (mira el registro).")
                messagebox.showwarning("Auditoría completa", "No se pudo conectar o entrar al "
                                       f"{'ningún equipo' if varios else 'equipo'}. El detalle "
                                       "está en el Registro (abajo a la derecha).", parent=self)
        self._trabajar(f"Auditoría completa de {nombre}…", tarea, listo)

    def _preguntar_autorizo_red(self, texto):
        """La pregunta de AUTORIZO de «Qué vería un atacante desde el grabador», desde el
        hilo de trabajo: un cuadro de la ventana que explica qué se hace (Enter o
        Cancelar = no). Con otro nombre que _preguntar_desde_hilo(prompt, clave), que
        contesta el resto de preguntas: antes se llamaba igual y la pisaba, y el informe
        se cortaba sin evidencia ni huellas (visto real 01/12/2026)."""
        listo = threading.Event()
        res = {"r": ""}

        def pedir():
            try:
                cuerpo = texto.strip()
                if "AUTORIZO" in cuerpo:
                    cuerpo = ("Puedo revisar, SOLO MIRANDO, los demás equipos de la red del "
                              "grabador (lo que vería quien entrase por él). No se prueban "
                              "contraseñas, no se entra en ningún equipo ni se cambia nada.\n\n"
                              + cuerpo)
                res["r"] = simpledialog.askstring("Qué vería un atacante desde el grabador",
                                                  cuerpo, parent=self) or ""
            except Exception:
                _ns().log.debug("No se pudo preguntar en la ventana", exc_info=True)
            finally:
                listo.set()
        self.after(0, pedir)
        listo.wait()
        return res["r"]

    def actualizar_cve(self):
        ns = _ns()

        def listo(r):
            total, explotadas = r
            self._pintar_estado()
            self.lbl_pie.configure(text=f"Lista de CVE al día: {total} vulnerabilidades "
                                        f"({explotadas} explotadas activamente).")
        self._trabajar("Actualizando la lista de vulnerabilidades (NVD y CISA)…",
                       ns.actualizar_base_cve, listo)

    def copiar_detalle(self):
        texto = self.detalle.get("1.0", "end").strip()
        if texto:
            self.clipboard_clear()
            self.clipboard_append(texto)
            self.lbl_pie.configure(text="Detalle copiado.")

    def abrir_csv(self):
        if self.ultima_ruta and os.path.exists(self.ultima_ruta):
            self._abrir(self.ultima_ruta)
        else:
            self.abrir_resultados()

    def abrir_resultados(self):
        carpeta = _ns()._carpeta_reportes()
        os.makedirs(carpeta, exist_ok=True)
        self._abrir(carpeta)

    def ayuda(self):
        carpeta = _ns()._carpeta_programa()
        import idioma
        # El manual del idioma de la ventana; si falta, el otro.
        manuales = ((portable.MANUAL_EN, portable.MANUAL) if idioma.es_ingles()
                    else (portable.MANUAL, portable.MANUAL_EN))
        for nombre in manuales + ("LEEME.txt", "README.md"):
            ruta = os.path.join(carpeta, nombre)
            if os.path.exists(ruta):
                self._abrir(ruta)
                return
        messagebox.showinfo("Ayuda", "Elige a la izquierda qué verificar: por número de serie, "
                            "por IP o dominio, o los equipos de esta red local.", parent=self)

    @staticmethod
    def _se_puede_instalar():
        ns = _ns()
        return ns._modo_portable() and not ns._portable_instalado()

    def instalar_en_pc(self):
        ns = _ns()
        destino = portable.ruta_instalacion()
        datos = os.path.join(ns._carpeta_documentos(), "Verificador Dahua")
        if not messagebox.askyesno(
                "Instalar en este PC",
                f"Se instala para este usuario, sin pedir permisos de administrador, en:\n"
                f"{destino}\n\nQueda en el menú Inicio como «{portable.NOMBRE_APP}». Los "
                f"resultados se guardarán en:\n{datos}\n\nSe desinstala desde Configuración "
                f"→ Aplicaciones (los resultados se conservan).\n\n¿Instalar?", parent=self):
            return
        escritorio = messagebox.askyesno("Instalar en este PC",
                                         "¿Crear también un acceso directo en el Escritorio?",
                                         parent=self)

        def listo(ruta):
            self.btn_instalar.pack_forget()
            self.lbl_pie.configure(text=f"Instalado en {ruta}.")
            messagebox.showinfo("Instalar en este PC",
                                f"Instalado. Ábrelo desde el menú Inicio: «{portable.NOMBRE_APP}»"
                                + (" o desde el acceso del Escritorio." if escritorio else ".")
                                + "\n\nEsta ventana sigue siendo la del portable: sus "
                                  "resultados se guardan donde estaban.", parent=self)
        self._trabajar("Instalando en este PC…",
                       lambda: portable.instalar(acceso_escritorio=escritorio), listo)

    def buscar_actualizacion(self):
        """Al abrir: ¿hay una versión nueva en GitHub? (pedido 11/12/2026). Se pregunta
        en segundo plano; si la hay, se avisa con sus novedades y se ofrece abrir la
        página de descarga. No se descarga nada solo."""
        leer = portable.buscar_actualizacion_en_segundo_plano()

        def mirar():
            hilo = getattr(leer, "hilo", None)
            if hilo is not None and hilo.is_alive():
                self.after(500, mirar)
                return
            nueva = leer()
            if nueva:
                self._avisar_actualizacion(nueva, getattr(leer, "version", ""))
        self.after(500, mirar)

    def _avisar_actualizacion(self, nueva, version):
        _ns().log.info("Versión nueva en GitHub: %s (%s)", nueva["commit"], nueva["fecha"])
        self.lbl_pie.configure(text=f"Hay una versión nueva del verificador ({nueva['fecha']}).")
        if messagebox.askyesno("Versión nueva",
                               portable.texto_actualizacion(nueva, version)
                               + "\n\n¿Abrir la página de descarga?", parent=self):
            webbrowser.open(nueva["url"])

    def _idioma(self):
        import idioma
        idioma.dialogo_tk(self)

    def acerca_de(self):
        try:
            from autor import AUTOR, CREDITO, TEXTO_COLABORAR
        except Exception:
            AUTOR, CREDITO, TEXTO_COLABORAR = {}, "", ""
        v = tk.Toplevel(self)
        v.title("Acerca del Verificador Dahua")
        v.transient(self)
        v.resizable(False, False)
        cuerpo = tk.Frame(v, bg="white", padx=22, pady=16)
        cuerpo.pack(fill="both", expand=True)
        tk.Label(cuerpo, text="🛡 Verificador Dahua", bg="white", fg=AZUL,
                 font=("Segoe UI", 15, "bold")).pack(anchor="w")
        tk.Label(cuerpo, text="Verificación de vulnerabilidades de grabadores y cámaras Dahua",
                 bg="white", fg="#444", font=("Segoe UI", 9)).pack(anchor="w")
        if self.version:
            tk.Label(cuerpo, text=f"Versión {self.version}", bg="white", fg="#666",
                     font=("Segoe UI", 9)).pack(anchor="w")
        fecha = _ns().fecha_base_cve()
        if fecha:
            tk.Label(cuerpo, text=f"Lista de vulnerabilidades (NVD y CISA KEV) al {fecha}",
                     bg="white", fg="#666", font=("Segoe UI", 9)).pack(anchor="w")
        if AUTOR.get("nombre"):
            tk.Label(cuerpo, text=AUTOR["nombre"], bg="white",
                     font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(12, 2))
        if CREDITO:
            tk.Label(cuerpo, text=CREDITO, bg="white", fg="#666",
                     font=("Segoe UI", 9)).pack(anchor="w", pady=(0, 4))
        enlaces = []
        if AUTOR.get("correo"):
            enlaces.append((f"✉ {AUTOR['correo']}",
                            f"mailto:{AUTOR['correo']}?subject=Verificador%20Dahua"))
        if AUTOR.get("linkedin"):
            enlaces.append(("in LinkedIn", AUTOR["linkedin"]))
        if AUTOR.get("kofi") and TEXTO_COLABORAR:
            enlaces.append((TEXTO_COLABORAR, AUTOR["kofi"]))
        for texto, url in enlaces:
            enlace = tk.Label(cuerpo, text=texto, bg="white", fg="#1a5fb4", cursor="hand2",
                              font=("Segoe UI", 10, "underline"))
            enlace.pack(anchor="w", pady=1)
            enlace.url = url   # las pruebas comprueban adónde lleva cada enlace
            enlace.bind("<Button-1>", lambda e, u=url: webbrowser.open(u))
        self._huella_en(cuerpo, portable.programa_a_verificar())
        tk.Label(cuerpo, text=f"Licencia {LICENCIA} con excepción de enlace para el NetSDK de "
                 f"Dahua · {COPYRIGHT}", bg="white", fg="#333", font=("Segoe UI", 9, "bold"),
                 justify="left", wraplength=int(460 * self.escala)).pack(anchor="w", pady=(12, 0))
        tk.Label(cuerpo, text="Software libre: puedes redistribuirlo y modificarlo bajo la "
                 "Licencia Pública General de GNU, versión 3, con permiso adicional para usarlo "
                 "con las bibliotecas del NetSDK de Dahua, que siguen bajo la licencia de Dahua. "
                 "Se distribuye SIN NINGUNA GARANTÍA.", bg="white", fg="#666",
                 font=("Segoe UI", 8), justify="left",
                 wraplength=int(460 * self.escala)).pack(anchor="w")
        licencia = tk.Label(cuerpo, text="📜 Texto de la licencia (GPL-3.0)", bg="white",
                            fg="#1a5fb4", cursor="hand2", font=("Segoe UI", 9, "underline"))
        licencia.pack(anchor="w")
        licencia.abrir = self.licencia   # las pruebas comprueban qué abre
        licencia.bind("<Button-1>", lambda e: licencia.abrir())
        excepcion = tk.Label(cuerpo, text="📜 Excepción para el NetSDK de Dahua", bg="white",
                             fg="#1a5fb4", cursor="hand2", font=("Segoe UI", 9, "underline"))
        excepcion.pack(anchor="w")
        excepcion.abrir = lambda: self.licencia("excepcion")
        excepcion.bind("<Button-1>", lambda e: excepcion.abrir())
        creditos = tk.Label(cuerpo, text="📄 Créditos y licencias de terceros", bg="white",
                            fg="#1a5fb4", cursor="hand2", font=("Segoe UI", 9, "underline"))
        creditos.pack(anchor="w", pady=(6, 0))
        creditos.bind("<Button-1>", lambda e: self.creditos())
        tk.Label(cuerpo, text="Funciona gracias a Python, el NetSDK de Dahua, dh-p2p y dh-fwd "
                 "(MIT) y otras librerías libres; cada una conserva su licencia.", bg="white",
                 fg="#666", font=("Segoe UI", 8), justify="left",
                 wraplength=int(460 * self.escala)).pack(anchor="w")
        tk.Button(cuerpo, text="Cerrar", command=v.destroy, relief="flat", bg=AZUL,
                  fg="white", padx=14).pack(anchor="e", pady=(12, 0))
        v.bind("<Escape>", lambda e: v.destroy())
        return v

    def licencia(self, cual="licencia"):
        """Abre la licencia del verificador («licencia»: GPL-3.0) o su excepción para el
        NetSDK («excepcion»): la de licencias\\ del programa compilado o la del código
        fuente (docs\\licencias\\ en el repositorio del Auditor, la raíz en el del
        verificador). Sin ninguna, la GPL en gnu.org (la excepción no está en ninguna web: se
        avisa). Devuelve lo que abrió (None si nada)."""
        compilado, en_raiz = _LICENCIAS[cual]
        fuente = os.path.dirname(os.path.abspath(__file__))
        # docs\licencias antes que la raíz: en el repositorio del Auditor, la raíz tiene
        # la licencia y la excepción del Auditor, no las del verificador.
        for ruta in (os.path.join(_ns()._carpeta_programa(), "licencias", compilado),
                     os.path.join(fuente, "docs", "licencias", compilado),
                     os.path.join(fuente, en_raiz)):
            if os.path.isfile(ruta):
                self._abrir(ruta)
                return ruta
        if cual == "licencia":
            webbrowser.open(LICENCIA_URL)
            return LICENCIA_URL
        messagebox.showinfo("Licencia", f"No encuentro {compilado} en la carpeta «licencias» "
                            "junto al programa.", parent=self)
        return None

    def creditos(self):
        """Abre licencias\\TERCEROS.txt (o la carpeta licencias si no está)."""
        carpeta = os.path.join(_ns()._carpeta_programa(), "licencias")
        ruta = os.path.join(carpeta, "TERCEROS.txt")
        if os.path.isfile(ruta):
            self._abrir(ruta)
        elif os.path.isdir(carpeta):
            self._abrir(carpeta)
        else:
            messagebox.showinfo("Créditos y licencias", "No encuentro la carpeta «licencias» "
                                "junto al programa.", parent=self)
        return ruta

    def _huella_en(self, cuerpo, programa, calcular=None):
        """La huella SHA-256 del programa (calculada en un hilo: el .exe pesa ~80 MB) y si
        coincide con la que se dio al generarlo. Así se ve si alguien lo cambió."""
        if not programa:
            return None
        ruta, esperada = programa
        calcular = calcular or portable.sha256_de
        tk.Label(cuerpo, text=f"Huella SHA-256 de {os.path.basename(ruta)}:", bg="white",
                 fg="#444", font=("Segoe UI", 9)).pack(anchor="w", pady=(12, 0))
        fila = tk.Frame(cuerpo, bg="white")
        fila.pack(anchor="w", fill="x")
        var = tk.StringVar(value="calculando…")
        tk.Entry(fila, textvariable=var, state="readonly", width=66, relief="flat",
                 readonlybackground="#f3f5f8", font=("Consolas", 8)).pack(side="left", ipady=2)
        tk.Button(fila, text="Copiar", relief="flat", bg="#e7edf5", padx=6,
                  command=lambda: (self.clipboard_clear(), self.clipboard_append(var.get()))
                  ).pack(side="left", padx=(6, 0))
        estado = tk.Label(cuerpo, text="", bg="white", font=("Segoe UI", 9), anchor="w",
                          justify="left", wraplength=int(460 * self.escala))
        estado.pack(anchor="w", fill="x")
        resultado = {}

        def hilo():
            try:
                resultado["huella"] = calcular(ruta)
            except OSError as e:
                resultado["error"] = str(e)
        threading.Thread(target=hilo, daemon=True).start()

        def mirar():
            if not cuerpo.winfo_exists():
                return
            if not resultado:
                cuerpo.after(150, mirar)
                return
            if "error" in resultado:
                var.set("no se pudo leer")
                estado.configure(text=resultado["error"], fg="#666")
                return
            var.set(resultado["huella"])
            if not esperada:
                estado.configure(fg="#666", text="Compárala con la que se dio al generarlo "
                                 "(archivo .sha256): si no es igual, el programa fue cambiado.")
            elif esperada.lower() == resultado["huella"]:
                estado.configure(fg="#1e7b34", text="✔ Coincide con la huella que se dio al "
                                 "generarlo.")
            else:
                estado.configure(fg="#b42318", text="✖ NO coincide con la huella que se dio "
                                 "al generarlo: el programa fue cambiado. No lo uses.")
        cuerpo.after(150, mirar)
        return var, estado

    @staticmethod
    def _abrir(ruta):
        try:
            if os.name == "nt":
                os.startfile(ruta)  # noqa: S606
            else:
                subprocess.Popen(["xdg-open", ruta])
        except OSError:
            pass

    def cerrar(self):
        if self.ocupado and not messagebox.askyesno(
                "Cerrar", "Hay una comprobación en marcha. ¿Cerrar igual?", parent=self):
            return
        if self.tunel_web:   # que dh-fwd no quede suelto al cerrar la ventana
            self.tunel_web[1].set()
            fin = time.monotonic() + 3
            while self.ocupado and time.monotonic() < fin:
                self.update()
                time.sleep(0.05)
        self._quitar_puentes()
        try:
            if self.sdk:
                self.sdk.cerrar()
        except Exception:
            pass
        self.destroy()


_PUERTOS_HTTPS = (443, 8443)


def _puerto_de_texto(texto, con_dos_puntos=False):
    """El número del principio de 'texto'. Con 'con_dos_puntos', solo el de «80: …»:
    en la red local 'web' es el código HTTP («401»), no el puerto (visto real
    12/12/2026: abría http://192.168.1.59:401/)."""
    m = re.match(r"\s*(\d{1,5})\s*:" if con_dos_puntos else r"\s*(\d{1,5})\b",
                 str(texto or ""))
    return int(m.group(1)) if m else None


def url_web_de_fila(fila):
    """La web del equipo por su IP, o None si la fila no tiene IP. El puerto: el que dio
    la web sin contraseña («80: Login to …»), el HTTP que dijo el broadcast, o uno web
    que se vio abierto; si no, el 80. 443 y 8443 van por https."""
    if not fila:
        return None
    ip = fila.get("ip") or fila.get("host")
    if not ip:
        return None
    abiertos = fila.get("puertos_abiertos") or {}
    web = [p for p in (fila.get("puerto_pedido"), 80, 8080, 443, 8443)
           if p and p in abiertos and "NetSDK" not in str(abiertos[p])]
    puerto = (_puerto_de_texto(fila.get("web"), con_dos_puntos=True) or _puerto_de_texto(fila.get("puerto_http"))
              or (web[0] if web else 80))
    https = puerto in _PUERTOS_HTTPS
    esquema = "https" if https else "http"
    if ":" in ip and not ip.startswith("["):
        ip = f"[{ip}]"   # IPv6
    defecto = 443 if https else 80
    return f"{esquema}://{ip}" + ("" if puerto == defecto else f":{puerto}")


def serie_para_p2p(fila):
    """La serie con la que abrir su web por P2P, o None."""
    serie = str((fila or {}).get("serial") or "").strip()
    return serie if serie and serie.upper() not in ("N/D", "—") else None


def _texto_buscable(fila):
    return " ".join(str(fila.get(k) or "") for k in (
        "ip", "host", "serial", "modelo", "firmware", "nube", "estado_init", "detalle")).lower()


def filas_filtradas(filas, filtro, buscar=""):
    """Las filas del nivel `filtro` (CRITICO, AVISO, BIEN, SIN_DATOS; None = todas)
    que además contienen todas las palabras de `buscar` (serie, IP, modelo...)."""
    palabras = str(buscar or "").lower().split()
    return [f for f in filas if (not filtro or portable.nivel(f) == filtro)
            and all(p in _texto_buscable(f) for p in palabras)]


NOMBRES_NIVEL = {portable.CRITICO: "Crítico", portable.AVISO: "Con avisos",
                 portable.BIEN: "Sin avisos", portable.SIN_DATOS: "Sin respuesta"}


def hoja_exportar(filas):
    """(cabeceras, filas) para el Excel: lo que se ve en la tabla, con el nivel en
    texto y los hallazgos de cada equipo."""
    cabeceras = ["Nivel"] + [t for _c, t, _a in COLUMNAS[1:]] + ["Hallazgos"]
    datos = [[NOMBRES_NIVEL.get(portable.nivel(f), "")] + list(valores_fila(f)[1:])
             + ["; ".join(portable.hallazgos(f))] for f in filas]
    return cabeceras, datos


def objetivos_de_texto(texto):
    """Varios equipos escritos (series o IP[:puerto], separados por comas, espacios o
    saltos de línea) -> (objetivos sin repetir, lo que no se entendió)."""
    ns = _ns()
    objetivos, malos = [], []
    for parte in re.split(r"[\s,;]+", texto or ""):
        if not parte:
            continue
        objetivo = ns._objetivo_reporte(parte)
        if not objetivo:
            malos.append(parte)
        elif objetivo not in objetivos:
            objetivos.append(objetivo)
    return objetivos, malos


class _DialogoAuditoria(simpledialog.Dialog):
    """Equipo (serie o IP[:puerto]), usuario y contraseña para la auditoría completa."""
    def __init__(self, padre, inicial="", usuario="admin", foco_clave=False):
        self.inicial = inicial
        self.usuario = usuario or "admin"
        self.foco_clave = foco_clave
        self.resultado = None
        # Los ~100 puertos típicos de la IP pública: sí por defecto en la auditoría completa
        # (decisión 10/12/2026: hay contraseña, permiso del dueño); se pueden quitar.
        self.tipicos = True
        super().__init__(padre, "Auditoría completa con contraseña")

    def body(self, m):
        tk.Label(m, text="Lee la configuración del equipo (usuarios de fábrica, contraseñas "
                         "débiles, puertos, CVE...) y guarda el informe Word y el CSV.\n"
                         "Con varios equipos: mismo usuario y contraseña para todos, un informe "
                         "por equipo y uno consolidado.\n"
                         "Para elegir varios de la tabla: Ctrl o Mayús + clic.\n"
                         "Solo mira: no cambia nada en el equipo.",
                 justify="left", fg="#555").grid(row=0, column=0, columnspan=2, sticky="w",
                                                 pady=(0, 8))
        self.vars = []
        for i, (texto, valor, oculto) in enumerate((
                ("Número(s) de serie o IP[:puerto]\n(varios, separados por comas)",
                 self.inicial, False),
                ("Usuario", self.usuario, False), ("Contraseña", "", True)), start=1):
            tk.Label(m, text=texto, justify="left").grid(row=i, column=0, sticky="w", pady=3)
            var = tk.StringVar(value=valor)
            e = tk.Entry(m, textvariable=var, width=44, show="*" if oculto else "")
            e.grid(row=i, column=1, sticky="we", padx=(8, 0), pady=3)
            self.vars.append(var)
            if i == (3 if self.inicial or self.foco_clave else 1):
                self._foco = e
        self.var_tipicos = tk.BooleanVar(value=True)
        tk.Checkbutton(m, text="Probar también los ~100 puertos típicos de su IP pública "
                               "(desmárcalo si el permiso es solo para el grabador: detrás del "
                               "router puede haber otros aparatos del cliente)",
                       variable=self.var_tipicos, justify="left", wraplength=420).grid(
            row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))
        return self._foco

    def validate(self):
        texto, usuario, clave = (v.get().strip() for v in self.vars)
        if not texto or not usuario or not clave:
            messagebox.showwarning("Faltan datos", "Completa el equipo, el usuario y la "
                                   "contraseña.", parent=self)
            return False
        return True

    def apply(self):
        texto, usuario, _ = (v.get().strip() for v in self.vars)
        self.resultado = (texto, usuario, self.vars[2].get())
        self.tipicos = bool(self.var_tipicos.get())


def al_frente(ventana):
    """Al abrir: maximizada y delante de los demás programas (visto 10/12/2026: se abría
    detrás y en ventana pequeña). Un momento «siempre encima» la sube aunque Windows no
    le dé el foco (el .exe de un solo archivo la abre desde otro proceso, el lanzador);
    luego se quita, para no tapar lo que se abra después."""
    try:
        ventana.state("zoomed")
    except tk.TclError:
        pass
    ventana.deiconify()
    ventana.lift()
    try:
        ventana.attributes("-topmost", True)
        ventana.after(600, lambda: ventana.attributes("-topmost", False))
    except tk.TclError:
        pass
    ventana.focus_force()


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    v = VentanaPortable()
    v.after(0, lambda: al_frente(v))
    v.after(1000, v.buscar_actualizacion)
    v.mainloop()


if __name__ == "__main__":
    main()
