"""Avisos del visor que llegan aunque no se esté mirando la ventana.

Cuando en directo pasa una matrícula de una lista de aviso (o la del campo
"Avisar si aparece"), además de la fila en rojo y el pitido:

- notificación de Windows (globo junto al reloj), sin instalar nada;
- la ventana del visor parpadea en la barra de tareas hasta que se mira;
- mensaje de Telegram (opcional), con el recorte de la matrícula si se quiere.

La configuración va en visor_config.json, clave "avisos". El token del bot de
Telegram se guarda cifrado con DPAPI de Windows (solo lo puede leer este usuario
en este PC).
"""
import base64
import ctypes
import os
import subprocess
import threading
import time

POR_DEFECTO = {"windows": True, "parpadeo": True, "repetir_s": 120,
               "telegram": {"activo": False, "token": "", "chat_id": "", "foto": False}}


def config_avisos(cfg):
    """Configuración de avisos con los valores por defecto para lo que falte."""
    a = dict(POR_DEFECTO)
    a.update({k: v for k, v in (cfg.get("avisos") or {}).items() if k != "telegram"})
    t = dict(POR_DEFECTO["telegram"])
    t.update((cfg.get("avisos") or {}).get("telegram") or {})
    a["telegram"] = t
    return a


# ---------------------------------------------------------------------------
# Token cifrado (DPAPI)
# ---------------------------------------------------------------------------

class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(datos, cifrar):
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = ctypes.create_string_buffer(datos, len(datos))
    entrada = _BLOB(len(datos), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    salida = _BLOB()
    f = crypt32.CryptProtectData if cifrar else crypt32.CryptUnprotectData
    if not f(ctypes.byref(entrada), None, None, None, None, 0, ctypes.byref(salida)):
        raise OSError("DPAPI no pudo " + ("cifrar" if cifrar else "descifrar"))
    try:
        return ctypes.string_at(salida.pbData, salida.cbData)
    finally:
        kernel32.LocalFree(salida.pbData)


def proteger(texto):
    """'dpapi:...' en Windows; fuera de Windows (pruebas) queda 'plano:...'."""
    if not texto:
        return ""
    try:
        return "dpapi:" + base64.b64encode(_dpapi(texto.encode("utf-8"), True)).decode("ascii")
    except Exception:
        return "plano:" + texto


def desproteger(guardado):
    if not guardado:
        return ""
    if guardado.startswith("plano:"):
        return guardado[6:]
    if guardado.startswith("dpapi:"):
        try:
            return _dpapi(base64.b64decode(guardado[6:]), False).decode("utf-8")
        except Exception:
            return ""
    return guardado


# ---------------------------------------------------------------------------
# Canales de aviso
# ---------------------------------------------------------------------------

_PS_GLOBO = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$n = New-Object System.Windows.Forms.NotifyIcon
$n.Icon = [System.Drawing.SystemIcons]::Warning
$n.BalloonTipIcon = 'Warning'
$n.BalloonTipTitle = $env:AVISO_TITULO
$n.BalloonTipText = $env:AVISO_TEXTO
$n.Visible = $true
$n.ShowBalloonTip(15000)
Start-Sleep -Seconds 16
$n.Dispose()
"""


def notificar_windows(titulo, texto):
    """Globo de Windows junto al reloj. El texto va por variables de entorno, no
    dentro del script: una matrícula o un motivo raros no pueden romperlo."""
    if os.name != "nt":
        return False
    entorno = dict(os.environ, AVISO_TITULO=titulo[:60], AVISO_TEXTO=texto[:250])
    try:
        subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive",
                          "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                          "-Command", _PS_GLOBO], env=entorno,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return True
    except OSError:
        return False


class _FLASHWINFO(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint), ("hwnd", ctypes.c_void_p),
                ("dwFlags", ctypes.c_ulong), ("uCount", ctypes.c_uint),
                ("dwTimeout", ctypes.c_ulong)]


def parpadear(hwnd):
    """La ventana parpadea en la barra de tareas hasta que se pone delante."""
    if os.name != "nt" or not hwnd:
        return False
    try:
        info = _FLASHWINFO(ctypes.sizeof(_FLASHWINFO), hwnd, 3 | 12, 0, 0)  # ALL|TIMERNOFG
        ctypes.windll.user32.FlashWindowEx(ctypes.byref(info))
        return True
    except Exception:
        return False


def hwnd_ventana(ventana):
    """Identificador de Windows del marco de una ventana de Tk (el de winfo_id() es
    el de su interior)."""
    if os.name != "nt":
        return None
    try:
        return ctypes.windll.user32.GetParent(ventana.winfo_id()) or ventana.winfo_id()
    except Exception:
        return None


def enviar_telegram(token, chat_id, texto, jpg=None, timeout=20):
    """(True, '') o (False, motivo). Con jpg, el texto va como pie de la foto."""
    import requests
    if not token or not chat_id:
        return False, "falta el token o el chat"
    base = f"https://api.telegram.org/bot{token}/"
    try:
        if jpg:
            r = requests.post(base + "sendPhoto", data={"chat_id": chat_id, "caption": texto[:1000]},
                              files={"photo": ("matricula.jpg", jpg, "image/jpeg")},
                              timeout=timeout)
        else:
            r = requests.post(base + "sendMessage", data={"chat_id": chat_id, "text": texto[:4000]},
                              timeout=timeout)
    except requests.RequestException as ex:
        return False, f"sin conexión con Telegram ({type(ex).__name__})"
    try:
        datos = r.json()
    except ValueError:
        datos = {}
    if r.status_code == 200 and datos.get("ok"):
        return True, ""
    # el token nunca va al mensaje de error (sale en la URL)
    return False, str(datos.get("description") or f"HTTP {r.status_code}")


def debe_avisar(ultimos, clave, ahora, repetir_s):
    """Un mismo vehículo da varias lecturas seguidas: se avisa una vez cada
    repetir_s segundos por clave (lista + matrícula). Anota el aviso en 'ultimos'."""
    previo = ultimos.get(clave)
    if previo is not None and ahora - previo < max(0, repetir_s):
        return False
    ultimos[clave] = ahora
    if len(ultimos) > 500:  # que no crezca sin fin en un directo de días
        for k, t in sorted(ultimos.items(), key=lambda x: x[1])[:250]:
            ultimos.pop(k, None)
    return True


def avisar_tarea(titulo, texto, hwnd=None, cfg=None, telegram=True, registro=None):
    """Una tarea larga del visor terminó (búsqueda, seguir persona, descarga, copia MP4)
    o necesita que se elija algo (pedido 25/11/2026: «que me avise cada vez que complete
    una tarea»). Siempre: sonido, globo de Windows y parpadeo en la barra de tareas;
    Telegram solo si está activo en '🔔 Avisos…' y telegram=True."""
    try:
        import winsound
        winsound.MessageBeep(winsound.MB_ICONASTERISK)
    except Exception:
        pass
    notificar_windows(titulo, texto)
    parpadear(hwnd)
    t = config_avisos(cfg or {})["telegram"]
    if telegram and t.get("activo"):
        token, chat = desproteger(t.get("token")), str(t.get("chat_id") or "").strip()

        def enviar():
            ok, motivo = enviar_telegram(token, chat, f"{titulo}\n{texto}")
            if registro:
                registro("Aviso de tarea por Telegram enviado" if ok
                         else f"Aviso de tarea por Telegram NO enviado: {motivo}")
        threading.Thread(target=enviar, daemon=True).start()


class Avisador:
    """Reparte un aviso por los canales activos. Lo de red va en un hilo."""

    def __init__(self, leer_config, registro=lambda texto: None):
        self.leer_config = leer_config
        self.registro = registro
        self._ultimos = {}

    def avisar(self, clave, titulo, texto, jpg=None, hwnd=None, forzar=False):
        a = config_avisos(self.leer_config())
        if not forzar and not debe_avisar(self._ultimos, clave, time.monotonic(),
                                          float(a.get("repetir_s") or 0)):
            return False
        if a.get("parpadeo"):
            parpadear(hwnd)
        if a.get("windows"):
            notificar_windows(titulo, texto)
        t = a["telegram"]
        if t.get("activo"):
            token, chat = desproteger(t.get("token")), str(t.get("chat_id") or "").strip()
            foto = jpg if t.get("foto") else None

            def enviar():
                ok, motivo = enviar_telegram(token, chat, f"{titulo}\n{texto}", foto)
                self.registro("Aviso por Telegram enviado" if ok
                              else f"Aviso por Telegram NO enviado: {motivo}")
            threading.Thread(target=enviar, daemon=True).start()
        return True


# ---------------------------------------------------------------------------
# Ventana de configuración
# ---------------------------------------------------------------------------

def dialogo_avisos(padre, leer_config, guardar_config):
    """Ventana para elegir los canales de aviso y probarlos."""
    import tkinter as tk
    from tkinter import messagebox, ttk
    cfg = leer_config()
    a = config_avisos(cfg)
    v = tk.Toplevel(padre)
    v.title("Avisos de las listas")
    v.transient(padre)
    v.resizable(False, False)
    m = ttk.Frame(v, padding=10)
    m.pack(fill="both")
    win = tk.BooleanVar(value=bool(a.get("windows")))
    par = tk.BooleanVar(value=bool(a.get("parpadeo")))
    rep = tk.StringVar(value=str(int(float(a.get("repetir_s") or 0))))
    t = a["telegram"]
    tg = tk.BooleanVar(value=bool(t.get("activo")))
    token = tk.StringVar(value=desproteger(t.get("token")))
    chat = tk.StringVar(value=str(t.get("chat_id") or ""))
    foto = tk.BooleanVar(value=bool(t.get("foto")))
    ttk.Label(m, text="Cuando pasa una matrícula de una lista de aviso (o del campo "
                      "'Avisar si aparece'):", wraplength=430).grid(row=0, column=0, columnspan=2,
                                                                  sticky="w")
    ttk.Checkbutton(m, text="Notificación de Windows (globo junto al reloj)",
                    variable=win).grid(row=1, column=0, columnspan=2, sticky="w", pady=(6, 0))
    ttk.Checkbutton(m, text="Hacer parpadear el visor en la barra de tareas",
                    variable=par).grid(row=2, column=0, columnspan=2, sticky="w")
    fila = ttk.Frame(m)
    fila.grid(row=3, column=0, columnspan=2, sticky="w", pady=(4, 0))
    ttk.Label(fila, text="No repetir el aviso del mismo vehículo durante").pack(side="left")
    ttk.Entry(fila, textvariable=rep, width=5).pack(side="left", padx=4)
    ttk.Label(fila, text="segundos").pack(side="left")
    caja = ttk.LabelFrame(m, text=" Telegram (opcional) ", padding=8)
    caja.grid(row=4, column=0, columnspan=2, sticky="we", pady=(10, 0))
    ttk.Checkbutton(caja, text="Enviar también un mensaje por Telegram",
                    variable=tg).grid(row=0, column=0, columnspan=2, sticky="w")
    ttk.Label(caja, text="Token del bot:").grid(row=1, column=0, sticky="w", pady=2)
    ttk.Entry(caja, textvariable=token, width=46, show="•").grid(row=1, column=1, sticky="w")
    ttk.Label(caja, text="Chat ID:").grid(row=2, column=0, sticky="w", pady=2)
    ttk.Entry(caja, textvariable=chat, width=20).grid(row=2, column=1, sticky="w")
    ttk.Checkbutton(caja, text="Con el recorte de la matrícula (imagen)",
                    variable=foto).grid(row=3, column=0, columnspan=2, sticky="w")
    ttk.Label(caja, foreground="#666", wraplength=420, justify="left", text=(
        "Crea el bot con @BotFather (te da el token) y escríbele algo; el Chat ID lo da "
        "@userinfobot. El token se guarda cifrado para este usuario de Windows. Ojo: el "
        "mensaje (y la imagen, si la marcas) sale del PC hacia los servidores de Telegram; "
        "es un dato personal: hazlo solo con base legal y anótalo en el registro de "
        "actividades.")).grid(row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))

    def recoger():
        try:
            repetir = max(0, int(float(rep.get().replace(",", ".") or 0)))
        except ValueError:
            repetir = 120
        return {"windows": win.get(), "parpadeo": par.get(), "repetir_s": repetir,
                "telegram": {"activo": tg.get(), "token": proteger(token.get().strip()),
                             "chat_id": chat.get().strip(), "foto": foto.get()}}

    def probar():
        datos = recoger()
        if datos["windows"]:
            notificar_windows("Prueba del visor", "Así se verá un aviso de lista.")
        if datos["parpadeo"]:
            parpadear(hwnd_ventana(padre))
        if datos["telegram"]["activo"]:
            ok, motivo = enviar_telegram(token.get().strip(), chat.get().strip(),
                                         "Prueba del visor Dahua: los avisos llegan aquí.")
            (messagebox.showinfo if ok else messagebox.showerror)(
                "Telegram", "Mensaje de prueba enviado." if ok else f"No se pudo: {motivo}",
                parent=v)

    def guardar():
        c = leer_config()
        c["avisos"] = recoger()
        guardar_config(c)
        v.destroy()

    b = ttk.Frame(m)
    b.grid(row=5, column=0, columnspan=2, sticky="e", pady=(10, 0))
    ttk.Button(b, text="Probar", command=probar).pack(side="left")
    ttk.Button(b, text="Guardar", command=guardar).pack(side="left", padx=4)
    ttk.Button(b, text="Cancelar", command=v.destroy).pack(side="left")
    v.grab_set()
    return v
