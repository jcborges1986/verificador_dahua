"""Lista de equipos común del visor y de la ventana del auditor
(%LOCALAPPDATA%\\DahuaAuditor\\visor_equipos.json). Sin contraseñas.

Los dos programas pueden tenerla abierta a la vez: al guardar se vuelve a leer
el archivo y se fusiona por equipo (serial, o IP:puerto) en vez de pisarlo con
la copia en memoria, para no perder las altas del otro. Lo que se borró en esta
sesión (o la clave vieja de un equipo editado) va en 'borrados' y no vuelve.
La escritura es atómica (temporal + replace)."""
import json
import os

CLAVES = ("nombre", "modo", "direccion", "puerto", "usuario")


def clave_equipo(e):
    """Identidad de un equipo: 'S:SERIAL' o 'I:ip:puerto' (37777 si no hay)."""
    dire = str(e.get("direccion", "") or "").strip().upper()
    if e.get("modo") == "serie":
        return f"S:{dire}"
    return f"I:{dire}:{str(e.get('puerto') or '').strip() or '37777'}"


def leer(ruta):
    try:
        with open(ruta, encoding="utf-8") as f:
            return [e for e in json.load(f) if isinstance(e, dict)]
    except (OSError, ValueError, TypeError):
        return []


def fusionar(mios, en_disco, borrados=()):
    """Los de memoria (en su orden, mandan) + los del archivo que no están en
    memoria ni se borraron en esta sesión."""
    borrados = set(borrados or ())
    vistos = {clave_equipo(e) for e in mios}
    res = [e for e in mios if clave_equipo(e) not in borrados]
    for e in en_disco:
        k = clave_equipo(e)
        if k not in vistos and k not in borrados:
            vistos.add(k)
            res.append(e)
    return res


def guardar(ruta, equipos, borrados=()):
    """Fusiona con lo que haya en el archivo y lo escribe de forma atómica.
    Devuelve la lista guardada (para que quien llama actualice su copia)."""
    juntos = fusionar(equipos, leer(ruta), borrados)
    limpios = [{k: e.get(k, "") for k in CLAVES} for e in juntos]
    carpeta = os.path.dirname(ruta)
    os.makedirs(carpeta, exist_ok=True)
    tmp = f"{ruta}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(limpios, f, ensure_ascii=False, indent=1)
        os.replace(tmp, ruta)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return juntos
